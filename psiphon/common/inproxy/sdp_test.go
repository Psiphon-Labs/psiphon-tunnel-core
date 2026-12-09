//go:build !PSIPHON_DISABLE_INPROXY

/*
 * Copyright (c) 2024, Psiphon Inc.
 * All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package inproxy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/internal/testutils"
)

func TestProcessSDP(t *testing.T) {
	err := runTestProcessSDP()
	if err != nil {
		t.Error(errors.Trace(err).Error())
	}
}

func runTestProcessSDP() error {

	config := &webRTCConfig{
		Logger: testutils.NewTestLogger(),
		WebRTCDialCoordinator: &testWebRTCDialCoordinator{
			disableSTUN:        true,
			disablePortMapping: true,
		},
	}

	hasPersonalCompartmentIDs := false
	errorOnNoCandidates := true
	disableIPv6Candidates := false
	allowGeoIPMismatchCandidates := false
	allowPrivateIPAddressCandidates := false
	filterPrivateIPAddressCandidates := false

	// Create a valid, base SDP, including private network (bogon) candidates.

	SetAllowBogonWebRTCConnections(true)
	defer SetAllowBogonWebRTCConnections(false)

	conn, webRTCSDP, metrics, err := newWebRTCConnForOffer(
		context.Background(), config, hasPersonalCompartmentIDs)
	if err != nil {
		return errors.Trace(err)
	}
	defer conn.Close()

	SDP := []byte(webRTCSDP.SDP)

	// Test disallow IPv6

	disableIPv6Candidates = true

	if metrics.hasIPv6 {
		preparedSDP, metrics, err := prepareSDPAddresses(
			SDP,
			errorOnNoCandidates,
			"",
			disableIPv6Candidates,
			allowPrivateIPAddressCandidates)
		if err != nil {
			return errors.Trace(err)
		}

		found := false
		for _, reason := range metrics.filteredICECandidates {
			if strings.Contains(reason, "disabled") {
				found = true
				break
			}
		}
		if !found {
			return errors.TraceNew("unexpected filteredICECandidates")
		}

		if len(preparedSDP) >= len(SDP) {
			return errors.TraceNew("unexpected SDP length")
		}
	}

	disableIPv6Candidates = false

	// Test filter unexpected GeoIP

	// This IP must not be a bogon; this address is not dialed.
	testIP := "1.1.1.1"
	expectedGeoIP := common.GeoIPData{Country: "AA", ASN: "1"}
	lookupGeoIP := func(IP string) common.GeoIPData {
		if IP == testIP {
			return common.GeoIPData{Country: "BB", ASN: "2"}
		}
		return expectedGeoIP
	}

	// Add the testIP as a port mapping candidate.
	preparedSDP, metrics, err := prepareSDPAddresses(
		SDP,
		errorOnNoCandidates,
		net.JoinHostPort(testIP, "80"),
		disableIPv6Candidates,
		allowPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	prefilterCandidateCount := metrics.iceCandidateCount

	filteredSDP, metrics, err := filterSDPAddresses(
		preparedSDP,
		errorOnNoCandidates,
		lookupGeoIP,
		allowGeoIPMismatchCandidates,
		expectedGeoIP,
		allowPrivateIPAddressCandidates,
		filterPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	found := false
	for _, reason := range metrics.filteredICECandidates {
		if strings.Contains(reason, "unexpected GeoIP") {
			found = true
			break
		}
	}
	if !found {
		return errors.TraceNew("unexpected filteredICECandidates")
	}

	if len(filteredSDP) >= len(preparedSDP) {
		return errors.TraceNew("unexpected SDP length")
	}

	if prefilterCandidateCount == 0 ||
		metrics.iceCandidateCount == prefilterCandidateCount ||
		metrics.allowedGeoIPMismatches != 0 ||
		metrics.iceRegion != "" ||
		metrics.iceASN != "" {
		return errors.TraceNew("unexpected SDP metrics")
	}

	// Test allow mismatching GeoIP

	preparedSDP, metrics, err = prepareSDPAddresses(
		SDP,
		errorOnNoCandidates,
		net.JoinHostPort(testIP, "80"),
		disableIPv6Candidates,
		allowPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	prefilterCandidateCount = metrics.iceCandidateCount

	filteredSDP, metrics, err = filterSDPAddresses(
		preparedSDP,
		errorOnNoCandidates,
		lookupGeoIP,
		true,
		expectedGeoIP,
		allowPrivateIPAddressCandidates,
		filterPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	if len(filteredSDP) != len(preparedSDP) {
		return errors.TraceNew("unexpected SDP length")
	}

	if prefilterCandidateCount == 0 ||
		metrics.iceCandidateCount != prefilterCandidateCount ||
		metrics.allowedGeoIPMismatches == 0 ||
		metrics.iceRegion != "BB" ||
		metrics.iceASN != "2" {
		return errors.TraceNew("unexpected SDP metrics")
	}

	// Test filter bogons

	SetAllowBogonWebRTCConnections(false)

	// Allow no candidates
	errorOnNoCandidates = false

	filteredSDP, metrics, err = filterSDPAddresses(
		SDP,
		errorOnNoCandidates,
		nil,
		allowGeoIPMismatchCandidates,
		common.GeoIPData{},
		allowPrivateIPAddressCandidates,
		filterPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	found = false
	for _, reason := range metrics.filteredICECandidates {
		if strings.Contains(reason, "bogon") {
			found = true
			break
		}
	}
	if !found {
		return errors.TraceNew("unexpected filteredICECandidates")
	}

	if len(filteredSDP) >= len(SDP) {
		return errors.TraceNew("unexpected SDP length")
	}

	errorOnNoCandidates = true

	// Test that metrics are returned with the "no candidates" error

	if metrics.iceCandidateCount == 0 {
		_, metrics, err = filterSDPAddresses(
			SDP,
			errorOnNoCandidates,
			nil,
			allowGeoIPMismatchCandidates,
			common.GeoIPData{},
			allowPrivateIPAddressCandidates,
			filterPrivateIPAddressCandidates)
		if err == nil {
			return errors.TraceNew("unexpected success")
		}
		if metrics == nil || len(metrics.filteredICECandidates) == 0 {
			return errors.TraceNew("unexpected nil metrics on error")
		}
	}

	// Test private IP addresses

	SetAllowBogonWebRTCConnections(false)

	hasPersonalCompartmentIDs = true
	allowPrivateIPAddressCandidates = true
	filterPrivateIPAddressCandidates = true

	conn, webRTCSDP, metrics, err = newWebRTCConnForOffer(
		context.Background(), config, hasPersonalCompartmentIDs)
	if err != nil {
		return errors.Trace(err)
	}
	defer conn.Close()

	SDP = []byte(webRTCSDP.SDP)

	hasPrivateIP := metrics.hasPrivateIP

	if !hasPrivateIP {
		// Test may run on host without RFC 1918/4193 private IP address
		fmt.Printf("No private IP address\n")
	}

	// Filter should retain any private IP address(es)
	filteredSDP, metrics, err = filterSDPAddresses(
		SDP,
		errorOnNoCandidates,
		nil,
		allowGeoIPMismatchCandidates,
		common.GeoIPData{},
		allowPrivateIPAddressCandidates,
		filterPrivateIPAddressCandidates)
	if err != nil {
		return errors.Trace(err)
	}

	if hasPrivateIP != metrics.hasPrivateIP {
		return errors.TraceNew("unexpected metrics.hasPrivateIP")
	}

	if len(filteredSDP) != len(SDP) {
		return errors.TraceNew("unexpected SDP length")
	}

	return nil
}

func TestProcessSDPRelatedAddress(t *testing.T) {

	// These addresses must not be bogons, apart from the private host
	// candidate and the private related addresses; none are dialed.
	candidates := []string{
		"a=candidate:1 1 udp 2130706431 192.168.1.50 54321 typ host",
		"a=candidate:2 1 udp 1694498815 1.1.1.1 40000 typ srflx raddr 192.168.1.50 rport 54321",
		"a=candidate:3 1 udp 1694498815 1.0.0.1 40001 typ srflx raddr 1.0.0.2 rport 54322 generation 0",
		"a=candidate:4 1 udp 1694498815 2606:4700:4700::1111 40002 typ srflx raddr fd00::1 rport 54323",
	}

	makeSDP := func(candidates []string) []byte {
		return []byte(strings.Join(
			append(append([]string{
				"v=0",
				"o=- 1 1 IN IP4 0.0.0.0",
				"s=-",
				"t=0 0",
				"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
				"c=IN IP4 0.0.0.0",
				"a=mid:0"},
				candidates...),
				"a=end-of-candidates",
				""),
			"\r\n"))
	}

	SDP := makeSDP(candidates)

	getCandidates := func(processedSDP []byte) []string {
		var processedCandidates []string
		for _, line := range strings.Split(string(processedSDP), "\r\n") {
			if strings.HasPrefix(line, "a=candidate:") {
				processedCandidates = append(processedCandidates, line)
			}
		}
		return processedCandidates
	}

	// The related address is replaced both when private IP addresses are not
	// allowed and when they are allowed, as in personal pairing mode. The
	// private host candidate is retained only when private IP addresses are
	// allowed.

	replacedCandidates := []string{
		"a=candidate:2 1 udp 1694498815 1.1.1.1 40000 typ srflx raddr 0.0.0.0 rport 9",
		"a=candidate:3 1 udp 1694498815 1.0.0.1 40001 typ srflx raddr 0.0.0.0 rport 9 generation 0",
		"a=candidate:4 1 udp 1694498815 2606:4700:4700::1111 40002 typ srflx raddr :: rport 9",
	}

	for _, allowPrivateIPAddressCandidates := range []bool{false, true} {

		expectedCandidates := replacedCandidates
		if allowPrivateIPAddressCandidates {
			expectedCandidates = append(
				[]string{candidates[0]}, replacedCandidates...)
		}

		checkSDP := func(processedSDP []byte) {
			t.Helper()
			processedCandidates := getCandidates(processedSDP)
			if len(processedCandidates) != len(expectedCandidates) {
				t.Fatalf("unexpected candidate count: %d", len(processedCandidates))
			}
			for i, candidate := range processedCandidates {
				if candidate != expectedCandidates[i] {
					t.Errorf("unexpected candidate: %s", candidate)
				}
			}
		}

		preparedSDP, _, err := prepareSDPAddresses(
			SDP, true, "", false, allowPrivateIPAddressCandidates)
		if err != nil {
			t.Fatalf("prepareSDPAddresses failed: %v", err)
		}
		checkSDP(preparedSDP)

		filteredSDP, _, err := filterSDPAddresses(
			SDP, true, nil, false, common.GeoIPData{},
			allowPrivateIPAddressCandidates, false)
		if err != nil {
			t.Fatalf("filterSDPAddresses failed: %v", err)
		}
		checkSDP(filteredSDP)
	}

	// A candidate with an IPv6 address that contains a bogon IPv4 address is
	// filtered.

	filteredSDP, metrics, err := filterSDPAddresses(
		makeSDP([]string{
			"a=candidate:1 1 udp 2130706431 64:ff9b::7f00:1 54321 typ host",
			candidates[1],
		}),
		true, nil, false, common.GeoIPData{}, false, false)
	if err != nil {
		t.Fatalf("filterSDPAddresses failed: %v", err)
	}
	if len(getCandidates(filteredSDP)) != 1 ||
		len(metrics.filteredICECandidates) != 1 ||
		!strings.Contains(metrics.filteredICECandidates[0], "bogon") {
		t.Fatalf("unexpected filtered candidates: %v", metrics.filteredICECandidates)
	}

	// A candidate with whitespace other than single spaces is rejected. With
	// tabs within its transport field, this candidate has the address
	// 1.1.1.1 when split on spaces, and the address 127.0.0.1 when split on
	// any whitespace.

	_, _, err = filterSDPAddresses(
		makeSDP([]string{
			"a=candidate:1 1 udp\t1694498815\t127.0.0.1\t9\ttyp\thost\traddr\tx\trport" +
				" 1 1.1.1.1 40000 typ srflx raddr 192.168.1.50 rport 54321",
		}),
		true, nil, false, common.GeoIPData{}, false, false)
	if err == nil {
		t.Fatalf("filterSDPAddresses unexpectedly succeeded")
	}

	for value, expected := range map[string]bool{
		"1 1 udp 2130706431 1.1.1.1 54321 typ host": true,
		"1":                   true,
		"":                    false,
		"1 1 udp\t2130706431": false,
		"1  1 udp":            false,
		" 1 1 udp":            false,
		"1 1 udp ":            false,
		"1 1 udp\n":           false,
		"1 1\u00a0udp":        false,
	} {
		if isSingleSpaced(value) != expected {
			t.Errorf("unexpected isSingleSpaced result for %q", value)
		}
	}

	// replaceICECandidateRelatedAddress does not change a value with no
	// related address, and fails for unexpected fields.

	value := "1 1 udp 2130706431 192.168.1.50 54321 typ host generation 0"
	replacedValue, err := replaceICECandidateRelatedAddress(value, false)
	if err != nil {
		t.Fatalf("replaceICECandidateRelatedAddress failed: %v", err)
	}
	if replacedValue != value {
		t.Errorf("unexpected value: %s", replacedValue)
	}

	for _, value := range []string{
		"1 1 udp 1694498815 192.0.2.1 raddr 192.168.1.50 rport 54321",
		"1 1 udp 1694498815 192.0.2.1 40000 typ srflx raddr 192.168.1.50",
		"1 1 udp 1694498815 192.0.2.1 40000 typ srflx raddr 192.168.1.50 54321 rport",
		"1 1 udp 1694498815 192.0.2.1 40000 typ srflx generation 0 raddr 192.168.1.50 rport 54321",
	} {
		_, err := replaceICECandidateRelatedAddress(value, false)
		if err == nil {
			t.Errorf("unexpected success: %s", value)
		}
	}
}
