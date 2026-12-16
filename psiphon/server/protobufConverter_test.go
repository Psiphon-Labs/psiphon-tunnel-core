/*
 * Copyright (c) 2026, Psiphon Inc.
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

package server

import (
	"strings"
	"sync"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	pb "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server/pb/psiphond"
)

// TestProtobufInproxyBrokerSelectionFields verifies that the in-proxy
// broker client selection metrics (which concurrent broker client a tunnel
// used and whether it replayed) reach their protobuf
// messages, for the client's handshake fields and the broker's own request
// log. Population is by reflection over the generated struct's
// field names, so a field missing from the proto definition is dropped
// silently rather than failing. The server integration tests catch the
// same omission only when built with PSIPHON_RUN_PROTOBUF_LOGGING_TEST and
// only for the fields their expected-field lists name.
func TestProtobufInproxyBrokerSelectionFields(t *testing.T) {

	// Handshake fields, logged with server_tunnel and failed_tunnel through
	// InproxyDialParams. Values are as emitted by getRequestLogFields:
	// bool for requestParamLogFlagAsBool, int for
	// requestParamLogStringAsInt.
	dialParams := protobufPopulateInproxyDialParams(LogFields{
		"inproxy_broker_is_replay":        true,
		"inproxy_broker_is_reuse":         true,
		"inproxy_broker_candidate_number": 3,
	})
	if dialParams.GetInproxyBrokerCandidateNumber() != 3 {
		t.Fatalf("InproxyDialParams dropped broker selection fields: %+v", dialParams)
	}
	if !dialParams.GetInproxyBrokerIsReplay() || !dialParams.GetInproxyBrokerIsReuse() {
		t.Fatalf("InproxyDialParams dropped pre-existing broker fields: %+v", dialParams)
	}

	// Broker request fields, logged with inproxy_broker events, populated
	// as logFieldsToProtobuf does for that event.
	broker := &pb.InproxyBroker{}
	protobufPopulateMessage(LogFields{
		"event_name":                      "inproxy_broker",
		"inproxy_broker_is_replay":        true,
		"inproxy_broker_candidate_number": 2,
	}, broker, "inproxy_broker")
	if !broker.GetInproxyBrokerIsReplay() || broker.GetInproxyBrokerCandidateNumber() != 2 {
		t.Fatalf("InproxyBroker dropped broker selection fields: %+v", broker)
	}
}

// TestInproxyBrokerTimingFields verifies that the in-proxy dial broker
// client acquire duration and the broker client transport and session
// durations survive packed encoding, pass inproxyDialParams validation, are
// logged as ints, and reach InproxyDialParams.
func TestInproxyBrokerTimingFields(t *testing.T) {
	params := common.APIParameters{
		"inproxy_dial_broker_client_acquire_duration": "5",
		"inproxy_broker_transport_dial_duration":      "12",
		"inproxy_broker_session_handshake_duration":   "34",
	}
	packed, err := protocol.EncodePackedAPIParameters(params)
	if err != nil {
		t.Fatal(err)
	}
	params, err = protocol.DecodePackedAPIParameters(packed)
	if err != nil {
		t.Fatal(err)
	}
	err = validateRequestParams(params, inproxyDialParams)
	if err != nil {
		t.Fatal(err)
	}
	logFields := getRequestLogFields(
		"", "", "", GeoIPData{}, nil, params, inproxyDialParams)
	if logFields["inproxy_dial_broker_client_acquire_duration"] != 5 ||
		logFields["inproxy_broker_transport_dial_duration"] != 12 ||
		logFields["inproxy_broker_session_handshake_duration"] != 34 {
		t.Fatalf("unexpected log fields: %v", logFields)
	}
	dialParams := protobufPopulateInproxyDialParams(logFields)
	if dialParams.GetInproxyDialBrokerClientAcquireDuration() != 5 ||
		dialParams.GetInproxyBrokerTransportDialDuration() != 12 ||
		dialParams.GetInproxyBrokerSessionHandshakeDuration() != 34 {
		t.Fatalf("InproxyDialParams dropped broker timing fields: %+v", dialParams)
	}
}

// TestInproxyBrokerReportSelectionMetrics verifies that report formatting
// omits proxy broker selection fields without altering the announcement
// metrics or the field list used for broker request logs.
func TestInproxyBrokerReportSelectionMetrics(t *testing.T) {
	params := common.APIParameters{
		"fronting_provider_id":            "A",
		"inproxy_broker_is_replay":        "1",
		"inproxy_broker_candidate_number": "7",
	}
	reportFormatter := getInproxyBrokerServerReportParameterLogFieldFormatter()
	for _, prefix := range []string{"", "inproxy_proxy_"} {
		report := reportFormatter(prefix, common.GeoIPData{}, params)
		for _, name := range []string{"inproxy_broker_is_replay", "inproxy_broker_candidate_number"} {
			if _, ok := report[prefix+name]; ok {
				t.Fatalf("unexpected broker selection field in report: %s", prefix+name)
			}
		}
		if report[prefix+"fronting_provider_id"] != "A" {
			t.Fatalf("report lost other proxy metrics: %v", report)
		}
	}
	broker := getInproxyBrokerAPIParameterLogFieldFormatter()("", common.GeoIPData{}, params)
	if broker["inproxy_broker_is_replay"] != true || broker["inproxy_broker_candidate_number"] != 7 {
		t.Fatalf("report formatting altered broker request metrics: %v", broker)
	}
	if params["inproxy_broker_is_replay"] != "1" || params["inproxy_broker_candidate_number"] != "7" {
		t.Fatal("report formatting mutated the original metrics")
	}
}

// TestProtobufFieldConversionFailure verifies that a log field which cannot
// be converted to its protobuf field type is left unset, without failing the
// rest of the message, and that a warning is logged which names the field but
// does not include its value.
func TestProtobufFieldConversionFailure(t *testing.T) {

	var mutex sync.Mutex
	var logs []string
	setLogCallback(func(log []byte) {
		mutex.Lock()
		defer mutex.Unlock()
		logs = append(logs, string(log))
	})
	defer setLogCallback(nil)

	invalidValue := "not-a-port-number"

	dialParams := protobufPopulateDialParams(LogFields{
		"conjure_port_number": invalidValue,
		"conjure_delay":       5,
	})

	if dialParams.ConjurePortNumber != nil {
		t.Fatalf("unexpected conjure_port_number: %d", dialParams.GetConjurePortNumber())
	}
	if dialParams.GetConjureDelay() != 5 {
		t.Fatalf("unexpected conjure_delay: %d", dialParams.GetConjureDelay())
	}

	mutex.Lock()
	defer mutex.Unlock()

	warnings := 0
	for _, log := range logs {
		if strings.Contains(log, invalidValue) {
			t.Fatalf("log includes field value: %s", log)
		}
		if strings.Contains(log, "failed to convert protobuf log field") &&
			strings.Contains(log, `"field":"conjure_port_number"`) {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("unexpected warning count: %d", warnings)
	}
}

// TestProtobufFieldRequestParamValidation verifies that request parameter
// validation rejects values that would pass through to the logs and then
// fail conversion to their protobuf field types.
func TestProtobufFieldRequestParamValidation(t *testing.T) {

	var conjurePortNumberSpec []requestParamSpec
	for _, spec := range baseDialParams {
		if spec.name == "conjure_port_number" {
			conjurePortNumberSpec = append(conjurePortNumberSpec, spec)
		}
	}
	if len(conjurePortNumberSpec) != 1 {
		t.Fatalf("unexpected conjure_port_number spec count: %d", len(conjurePortNumberSpec))
	}

	err := validateRequestParams(
		common.APIParameters{"conjure_port_number": "443"}, conjurePortNumberSpec)
	if err != nil {
		t.Fatalf("validateRequestParams failed: %v", err)
	}

	for _, value := range []string{"", "not-a-port-number"} {
		err := validateRequestParams(
			common.APIParameters{"conjure_port_number": value}, conjurePortNumberSpec)
		if err == nil {
			t.Fatalf("unexpected validateRequestParams success: %q", value)
		}
	}

	// time.Parse accepts any number of fractional second digits, and logged
	// values are truncated to MAX_API_PARAM_STRING_LENGTH, which would
	// remove the time zone from an excessively long value.

	timestamp := "2006-01-02T15:04:05.999999999Z"
	if !isISO8601Date(timestamp) || !isLastConnected(timestamp) {
		t.Fatalf("unexpected invalid timestamp: %s", timestamp)
	}

	longTimestamp := "2006-01-02T15:04:05." +
		strings.Repeat("9", MAX_API_PARAM_STRING_LENGTH) + "Z"
	if isISO8601Date(longTimestamp) || isLastConnected(longTimestamp) {
		t.Fatalf("unexpected valid timestamp of length %d", len(longTimestamp))
	}
}
