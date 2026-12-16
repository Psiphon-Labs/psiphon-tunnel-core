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

package light

import (
	"bytes"
	"context"
	std_errors "errors"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	tls "github.com/Psiphon-Labs/psiphon-tls"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/obfuscator"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/quic"
	ietf_quic "github.com/Psiphon-Labs/quic-go"
)

// Rate limit IPs used in tests.
var (
	testLimitIP    = netip.MustParseAddr("192.0.2.1")
	testLoopbackIP = netip.MustParseAddr("127.0.0.1")
)

// testLimitsProxy is a TLS light proxy, with a TLS echo server as its
// passthrough address, for testing limits on unauthenticated connections.
type testLimitsProxy struct {
	proxy    *Proxy
	receiver *testProxyEventReceiver
	address  string
	stop     func()
}

// newTestLimitsProxy creates the proxy, without running it.
func newTestLimitsProxy(
	t *testing.T,
	ctx context.Context,
	configure func(config *ProxyConfig)) *testLimitsProxy {

	t.Helper()

	_, _, webCertPEM, webKeyPEM, err := generateCert()
	if err != nil {
		t.Fatal(err)
	}
	webCert, err := tls.X509KeyPair(webCertPEM, webKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	webListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { webListener.Close() })
	go func() {
		_ = runTLSEchoServer(ctx, webListener, &tls.Config{
			Certificates: []tls.Certificate{webCert},
		})
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := proxyListener.Addr().String()
	port := proxyListener.Addr().(*net.TCPAddr).Port
	proxyListener.Close()

	_, _, proxyCertPEM, proxyKeyPEM, err := generateCert()
	if err != nil {
		t.Fatal(err)
	}

	config := &ProxyConfig{
		ProxyID: prng.HexString(proxyIDSize),
		DialAddresses: []ProxyAddress{
			{IPAddress: "127.0.0.1", Port: port, Protocol: LIGHT_PROTOCOL_TLS}},
		ObfuscationKey:     prng.HexString(32),
		TLSCertificate:     proxyCertPEM,
		TLSPrivateKey:      proxyKeyPEM,
		PassthroughAddress: webListener.Addr().String(),
		AllowBogons:        true,
	}
	if configure != nil {
		configure(config)
	}

	receiver := newTestProxyEventReceiver(false, 0, false, "")
	proxy, err := NewProxy(
		config,
		func(string) common.GeoIPData { return common.GeoIPData{} },
		receiver)
	if err != nil {
		t.Fatal(err)
	}

	return &testLimitsProxy{
		proxy:    proxy,
		receiver: receiver,
		address:  address,
		stop:     func() {},
	}
}

// run runs the proxy and waits for it to listen. stop stops the proxy and
// waits for Run to return.
func (p *testLimitsProxy) run(t *testing.T, ctx context.Context) {

	t.Helper()

	proxyCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.proxy.Run(proxyCtx)
	}()
	p.stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(p.stop)

	select {
	case <-p.receiver.listening:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// waitFor polls until condition is true. The events waited for have no
// signal to wait on.
func waitFor(t *testing.T, message string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal(message)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// expectClosed checks that the proxy closes conn without sending anything.
func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	err := conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	if n != 0 || err == nil || (std_errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("connection was not closed: %d, %v", n, err)
	}
}

func TestProxyMaxUnauthenticatedConcurrent(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	intPtr := func(n int) *int { return &n }

	// The limit is selected from a range that starts at 8 times max
	// clients, and no lower than the minimum, and ends at twice that, and
	// no higher than the maximum.

	checkLimit := func(limit, low, high int) {
		t.Helper()
		if limit < low || limit > high {
			t.Fatalf("unexpected limit: %d, expected %d to %d",
				limit, low, high)
		}
	}

	for _, testCase := range []struct {
		maxConcurrent *int
		low           int
		high          int
	}{
		{nil, maxConcurrentLimit / 2, maxConcurrentLimit},
		{intPtr(7), minUnauthenticatedConcurrent, 2 * minUnauthenticatedConcurrent},
		{intPtr(500), 4000, 8000},
		{intPtr(maxConcurrentLimit), maxConcurrentLimit / 2, maxConcurrentLimit},
		{intPtr(math.MaxInt), maxConcurrentLimit / 2, maxConcurrentLimit},
	} {
		p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
			config.MaxConcurrent = testCase.maxConcurrent
		})
		limit := p.proxy.maxUnauthenticatedConcurrent()
		checkLimit(limit, testCase.low, testCase.high)

		// The limit is the same each time.
		if p.proxy.maxUnauthenticatedConcurrent() != limit {
			t.Fatalf("unexpected limit change")
		}
	}

	// MaxConcurrent and PerIPMaxConcurrent are clamped, in NewProxy and in
	// SetLimits.

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = intPtr(math.MaxInt)
		config.PerIPMaxConcurrent = intPtr(math.MaxInt)
	})
	_, maxClients, _, _, _ := p.proxy.proxyLimits.GetCommonLimits()
	if maxClients != maxConcurrentLimit ||
		p.proxy.perIPMaxConcurrent != maxConcurrentLimit {
		t.Fatalf("unexpected limits: %d, %d",
			maxClients, p.proxy.perIPMaxConcurrent)
	}
	err := p.proxy.SetLimits(intPtr(10), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, maxClients, _, _, _ = p.proxy.proxyLimits.GetCommonLimits()
	if maxClients != 10 {
		t.Fatalf("unexpected limit: %d", maxClients)
	}
	err = p.proxy.SetLimits(intPtr(math.MaxInt), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, maxClients, _, _, _ = p.proxy.proxyLimits.GetCommonLimits()
	if maxClients != maxConcurrentLimit {
		t.Fatalf("unexpected limit: %d", maxClients)
	}

	// With ProxyLimits, the limit scales with common plus personal max
	// clients, read each time. The ProxyLimits values are not clamped.

	proxyLimits, err := common.NewProxyLimits(&common.ProxyLimitsConfig{
		MaxCommonClients:   200,
		MaxPersonalClients: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	p = newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.ProxyLimits = proxyLimits
	})
	checkLimit(p.proxy.maxUnauthenticatedConcurrent(), 4000, 8000)
	err = proxyLimits.SetCommonLimits(0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	checkLimit(p.proxy.maxUnauthenticatedConcurrent(), 2400, 4800)
	err = proxyLimits.SetPersonalLimits(2, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	checkLimit(
		p.proxy.maxUnauthenticatedConcurrent(),
		minUnauthenticatedConcurrent, 2*minUnauthenticatedConcurrent)
	err = proxyLimits.SetCommonLimits(math.MaxInt, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = proxyLimits.SetPersonalLimits(math.MaxInt, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	checkLimit(
		p.proxy.maxUnauthenticatedConcurrent(),
		maxConcurrentLimit/2, maxConcurrentLimit)
	_, maxClients, _, _, _ = proxyLimits.GetCommonLimits()
	if maxClients != math.MaxInt {
		t.Fatalf("unexpected limit: %d", maxClients)
	}
}

// TestProxyTLSRateLimit checks that the per-IP rate limit is applied to TLS
// connections when they are accepted, before any client input.
func TestProxyTLSRateLimit(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	quantity := 2

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PerIPRateLimitQuantity = &quantity
		config.PerIPRateLimitInterval = "1h"
	})

	// A check does not count a connection or add a rate limiter.

	if !p.proxy.rateLimit(
		p.proxy.tlsRateLimiters, testLimitIP, quic.RateLimitCheck) {
		t.Fatal("unexpected rate limit")
	}
	if _, ok := p.proxy.tlsRateLimiters.Get(testLimitIP); ok {
		t.Fatal("unexpected rate limiter")
	}

	p.run(t, ctx)

	// Connections within the limit are accepted and become pre-header
	// connections.

	for i := 0; i < quantity; i++ {
		conn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		waitFor(t, "missing pre-header connection", func() bool {
			return p.proxy.preHeaderConnections.Load() == int64(i+1)
		})
	}

	// A check now reports that the limit is exceeded, without counting.
	// The pre-header connection count is incremented before the rate limit
	// is applied, so wait for the limit to be applied to both connections.

	waitFor(t, "unexpected no rate limit", func() bool {
		return !p.proxy.rateLimit(
			p.proxy.tlsRateLimiters, testLoopbackIP, quic.RateLimitCheck)
	})

	// The next connection is closed, and doesn't remain a pre-header
	// connection.

	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	expectClosed(t, conn)
	if p.proxy.preHeaderConnections.Load() != int64(quantity) {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}

	// The rejected connection is reported, once, in the final event counts.

	p.stop()

	counts, calls := p.receiver.getEventCounts()
	if calls != 1 ||
		counts.RejectedRateLimited != 1 ||
		counts.RejectedPaused != 0 ||
		counts.RejectedPreHeaderLimit != 0 ||
		counts.RejectedRelayLimit != 0 ||
		counts.PreHeaderFailures != 0 ||
		len(counts.IrregularConnections) != 0 {
		t.Fatalf("unexpected event counts: %d, %+v", calls, counts)
	}
	if p.proxy.preHeaderConnections.Load() != 0 {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}
}

// TestProxyPreHeaderLimit checks the limit on concurrent pre-header
// connections.
func TestProxyPreHeaderLimit(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	maxConcurrent := 1

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = &maxConcurrent
	})
	p.proxy.minUnauthenticatedConcurrent = 1
	limit := p.proxy.maxUnauthenticatedConcurrent()
	p.run(t, ctx)

	// Connections within the limit are accepted, and remain open while
	// the proxy waits for a header.

	conns := make([]net.Conn, 0, limit)
	for i := 0; i < limit; i++ {
		conn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
		waitFor(t, "missing pre-header connection", func() bool {
			return p.proxy.preHeaderConnections.Load() == int64(i+1)
		})
	}

	// The next connection is closed.

	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	expectClosed(t, conn)
	if p.proxy.preHeaderConnections.Load() != int64(limit) {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}

	// When a pre-header connection ends, another is accepted.

	conns[0].Close()
	waitFor(t, "pre-header connection not released", func() bool {
		return p.proxy.preHeaderConnections.Load() == int64(limit-1)
	})
	conn, err = net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitFor(t, "missing pre-header connection", func() bool {
		return p.proxy.preHeaderConnections.Load() == int64(limit)
	})

	p.stop()

	// The connection which was closed by its client failed before the
	// header.

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedPreHeaderLimit != 1 ||
		counts.RejectedRateLimited != 0 ||
		counts.PreHeaderFailures != 1 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
	if p.proxy.preHeaderConnections.Load() != 0 {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}
}

// TestProxyPassthroughRelayLimit checks the limit on concurrent TLS
// passthrough relays, and that relays are throttled.
func TestProxyPassthroughRelayLimit(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	maxConcurrent := 1
	bytesPerSecond := 50000

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = &maxConcurrent
		config.LimitUpstreamBytesPerSecond = bytesPerSecond
		config.LimitDownstreamBytesPerSecond = bytesPerSecond
	})
	p.proxy.minUnauthenticatedConcurrent = 1
	limit := p.proxy.maxUnauthenticatedConcurrent()
	p.run(t, ctx)

	// A TLS client without the obfuscation key is relayed to the passthrough
	// address, and completes its TLS handshake with the echo server there.

	dial := func() (net.Conn, error) {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		return tls.DialWithDialer(
			dialer, "tcp", p.address, &tls.Config{InsecureSkipVerify: true})
	}

	conns := make([]net.Conn, 0, limit)
	for i := 0; i < limit; i++ {
		conn, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	if p.proxy.passthroughRelays.Load() != int64(limit) {
		t.Fatalf("unexpected relays: %d", p.proxy.passthroughRelays.Load())
	}

	// Wait for the proxy's handlers for these connections to complete, so
	// that their counts are not affected by what follows.

	waitFor(t, "unexpected pre-header connections", func() bool {
		return p.proxy.preHeaderConnections.Load() == 0
	})

	// At the limit, the next client is closed in place of being relayed.

	conn, err := dial()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected relay")
	}
	if p.proxy.passthroughRelays.Load() != int64(limit) {
		t.Fatalf("unexpected relays: %d", p.proxy.passthroughRelays.Load())
	}

	// Relays don't remain pre-header connections or use client slots.

	waitFor(t, "unexpected pre-header connections", func() bool {
		return p.proxy.preHeaderConnections.Load() == 0
	})
	_, _, activeClients, _, _ := p.proxy.proxyLimits.GetCommonLimits()
	if activeClients != 0 {
		t.Fatalf("unexpected active clients: %d", activeClients)
	}

	// Relayed bytes are throttled. Without throttling, this echo completes
	// in milliseconds. With throttling, after an initial burst of one
	// second's worth of bytes, the remaining bytes take 3 seconds in each
	// direction.

	request := prng.Bytes(4 * bytesPerSecond)
	response := make([]byte, len(request))
	start := time.Now()
	go func() {
		_, _ = conns[0].Write(request)
	}()
	_, err = io.ReadFull(conns[0], response)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(request, response) {
		t.Fatal("unexpected echo response")
	}
	if elapsed := time.Since(start); elapsed < 2*time.Second {
		t.Fatalf("relay was not throttled: %v", elapsed)
	}

	// When a relay ends, another is allowed.

	conns[0].Close()
	waitFor(t, "relay not released", func() bool {
		return p.proxy.passthroughRelays.Load() == int64(limit-1)
	})
	conn, err = dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Stopping the proxy ends all relays. First, wait for the handlers, so
	// that each has counted its failure.

	waitFor(t, "unexpected pre-header connections", func() bool {
		return p.proxy.preHeaderConnections.Load() == 0
	})

	p.stop()

	waitFor(t, "relays not released", func() bool {
		return p.proxy.passthroughRelays.Load() == 0
	})

	// Each client was an irregular connection and failed before the header.

	counts, _ := p.receiver.getEventCounts()
	clients := int64(limit + 2)
	if counts.RejectedRelayLimit != 1 ||
		counts.PreHeaderFailures != clients ||
		len(counts.IrregularConnections) != 1 ||
		counts.IrregularConnections["invalid passthrough message"] != clients {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
}

// TestProxyEventCounts checks that event counts are reported periodically,
// and only when there are events to report.
func TestProxyEventCounts(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// The period is read only by Run, which has returned once the proxy is
	// stopped.
	previousPeriod := proxyEventCountsPeriod
	proxyEventCountsPeriod = 50 * time.Millisecond
	t.Cleanup(func() { proxyEventCountsPeriod = previousPeriod })

	p := newTestLimitsProxy(t, ctx, nil)
	p.run(t, ctx)

	// A connection is rejected while paused.

	p.proxy.Pause()
	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	expectClosed(t, conn)
	p.proxy.Resume()

	waitFor(t, "missing event counts", func() bool {
		counts, _ := p.receiver.getEventCounts()
		return counts.RejectedPaused == 1
	})

	// With no further events, there are no further reports.

	_, calls := p.receiver.getEventCounts()
	time.Sleep(4 * proxyEventCountsPeriod)
	_, nextCalls := p.receiver.getEventCounts()
	if nextCalls != calls {
		t.Fatalf("unexpected event counts calls: %d, %d", calls, nextCalls)
	}

	// An irregular connection is reported while the proxy is running.

	tlsConn, err := tls.Dial(
		"tcp", p.address, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()

	waitFor(t, "missing event counts", func() bool {
		counts, _ := p.receiver.getEventCounts()
		return counts.PreHeaderFailures == 1 &&
			counts.IrregularConnections["invalid passthrough message"] == 1
	})

	p.stop()

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedPaused != 1 ||
		counts.RejectedRateLimited != 0 ||
		counts.RejectedPreHeaderLimit != 0 ||
		counts.RejectedRelayLimit != 0 ||
		counts.PreHeaderFailures != 1 ||
		len(counts.IrregularConnections) != 1 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
}

// TestProxyRateLimitDisabled checks that a rate limit quantity of 0 disables
// the per-IP rate limit.
func TestProxyRateLimitDisabled(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	quantity := 0

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PerIPRateLimitQuantity = &quantity
		config.PerIPRateLimitInterval = "1h"
	})

	for i := 0; i < 10; i++ {
		if !p.proxy.rateLimit(
			p.proxy.tlsRateLimiters, testLimitIP, quic.RateLimitCount) {
			t.Fatal("unexpected rate limit")
		}
	}
}

// TestProxyQUICRateLimit checks that the per-IP rate limit is applied to
// QUIC connections, once each, before they are accepted; that the
// pre-header connection count includes QUIC connections; and that TLS and
// QUIC connections from one IP have separate limits, so that using up
// either limit leaves the other unaffected.
func TestProxyQUICRateLimit(t *testing.T) {

	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}

	for _, tlsFirst := range []bool{true, false} {
		name := "QUIC limit used up first"
		if tlsFirst {
			name = "TLS limit used up first"
		}
		t.Run(name, func(t *testing.T) {
			runTestProxyQUICRateLimit(t, tlsFirst)
		})
	}
}

func runTestProxyQUICRateLimit(t *testing.T, tlsFirst bool) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	packetConn, err := net.ListenUDP(
		"udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	quicAddr := packetConn.LocalAddr().(*net.UDPAddr)
	packetConn.Close()

	quantity := 2
	var obfuscationKey string

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PerIPRateLimitQuantity = &quantity
		config.PerIPRateLimitInterval = "1h"
		config.DialAddresses = append(
			config.DialAddresses,
			ProxyAddress{
				IPAddress: "127.0.0.1",
				Port:      quicAddr.Port,
				Protocol:  LIGHT_PROTOCOL_QUIC,
			})
		obfuscationKey = config.ObfuscationKey
	})
	p.run(t, ctx)

	// Dial a QUIC connection, from its own UDP socket, which presents the
	// obfuscation key and so passes the anti-probing check. The client does
	// not send a light proxy header.

	dial := func() (ietf_quic.Connection, error) {
		random, err := obfuscator.MakeTLSPassthroughMessage(
			true, obfuscationKey)
		if err != nil {
			return nil, err
		}
		packetConn, err := net.ListenUDP(
			"udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { packetConn.Close() })
		dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
		defer dialCancel()
		return ietf_quic.Dial(
			dialCtx,
			packetConn,
			quicAddr,
			&tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h3"},
				ServerName:         "www.example.org",
			},
			&ietf_quic.Config{
				Versions: []ietf_quic.Version{ietf_quic.Version1},
				GetClientHelloRandom: func() ([]byte, error) {
					return random, nil
				},
			})
	}

	// preHeaderConnections is the number of pre-header connections before
	// each step.
	preHeaderConnections := 0

	waitForPreHeaderConnection := func() {
		t.Helper()
		preHeaderConnections += 1
		waitFor(t, "missing pre-header connection", func() bool {
			return p.proxy.preHeaderConnections.Load() ==
				int64(preHeaderConnections)
		})
	}

	// Use up the TLS limit for this IP, with connections which don't
	// present the obfuscation key. The connections within the limit are
	// accepted, and the next is closed.

	useUpTLSLimit := func() {
		t.Helper()

		for i := 0; i < quantity; i++ {
			tcpConn, err := net.Dial("tcp", p.address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tcpConn.Close() })
			waitForPreHeaderConnection()
		}

		tcpConn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tcpConn.Close() })
		expectClosed(t, tcpConn)

		if p.proxy.rateLimit(
			p.proxy.tlsRateLimiters, testLoopbackIP, quic.RateLimitCheck) {
			t.Fatal("unexpected no rate limit")
		}
	}

	// Use up the QUIC limit for this IP. The connections within the limit
	// are accepted and become pre-header connections. Each is counted
	// against the limit once: if it were counted again when accepted, the
	// second would be rejected. The next connection is refused.

	useUpQUICLimit := func() {
		t.Helper()

		for i := 0; i < quantity; i++ {
			conn, err := dial()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.CloseWithError(0, "") })
			waitForPreHeaderConnection()
		}

		if p.proxy.rateLimit(
			p.proxy.quicRateLimiters, testLoopbackIP, quic.RateLimitCheck) {
			t.Fatal("unexpected no rate limit")
		}

		conn, err := dial()
		if err == nil {
			conn.CloseWithError(0, "")
			t.Fatal("unexpected dial success")
		}
	}

	// With one limit used up, the limit for the other ingress protocol is
	// unaffected.

	if tlsFirst {
		useUpTLSLimit()
		useUpQUICLimit()
	} else {
		useUpQUICLimit()
		useUpTLSLimit()
	}

	if p.proxy.preHeaderConnections.Load() != int64(2*quantity) {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}

	p.stop()

	// Both rejected connections are reported.

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedRateLimited != 2 ||
		counts.RejectedPreHeaderLimit != 0 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
	if p.proxy.preHeaderConnections.Load() != 0 {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}
}

// TestProxyPassthroughRelayHalfClose checks that a TLS passthrough relay
// whose client closes its write side continues, so that the passthrough
// target may still respond, and ends when the target closes.
func TestProxyPassthroughRelayHalfClose(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// The passthrough target reads until the client closes its write side,
	// and then responds and closes.

	response := []byte("passthrough response")

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	requests := make(chan []byte, 1)
	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		requests <- request
		_, _ = conn.Write(response)
	}()

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PassthroughAddress = targetListener.Addr().String()
	})
	p.run(t, ctx)

	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// This is not a TLS ClientHello, so the proxy switches to passthrough.
	request := []byte("GET / HTTP/1.1\r\n\r\n")
	_, err = conn.Write(request)
	if err != nil {
		t.Fatal(err)
	}
	err = conn.(*net.TCPConn).CloseWrite()
	if err != nil {
		t.Fatal(err)
	}

	// The target receives the client's data and the end of that data.

	select {
	case targetRequest := <-requests:
		if !bytes.Equal(targetRequest, request) {
			t.Fatalf("unexpected request: %q", targetRequest)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// The client receives the target's response, and then the relay ends
	// and the client conn is closed.

	err = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	clientResponse, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(clientResponse, response) {
		t.Fatalf("unexpected response: %q, %v", clientResponse, err)
	}

	waitFor(t, "relay not released", func() bool {
		return p.proxy.passthroughRelays.Load() == 0
	})
}

// TestProxyPassthroughRelayHalfCloseStalled checks that a TLS passthrough
// relay whose client stops reading and then closes its write side remains
// counted against the relay limit, so that such relays are not held open
// outside the limit.
func TestProxyPassthroughRelayHalfCloseStalled(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// The passthrough target sends continuously and never reads.

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	var targetConns atomic.Int64
	var targetBytes atomic.Int64
	go func() {
		for {
			conn, err := targetListener.Accept()
			if err != nil {
				return
			}
			targetConns.Add(1)
			go func() {
				defer conn.Close()
				data := make([]byte, 65536)
				for {
					n, err := conn.Write(data)
					targetBytes.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()

	maxConcurrent := 1

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = &maxConcurrent
		config.PassthroughAddress = targetListener.Addr().String()
	})
	p.proxy.minUnauthenticatedConcurrent = 1
	limit := p.proxy.maxUnauthenticatedConcurrent()

	waitFor(t, "relay goroutines still running", func() bool {
		return countRelayGoroutines() == 0
	})

	p.run(t, ctx)

	startRelay := func() *net.TCPConn {
		t.Helper()
		conn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		// This is not a TLS ClientHello, so the proxy switches to
		// passthrough.
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		return conn.(*net.TCPConn)
	}

	// As many clients as the relay limit each start a relay, stop reading,
	// and then close their write side.

	for i := 0; i < limit; i++ {

		client := startRelay()
		waitFor(t, "missing relay", func() bool {
			return targetConns.Load() == int64(i+1)
		})

		// Wait for the relay to block writing to the client, which is when
		// the target is no longer able to send. There is no event to wait
		// on, so poll for no progress.
		waitFor(t, "relay did not block", func() bool {
			sent := targetBytes.Load()
			time.Sleep(50 * time.Millisecond)
			return sent > 0 && targetBytes.Load() == sent
		})

		err = client.CloseWrite()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Each relay remains counted, so further clients are closed in place
	// of being relayed.

	for i := 0; i < 2; i++ {
		expectClosed(t, startRelay())
	}
	if p.proxy.passthroughRelays.Load() != int64(limit) ||
		targetConns.Load() != int64(limit) {
		t.Fatalf("unexpected relays: %d, %d",
			p.proxy.passthroughRelays.Load(), targetConns.Load())
	}

	// Stopping the proxy ends the relays.

	p.stop()

	waitFor(t, "relays not ended", func() bool {
		return p.proxy.passthroughRelays.Load() == 0 &&
			countRelayGoroutines() == 0
	})

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedRelayLimit != 2 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
}

// TestProxyRateLimitExpiry checks that an IP which keeps connecting remains
// limited to the configured rate, and is not given a new burst each
// interval.
func TestProxyRateLimitExpiry(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	quantity := 10
	interval := 500 * time.Millisecond
	intervals := 4

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PerIPRateLimitQuantity = &quantity
		config.PerIPRateLimitInterval = interval.String()
	})

	allowed := 0
	start := time.Now()
	for time.Since(start) < time.Duration(intervals)*interval {
		if p.proxy.rateLimit(
			p.proxy.tlsRateLimiters, testLimitIP, quic.RateLimitCount) {
			allowed += 1
		}
		time.Sleep(1 * time.Millisecond)
	}

	// The limit is an initial burst of quantity, and then quantity per
	// interval. If the rate limiter were replaced each interval, with a new
	// burst, nearly twice this number would be allowed.
	limit := quantity + intervals*quantity
	if allowed < limit-quantity || allowed > limit+quantity/2 {
		t.Fatalf("unexpected allowed count: %d, limit %d", allowed, limit)
	}
}

// TestProxyAcceptCheckOrder checks the order of the checks made when a
// connection is accepted: a connection rejected in the paused state or by
// the pre-header connection limit is not counted against its IP's rate
// limit.
func TestProxyAcceptCheckOrder(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	maxConcurrent := 1
	quantity := 1

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = &maxConcurrent
		config.PerIPRateLimitQuantity = &quantity
		config.PerIPRateLimitInterval = "1h"
	})
	p.proxy.minUnauthenticatedConcurrent = 1
	limit := p.proxy.maxUnauthenticatedConcurrent()

	// The rate limit allows one more connection than the pre-header
	// connection limit, which is known only once the proxy is created.
	p.proxy.rateLimitQuantity = limit + 1

	p.run(t, ctx)

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}

	waitForPreHeader := func(count int) {
		t.Helper()
		waitFor(t, "unexpected pre-header connections", func() bool {
			return p.proxy.preHeaderConnections.Load() == int64(count)
		})
	}

	isRateLimited := func() bool {
		return !p.proxy.rateLimit(
			p.proxy.tlsRateLimiters, testLoopbackIP, quic.RateLimitCheck)
	}

	// Reach the pre-header connection limit.

	conns := make([]net.Conn, 0, limit)
	for i := 0; i < limit; i++ {
		conns = append(conns, dial())
		waitForPreHeader(i + 1)
	}

	// Connections rejected by the pre-header connection limit are not
	// counted against the rate limit, which still allows one connection.

	for i := 0; i < 3; i++ {
		expectClosed(t, dial())
	}
	if isRateLimited() {
		t.Fatal("unexpected rate limit")
	}

	// A connection rejected in the paused state is counted as such, and
	// not against the pre-header connection limit or the rate limit.

	p.proxy.Pause()
	expectClosed(t, dial())
	p.proxy.Resume()
	if isRateLimited() {
		t.Fatal("unexpected rate limit")
	}

	// With a free pre-header slot, the connection the rate limit still
	// allows is accepted.

	conns[0].Close()
	waitForPreHeader(limit - 1)
	dial()
	waitForPreHeader(limit)
	waitFor(t, "unexpected no rate limit", isRateLimited)

	// The next connection, with a free pre-header slot, is rejected by the
	// rate limit, and doesn't hold a pre-header slot.

	conns[1].Close()
	waitForPreHeader(limit - 1)
	expectClosed(t, dial())
	if p.proxy.preHeaderConnections.Load() != int64(limit-1) {
		t.Fatalf("unexpected pre-header connections: %d",
			p.proxy.preHeaderConnections.Load())
	}

	p.stop()

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedPreHeaderLimit != 3 ||
		counts.RejectedPaused != 1 ||
		counts.RejectedRateLimited != 1 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
}

// TestProxyPassthroughRelayDialFailure checks that a TLS passthrough relay
// whose dial to the passthrough address fails does not remain counted
// against the relay limit.
func TestProxyPassthroughRelayDialFailure(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// Nothing listens at the passthrough address.

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	passthroughAddress := listener.Addr().String()
	listener.Close()

	maxConcurrent := 1

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.MaxConcurrent = &maxConcurrent
		config.PassthroughAddress = passthroughAddress
	})
	p.proxy.minUnauthenticatedConcurrent = 1
	limit := p.proxy.maxUnauthenticatedConcurrent()
	p.run(t, ctx)

	// More clients than the relay limit are each switched to passthrough,
	// and are closed when the dial fails.

	for i := 0; i < limit+2; i++ {
		conn, err := net.Dial("tcp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// This is not a TLS ClientHello.
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		expectClosed(t, conn)
		waitFor(t, "relay not released", func() bool {
			return p.proxy.passthroughRelays.Load() == 0
		})
	}

	p.stop()

	counts, _ := p.receiver.getEventCounts()
	if counts.RejectedRelayLimit != 0 {
		t.Fatalf("unexpected event counts: %+v", counts)
	}
}

// TestProxyPassthroughRelayStopDuringDial checks that, when the proxy stops
// while a TLS passthrough relay's dial is in progress, the conn is closed
// once the dial completes, and the relay does not remain counted.
func TestProxyPassthroughRelayStopDuringDial(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// The proxy's own dialer, which this test holds up, is used only for a
	// passthrough address that is not loopback, so the passthrough target
	// listens on a local address that is not loopback.

	var localIP net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if ok && ipNet.IP.To4() != nil &&
			!ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
			localIP = ipNet.IP
			break
		}
	}
	if localIP == nil {
		t.Skip("no local address that is not loopback")
	}
	targetListener, err := net.Listen(
		"tcp", net.JoinHostPort(localIP.String(), "0"))
	if err != nil {
		t.Skipf("listen failed: %v", err)
	}
	defer targetListener.Close()

	// The target reports when the conn from the proxy is closed.
	targetConnClosed := make(chan struct{})
	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
		close(targetConnClosed)
	}()

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PassthroughAddress = targetListener.Addr().String()
	})

	// Hold up the dial to the passthrough address until released.
	dialing := make(chan struct{}, 1)
	release := make(chan struct{})
	p.proxy.dialer.Control = func(_, _ string, _ syscall.RawConn) error {
		dialing <- struct{}{}
		<-release
		return nil
	}

	p.run(t, ctx)

	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// This is not a TLS ClientHello.
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-dialing:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if p.proxy.passthroughRelays.Load() != 1 {
		t.Fatalf("unexpected relays: %d", p.proxy.passthroughRelays.Load())
	}

	// Stop the proxy while the dial is in progress, and then let the dial
	// complete.

	p.stop()
	close(release)

	select {
	case <-targetConnClosed:
	case <-ctx.Done():
		t.Fatal("conn to passthrough address was not closed")
	}
	waitFor(t, "relay not released", func() bool {
		return p.proxy.passthroughRelays.Load() == 0
	})
}

// TestProxyPreHeaderStopStress checks that no pre-header connection remains
// counted after the proxy stops while connections are being accepted. A
// connection accepted while the proxy is stopping is closed without being
// handled. This case cannot be produced deterministically, so the test
// stops the proxy at an arbitrary point while clients are connecting.
func TestProxyPreHeaderStopStress(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	for i := 0; i < 10; i++ {

		p := newTestLimitsProxy(t, ctx, nil)
		p.run(t, ctx)

		stopDialing := make(chan struct{})
		var dialers sync.WaitGroup
		var connsMutex sync.Mutex
		var conns []net.Conn
		for j := 0; j < 4; j++ {
			dialers.Add(1)
			go func() {
				defer dialers.Done()
				for {
					select {
					case <-stopDialing:
						return
					default:
					}
					conn, err := net.Dial("tcp", p.address)
					if err != nil {
						return
					}
					connsMutex.Lock()
					conns = append(conns, conn)
					connsMutex.Unlock()
				}
			}()
		}

		waitFor(t, "missing pre-header connections", func() bool {
			return p.proxy.preHeaderConnections.Load() >= 10
		})

		p.stop()

		close(stopDialing)
		dialers.Wait()
		for _, conn := range conns {
			conn.Close()
		}

		if p.proxy.preHeaderConnections.Load() != 0 {
			t.Fatalf("unexpected pre-header connections: %d",
				p.proxy.preHeaderConnections.Load())
		}
	}
}

// TestSelectMaxUnauthenticatedConcurrent checks the limits that are selected
// for a range of max clients values: that each is one of the round values
// in its range; that the selection for an obfuscation key does not change;
// and that different obfuscation keys select different limits.
func TestSelectMaxUnauthenticatedConcurrent(t *testing.T) {

	for _, testCase := range []struct {
		maxClients int
		minLimit   int
		expected   []int
	}{
		{
			1, 1,
			[]int{8, 10, 12, 15, 16},
		},
		{
			7, 1000,
			[]int{1000, 1024, 1200, 1250, 1500, 1536, 1600, 1800, 2000},
		},
		{
			125, 1000,
			[]int{1000, 1024, 1200, 1250, 1500, 1536, 1600, 1800, 2000},
		},
		{
			1000, 1000,
			[]int{8000, 8192, 10000, 12000, 12288, 12500, 15000, 16000},
		},
		{
			5000, 1000,
			[]int{40000, 49152, 50000, 60000, 65536, 80000},
		},
		{
			maxConcurrentLimit, 1000,
			[]int{125000, 131072, 150000, 160000, 180000, 196608,
				200000, 250000},
		},
		{
			math.MaxInt, 1000,
			[]int{125000, 131072, 150000, 160000, 180000, 196608,
				200000, 250000},
		},
		{
			-1, 1000,
			[]int{1000, 1024, 1200, 1250, 1500, 1536, 1600, 1800, 2000},
		},
	} {
		selected := make(map[int]bool)
		for i := 0; i < 1000; i++ {
			obfuscationKey := prng.HexString(32)
			limit := selectMaxUnauthenticatedConcurrent(
				obfuscationKey, testCase.maxClients, testCase.minLimit)
			if !slices.Contains(testCase.expected, limit) {
				t.Fatalf("unexpected limit for max clients %d: %d",
					testCase.maxClients, limit)
			}
			if selectMaxUnauthenticatedConcurrent(
				obfuscationKey,
				testCase.maxClients,
				testCase.minLimit) != limit {
				t.Fatalf("unexpected limit change")
			}
			selected[limit] = true
		}

		// With this many obfuscation keys, every value is selected.
		if len(selected) != len(testCase.expected) {
			t.Fatalf("unexpected limits for max clients %d: %v",
				testCase.maxClients, selected)
		}
	}
}

// TestProxyPassthroughRelayClientReset checks that a TLS passthrough relay
// ends, and its conn to the passthrough address is closed, when its client
// conn fails, as when the client resets the connection, while the
// passthrough target remains idle.
func TestProxyPassthroughRelayClientReset(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
	defer cancel()

	// The passthrough target reads, and never responds or closes.

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	targetReceived := make(chan struct{})
	targetReadEnded := make(chan struct{})
	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 1024)
		_, err = conn.Read(buffer)
		if err != nil {
			return
		}
		close(targetReceived)
		_, _ = io.Copy(io.Discard, conn)
		close(targetReadEnded)
		<-ctx.Done()
	}()

	p := newTestLimitsProxy(t, ctx, func(config *ProxyConfig) {
		config.PassthroughAddress = targetListener.Addr().String()
	})
	p.run(t, ctx)

	conn, err := net.Dial("tcp", p.address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// This is not a TLS ClientHello, so the proxy switches to passthrough.
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-targetReceived:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if p.proxy.passthroughRelays.Load() != 1 {
		t.Fatalf("unexpected relays: %d", p.proxy.passthroughRelays.Load())
	}

	// Reset the client conn, in place of closing its write side.
	err = conn.(*net.TCPConn).SetLinger(0)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	// The relay ends, without the target closing. The relay remains counted
	// until its conn to the target is closed.

	select {
	case <-targetReadEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("conn to passthrough address was not closed")
	}
	waitFor(t, "relay not released", func() bool {
		return p.proxy.passthroughRelays.Load() == 0
	})
}

// TestGetRateLimitAddr checks the rate limit IP for TCP peer addresses, and
// that getting it does not allocate.
func TestGetRateLimitAddr(t *testing.T) {

	for _, testCase := range []struct {
		addr     net.Addr
		expected string
	}{
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1").To4(), Port: 1}, "192.0.2.1"},
		// An IPv4 address in its 16 byte form.
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}, "192.0.2.1"},
		// IPv6 addresses are rate limited by /56.
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2ff::1"), Port: 1}, "2001:db8:1:200::"},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 1}, "fe80::"},
		{&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}, "192.0.2.1"},
	} {
		limitIP, ok := getRateLimitAddr(testCase.addr)
		if !ok || limitIP != netip.MustParseAddr(testCase.expected) {
			t.Fatalf("unexpected rate limit IP for %s: %s, %v",
				testCase.addr, limitIP, ok)
		}
	}

	_, ok := getRateLimitAddr(&net.TCPAddr{})
	if ok {
		t.Fatal("unexpected rate limit IP")
	}

	addr := net.Addr(&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2ff::1"), Port: 1})
	allocs := testing.AllocsPerRun(100, func() {
		_, _ = getRateLimitAddr(addr)
	})
	if allocs != 0 {
		t.Fatalf("unexpected allocations: %v", allocs)
	}
}
