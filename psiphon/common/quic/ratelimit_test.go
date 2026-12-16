//go:build !PSIPHON_DISABLE_QUIC
// +build !PSIPHON_DISABLE_QUIC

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

package quic

import (
	"context"
	std_errors "errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	tls "github.com/Psiphon-Labs/psiphon-tls"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/obfuscator"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	ietf_quic "github.com/Psiphon-Labs/quic-go"
	"github.com/Psiphon-Labs/quic-go/logging"
)

// testRateLimit is a Listen rate limit callback that allows a fixed number
// of connections in total.
type testRateLimit struct {
	mutex sync.Mutex

	// When checkAlwaysAllows is set, a check never reports that the limit is
	// exceeded, as when connections are counted between a check and the
	// completion of the handshake that follows it.
	checkAlwaysAllows bool
	limit             int
	used              int
	checks            int
	refusals          int
	refusedCounts     int
	lastIP            netip.Addr
}

func (r *testRateLimit) getLastIP() netip.Addr {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.lastIP
}

func (r *testRateLimit) rateLimit(ip netip.Addr, action RateLimitAction) bool {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.lastIP = ip
	switch action {
	case RateLimitCheck:
		r.checks += 1
		return r.checkAlwaysAllows || r.used < r.limit
	case RateLimitRefuse:
		allowed := r.checkAlwaysAllows || r.used < r.limit
		if !allowed {
			r.refusals += 1
		}
		return allowed
	}
	if r.used >= r.limit {
		r.refusedCounts += 1
		return false
	}
	r.used += 1
	return true
}

// get returns the number of connections counted, the number of
// RateLimitCheck calls, the number of connections refused before their
// handshake, and the number refused when counted.
func (r *testRateLimit) get() (int, int, int, int) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.used, r.checks, r.refusals, r.refusedCounts
}

// TestQUICRateLimit checks the Listen rate limit callback: that each
// connection is counted once; that a peer which has exceeded its limit is
// required to validate its source address and is then refused before its
// handshake; and that a connection which exceeds the limit only when its
// handshake completes is closed and is not returned from Accept.
func TestQUICRateLimit(t *testing.T) {

	for _, checkAlwaysAllows := range []bool{false, true} {
		name := "refused before handshake"
		if checkAlwaysAllows {
			name = "closed after handshake"
		}
		t.Run(name, func(t *testing.T) {
			runTestQUICRateLimit(t, checkAlwaysAllows)
		})
	}
}

func runTestQUICRateLimit(t *testing.T, checkAlwaysAllows bool) {

	var quicVersion string
	for v := range supportedVersionNumbers {
		if isIETF(v) && !isObfuscated(v) && !isClientHelloRandomized(v) {
			quicVersion = v
			break
		}
	}
	if quicVersion == "" {
		t.Fatalf("missing QUIC version")
	}

	obfuscationKey := prng.HexString(32)

	rateLimit := &testRateLimit{limit: 2, checkAlwaysAllows: checkAlwaysAllows}

	listener, err := Listen(
		nil,
		func(string, error, common.LogFields) {},
		"127.0.0.1:0",
		nil,
		false,
		0,
		obfuscationKey,
		nil,
		nil,
		false,
		false,
		false,
		rateLimit.rateLimit)
	if err != nil {
		t.Fatalf("Listen failed: %s", err)
	}
	defer listener.Close()

	serverAddress := listener.Addr().String()

	remoteAddr, err := net.ResolveUDPAddr("udp", serverAddress)
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %s", err)
	}

	// Accept runs continuously, as it does in a server. A connection that
	// exceeds the limit when its handshake completes is closed within
	// Accept.

	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	dial := func() (net.Conn, error) {

		ctx, cancelFunc := context.WithTimeout(
			context.Background(), 5*time.Second)
		defer cancelFunc()

		packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, errors.Trace(err)
		}

		obfuscationPaddingSeed, err := prng.NewSeed()
		if err != nil {
			return nil, errors.Trace(err)
		}

		return Dial(
			ctx,
			packetConn,
			remoteAddr,
			"127.0.0.1",
			quicVersion,
			nil,
			obfuscationKey,
			obfuscationPaddingSeed,
			nil,
			false,
			0,
			true,
			false,
			"",
			common.WrapClientSessionCache(
				tls.NewLRUClientSessionCache(0), "localhost"))
	}

	waitAccepted := func() net.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case <-time.After(5 * time.Second):
			t.Fatalf("missing accepted connection")
		}
		return nil
	}

	// Connections within the limit are accepted, and each is counted once.

	for i := 0; i < rateLimit.limit; i++ {
		conn, err := dial()
		if err != nil {
			t.Fatalf("dial failed: %s", err)
		}
		defer conn.Close()
		serverConn := waitAccepted()
		defer serverConn.Close()
	}

	used, checks, refusals, refusedCounts := rateLimit.get()
	if used != rateLimit.limit || checks != rateLimit.limit ||
		refusals != 0 || refusedCounts != 0 {
		t.Fatalf(
			"unexpected rate limit state: %d used, %d checks, %d, %d refused",
			used, checks, refusals, refusedCounts)
	}

	metrics := listener.(*Listener).GetQUICCounterMetrics()
	if metrics["quic_source_address_validation_count"].(int64) != 0 ||
		metrics["quic_limited_flow_count"].(int64) != 0 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	// The next connection exceeds the limit.

	conn, err := dial()

	if !checkAlwaysAllows {

		// The check reports that the limit is exceeded, so the peer must
		// validate its source address, and its validated Initial is then
		// refused, before its handshake.

		if err == nil {
			conn.Close()
			t.Fatalf("unexpected dial success")
		}

		metrics = listener.(*Listener).GetQUICCounterMetrics()
		if metrics["quic_source_address_validation_count"].(int64) < 1 ||
			metrics["quic_limited_flow_count"].(int64) < 1 {
			t.Fatalf("unexpected metrics: %+v", metrics)
		}

	} else {

		// The check allows the Initial, so the handshake proceeds without
		// source address validation, and the limit is found to be exceeded
		// when the handshake completes. The server closes the connection.

		if err != nil {
			t.Fatalf("dial failed: %s", err)
		}
		defer conn.Close()

		err = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatalf("SetReadDeadline failed: %s", err)
		}
		_, err = conn.Read(make([]byte, 1))
		var netErr net.Error
		if err == nil || (std_errors.As(err, &netErr) && netErr.Timeout()) {
			t.Fatalf("connection was not closed: %v", err)
		}

		metrics = listener.(*Listener).GetQUICCounterMetrics()
		if metrics["quic_source_address_validation_count"].(int64) != 0 ||
			metrics["quic_limited_flow_count"].(int64) != 1 {
			t.Fatalf("unexpected metrics: %+v", metrics)
		}
	}

	// The connection is refused once, and is not counted against the limit:
	// before its handshake when the check reports that the limit is
	// exceeded, and otherwise when it is counted.

	used, _, refusals, refusedCounts = rateLimit.get()
	if used != rateLimit.limit ||
		(!checkAlwaysAllows && (refusals < 1 || refusedCounts != 0)) ||
		(checkAlwaysAllows && (refusals != 0 || refusedCounts != 1)) {
		t.Fatalf(
			"unexpected rate limit state: %d used, %d, %d refused",
			used, refusals, refusedCounts)
	}

	// The connection that exceeded the limit is not returned from Accept.

	select {
	case <-accepted:
		t.Fatalf("unexpected accepted connection")
	default:
	}

	// Only the accepted connections remain established, and no handshake
	// count is leaked. The peer that exceeded the limit may remain pending
	// until it is reaped.

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, responded, unestablished, handshakes := getPeerCounts(listener)
		if responded == rateLimit.limit && unestablished == 0 && handshakes == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected peer counts: %s", peerCountsString(listener))
		}
		time.Sleep(10 * time.Millisecond)
	}

	obfuscatedConn := listener.(*Listener).packetConn.ObfuscatedPacketConn
	obfuscatedConn.peerModesMutex.Lock()
	rateLimitedConnections := len(obfuscatedConn.rateLimitedConnections)
	obfuscatedConn.peerModesMutex.Unlock()
	if rateLimitedConnections != 0 {
		t.Fatalf("unexpected rate limited connections: %d",
			rateLimitedConnections)
	}
}

// TestQUICRateLimitCallbacks calls the admission and connection tracer
// callbacks directly, and checks which rate limit calls are made: that the
// calls made before a handshake only check the limit, including for an
// address validated Initial, whose address validation token may be replayed
// with a spoofed source address; that only a completed handshake is counted,
// once; and that the calls are made with the rate limit IP of the peer.
func TestQUICRateLimitCallbacks(t *testing.T) {

	rateLimit := &testRateLimit{limit: 1}

	listener, err := Listen(
		nil,
		func(string, error, common.LogFields) {},
		"127.0.0.1:0",
		nil,
		false,
		0,
		prng.HexString(32),
		nil,
		nil,
		false,
		false,
		false,
		rateLimit.rateLimit)
	if err != nil {
		t.Fatalf("Listen failed: %s", err)
	}
	defer listener.Close()

	obfuscatedConn := listener.(*Listener).packetConn.ObfuscatedPacketConn

	addPeer := func(udpAddr *net.UDPAddr) {
		obfuscatedConn.peerModesMutex.Lock()
		defer obfuscatedConn.peerModesMutex.Unlock()
		obfuscatedConn.peers[peerPending][peerAddress(udpAddr)] =
			&peerMode{isIETF: true, lastPacketTime: time.Now()}
	}

	startHandshake := func(
		udpAddr *net.UDPAddr,
		validated bool) (*logging.ConnectionTracer, error) {

		connConfig, err := obfuscatedConn.handshakeStarted(
			&ietf_quic.Config{},
			&ietf_quic.ClientHelloInfo{
				RemoteAddr: udpAddr, AddrVerified: validated})
		if err != nil {
			return nil, err
		}
		return connConfig.Tracer(
			context.Background(),
			logging.PerspectiveServer,
			ietf_quic.ConnectionID{}), nil
	}

	addr4 := net.UDPAddrFromAddrPort(
		netip.MustParseAddrPort("192.0.2.1:1001"))
	addr6 := net.UDPAddrFromAddrPort(
		netip.MustParseAddrPort("[2001:db8:1:2ff::1]:1002"))
	ip4 := netip.MustParseAddr("192.0.2.1")
	// IPv6 addresses are rate limited by /56.
	ip6 := netip.MustParseAddr("2001:db8:1:200::")
	addPeer(addr4)
	addPeer(addr6)

	// The source address validation check only checks the limit, with the
	// rate limit IP of the peer.

	if obfuscatedConn.verifySourceAddress(addr4) ||
		rateLimit.getLastIP() != ip4 {
		t.Fatalf("unexpected check: %s", rateLimit.getLastIP())
	}
	if obfuscatedConn.verifySourceAddress(addr6) ||
		rateLimit.getLastIP() != ip6 {
		t.Fatalf("unexpected check: %s", rateLimit.getLastIP())
	}
	used, checks, refusals, refusedCounts := rateLimit.get()
	if used != 0 || checks != 2 || refusals != 0 || refusedCounts != 0 {
		t.Fatalf("unexpected rate limit state: %d, %d, %d, %d",
			used, checks, refusals, refusedCounts)
	}

	// A handshake that fails is not counted, whether or not its Initial was
	// address validated.

	for _, validated := range []bool{false, true} {
		tracer, err := startHandshake(addr4, validated)
		if err != nil {
			t.Fatalf("handshakeStarted failed: %s", err)
		}
		tracer.ClosedConnection(nil)
	}
	used, _, _, _ = rateLimit.get()
	if used != 0 {
		t.Fatalf("unexpected rate limit state: %d used", used)
	}

	// An address validated Initial is not counted when its handshake
	// starts. It is counted once, with its rate limit IP, when its
	// handshake completes, and not again when the connection closes.

	tracer, err := startHandshake(addr6, true)
	if err != nil {
		t.Fatalf("handshakeStarted failed: %s", err)
	}
	used, _, _, _ = rateLimit.get()
	if used != 0 {
		t.Fatalf("unexpected rate limit state: %d used", used)
	}
	tracer.ChoseALPN("")
	used, _, _, _ = rateLimit.get()
	if used != 1 || rateLimit.getLastIP() != ip6 {
		t.Fatalf("unexpected rate limit state: %d used, %s",
			used, rateLimit.getLastIP())
	}
	tracer.ClosedConnection(nil)
	used, _, _, refusedCounts = rateLimit.get()
	if used != 1 || refusedCounts != 0 {
		t.Fatalf("unexpected rate limit state: %d used, %d refused",
			used, refusedCounts)
	}

	// The limit is now exceeded. The source address validation check
	// requires validation, and a validated Initial is refused before its
	// handshake, leaving no handshake counts.

	if !obfuscatedConn.verifySourceAddress(addr4) {
		t.Fatalf("unexpected source address validation not required")
	}
	_, err = startHandshake(addr4, true)
	if err == nil {
		t.Fatalf("unexpected handshake start")
	}
	_, _, refusals, _ = rateLimit.get()
	if refusals != 1 {
		t.Fatalf("unexpected rate limit state: %d refusals", refusals)
	}
	obfuscatedConn.peerModesMutex.Lock()
	handshakesByIP := len(obfuscatedConn.concurrentHandshakesByIP)
	obfuscatedConn.peerModesMutex.Unlock()
	if handshakesByIP != 0 ||
		obfuscatedConn.concurrentHandshakeCount.Load() != 0 {
		t.Fatalf("unexpected handshake counts")
	}

	metrics := listener.(*Listener).GetQUICCounterMetrics()
	if metrics["quic_source_address_validation_count"].(int64) != 1 ||
		metrics["quic_limited_flow_count"].(int64) != 1 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}
}

// TestQUICRateLimitSharedSocket checks that, when several connections from
// one peer address exceed the limit as their handshakes complete, as when
// one client UDP socket carries several connections, exactly the
// connections within the limit are returned from Accept.
func TestQUICRateLimitSharedSocket(t *testing.T) {

	limit := 2
	connections := 8

	// Every check allows, as when the handshakes are in flight together.
	rateLimit := &testRateLimit{limit: limit, checkAlwaysAllows: true}

	obfuscationKey := prng.HexString(32)

	listener, err := Listen(
		nil,
		func(string, error, common.LogFields) {},
		"127.0.0.1:0",
		nil,
		false,
		0,
		obfuscationKey,
		nil,
		nil,
		false,
		false,
		false,
		rateLimit.rateLimit)
	if err != nil {
		t.Fatalf("Listen failed: %s", err)
	}
	defer listener.Close()

	remoteAddr, err := net.ResolveUDPAddr("udp", listener.Addr().String())
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %s", err)
	}

	accepted := make(chan net.Conn, connections)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	udpConn, err := net.ListenUDP(
		"udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP failed: %s", err)
	}
	transport := &ietf_quic.Transport{Conn: udpConn}
	defer func() {
		transport.Close()
		udpConn.Close()
	}()

	dialErrors := make(chan error, connections)
	for i := 0; i < connections; i++ {
		go func() {
			ctx, cancelFunc := context.WithTimeout(
				context.Background(), 5*time.Second)
			defer cancelFunc()
			_, err := transport.Dial(
				ctx,
				remoteAddr,
				&tls.Config{
					InsecureSkipVerify: true,
					NextProtos:         []string{getALPN(ietfQUIC1VersionNumber)},
					ServerName:         "localhost",
				},
				&ietf_quic.Config{
					Versions: []ietf_quic.Version{ietf_quic.Version1},
					GetClientHelloRandom: func() ([]byte, error) {
						return obfuscator.MakeTLSPassthroughMessage(
							true, obfuscationKey)
					},
				})
			dialErrors <- err
		}()
	}
	for i := 0; i < connections; i++ {
		err := <-dialErrors
		if err != nil {
			t.Fatalf("dial failed: %s", err)
		}
	}

	// Every connection completes its handshake and is counted or refused.

	deadline := time.Now().Add(5 * time.Second)
	for {
		used, _, _, refusedCounts := rateLimit.get()
		if used == limit && refusedCounts == connections-limit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected rate limit state: %d used, %d refused",
				used, refusedCounts)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Only the connections within the limit are returned from Accept. There
	// is no event for a connection not being returned, so wait for a period
	// in which none is.

	returned := 0
	for done := false; !done; {
		select {
		case <-accepted:
			returned += 1
		case <-time.After(1 * time.Second):
			done = true
		}
	}
	if returned != limit {
		t.Fatalf("unexpected accepted connections: %d", returned)
	}
}

// TestQUICRateLimitedConnectionClosed checks that the record of a
// connection which exceeded the limit when its handshake completed is
// removed when the connection closes without being returned from Accept, as
// when quic-go's accept queue is full.
func TestQUICRateLimitedConnectionClosed(t *testing.T) {

	// Every check allows, and no connection is within the limit.
	rateLimit := &testRateLimit{limit: 0, checkAlwaysAllows: true}

	listener, err := Listen(
		nil,
		func(string, error, common.LogFields) {},
		"127.0.0.1:0",
		nil,
		false,
		0,
		prng.HexString(32),
		nil,
		nil,
		false,
		false,
		false,
		rateLimit.rateLimit)
	if err != nil {
		t.Fatalf("Listen failed: %s", err)
	}
	defer listener.Close()

	obfuscatedConn := listener.(*Listener).packetConn.ObfuscatedPacketConn

	udpAddr := net.UDPAddrFromAddrPort(
		netip.MustParseAddrPort("192.0.2.1:1001"))
	obfuscatedConn.peerModesMutex.Lock()
	obfuscatedConn.peers[peerPending][peerAddress(udpAddr)] =
		&peerMode{isIETF: true, lastPacketTime: time.Now()}
	obfuscatedConn.peerModesMutex.Unlock()

	rateLimitedConnections := func() int {
		obfuscatedConn.peerModesMutex.Lock()
		defer obfuscatedConn.peerModesMutex.Unlock()
		return len(obfuscatedConn.rateLimitedConnections)
	}

	connConfig, err := obfuscatedConn.handshakeStarted(
		&ietf_quic.Config{},
		&ietf_quic.ClientHelloInfo{RemoteAddr: udpAddr})
	if err != nil {
		t.Fatalf("handshakeStarted failed: %s", err)
	}

	// quic-go provides the connection's tracing ID in this context.
	tracingID := ietf_quic.ConnectionTracingID(1001)
	tracer := connConfig.Tracer(
		context.WithValue(
			context.Background(), ietf_quic.ConnectionTracingKey, tracingID),
		logging.PerspectiveServer,
		ietf_quic.ConnectionID{})

	// The connection exceeds the limit when its handshake completes, and is
	// recorded.

	tracer.ChoseALPN("")
	_, _, _, refusedCounts := rateLimit.get()
	if refusedCounts != 1 || rateLimitedConnections() != 1 {
		t.Fatalf("unexpected state: %d refused, %d recorded",
			refusedCounts, rateLimitedConnections())
	}

	// The record is removed when the connection closes.

	tracer.ClosedConnection(nil)
	if rateLimitedConnections() != 0 {
		t.Fatalf("unexpected rate limited connections: %d",
			rateLimitedConnections())
	}
	if obfuscatedConn.takeRateLimitedConnection(tracingID) {
		t.Fatalf("unexpected rate limited connection")
	}
}
