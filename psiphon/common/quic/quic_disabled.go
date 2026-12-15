//go:build PSIPHON_DISABLE_QUIC
// +build PSIPHON_DISABLE_QUIC

/*
 * Copyright (c) 2020, Psiphon Inc.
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
	"net"
	"net/http"
	"net/netip"
	"time"

	tls "github.com/Psiphon-Labs/psiphon-tls"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/obfuscator"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/transforms"
)

// Enabled indicates if QUIC functionality is enabled.
func Enabled() bool {
	return false
}

func GQUICEnabled() bool {
	return false
}

// Listener is a stub for the server QUIC listener; Listen never returns one.
// See the declarations in quic.go.
type RateLimitAction int

const (
	RateLimitCheck RateLimitAction = iota
	RateLimitRefuse
	RateLimitCount
)

type RateLimit func(ip netip.Addr, action RateLimitAction) bool

type Listener struct {
	net.Listener
}

func (listener *Listener) GetQUICCounterMetrics() common.LogFields {
	return nil
}

func Listen(
	_ common.Logger,
	_ func(string, error, common.LogFields),
	_ string,
	_ net.PacketConn,
	_ bool,
	_ int,
	_ string,
	_ *obfuscator.SeedHistory,
	_ *tls.Certificate,
	_ bool,
	_ bool,
	_ bool,
	_ RateLimit) (net.Listener, error) {

	return nil, errors.TraceNew("operation is not enabled")
}

func Dial(
	_ context.Context,
	_ net.PacketConn,
	_ *net.UDPAddr,
	_ string,
	_ string,
	_ *prng.Seed,
	_ string,
	_ *prng.Seed,
	_ *transforms.ObfuscatorSeedTransformerParameters,
	_ bool,
	_ int,
	_ bool,
	_ bool,
	_ string,
	_ *common.TLSClientSessionCacheWrapper) (net.Conn, error) {

	return nil, errors.TraceNew("operation is not enabled")
}

type Conn struct {
	net.Conn
}

func (*Conn) GracefulShutdown(_ time.Duration) {
}

func (*Conn) AcceptStream(_ context.Context) error {
	return errors.TraceNew("operation is not enabled")
}

func (*Conn) ExportKeyingMaterial(
	_ string, _ []byte, _ int) ([]byte, error) {

	return nil, errors.TraceNew("operation is not enabled")
}

func (*Conn) GetTLSConnectionState() (tls.ConnectionState, error) {
	return tls.ConnectionState{}, errors.TraceNew("operation is not enabled")
}

type QUICTransporter struct {
}

func (t *QUICTransporter) SetRequestContext(ctx context.Context) {
}

func (t *QUICTransporter) CloseIdleConnections() {
}

func (t *QUICTransporter) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	return nil, errors.TraceNew("operation is not enabled")
}

func NewQUICTransporter(
	_ context.Context,
	_ func(string),
	_ func(ctx context.Context) (net.PacketConn, *net.UDPAddr, error),
	_ string,
	_ string,
	_ *prng.Seed,
	_ bool,
	_ bool,
	_ *common.TLSClientSessionCacheWrapper) (*QUICTransporter, error) {

	return nil, errors.TraceNew("operation is not enabled")
}

func IsIETFErrorIndicatingClosed(_ error) bool {
	return false
}
