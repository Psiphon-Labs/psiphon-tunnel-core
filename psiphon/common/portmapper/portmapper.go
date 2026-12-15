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

// Package portmapper is a UDP port mapping client. It currently allows for
// mapping over NAT-PMP, UPnP, and PCP.
//
// This package is a hard fork of Tailscale's net/portmapper, copied from
// tailscale v1.98.5:
//
//	https://github.com/tailscale/tailscale/tree/v1.98.5/net/portmapper
//
// It also carries these later upstream fixes: 91d10d38 (query the UPnP
// external IP before creating a mapping), 7f9de91e, 8b3b8f12, 2578d08e and
// b7a3b1b2 (PCP nonces and releases), and bbc09979 (UPnP root device fetch
// timeout).
//
// The fork exists so that Psiphon can:
//
//   - Bind the port mapping client's UPnP/NAT-PMP/PCP discovery and control
//     sockets to a caller-chosen network interface on every platform, via a
//     per-Client BindToDevice hook (see Config.BindToDevice), rather than
//     Tailscale's process-global tailscale.com/net/netns hooks (e.g.
//     netns.SetAndroidProtectFunc). This is required for split-interface
//     proxies that bind upstream and downstream ports to different devices.
//
//   - Probe the network for port mapping services once and then create many
//     independent port mappings that reuse the probe result, via Client.Clone,
//     rather than re-probing for every mapping.
//
//   - Create a mapping by trying every protocol in turn, starting with the
//     ones the probe found, and report the outcome of every attempt (see
//     Config.OnMappingOutcome). The upstream client chooses one path from the
//     age of its last probe, which suits a caller that probes continuously.
//
//   - Keep what a probe learned until the network changes, rather than for
//     a fixed time, and find out whether the network actually grants
//     mappings by asking for a trial one (see Client.Verify).
//
//   - Send every UPnP HTTP request to the gateway, whatever host a redirect
//     or the gateway's device description names, so that a gateway cannot
//     direct requests to other hosts.
//
//   - Unlink the code from Tailscale-internal boilerplate dependencies
//     (netns, netmon, eventbus, clientmetric, logger, and others), copying
//     only what is strictly necessary.
//
// The original Tailscale code is licensed as follows:
//
//	Copyright (c) Tailscale Inc & contributors
//	SPDX-License-Identifier: BSD-3-Clause
package portmapper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	ErrNoPortMappingServices = errors.New("no port mapping services were found")
	ErrGatewayRange          = errors.New("skipping portmap; gateway range likely lacks support")
	ErrGatewayIPv6           = errors.New("skipping portmap; no IPv6 support for portmapping")
	ErrPortMappingDisabled   = errors.New("port mapping is disabled")
)

// errMappingInvalidated is returned (wrapped in NoMappingError) when the
// client was closed, or the mapping invalidated by a reconfiguration or
// gateway change, while a create was in flight. A mapping the gateway did
// create is released rather than published.
var errMappingInvalidated = errors.New("port mapping invalidated during creation")

// errProbeInvalidated is returned by Probe when the discovery state was
// reset, by Close or by a gateway or address change, while the probe was in
// flight. Its result describes a network the client is no longer on.
var errProbeInvalidated = errors.New("port mapping discovery invalidated during probe")

// ProbeResult is the result of a portmapper probe, saying which port mapping
// protocols were discovered. It replaces tailscale.com/net/portmapper/
// portmappertype.ProbeResult.
type ProbeResult struct {
	PCP  bool
	PMP  bool
	UPnP bool
}

// MapProtocol selects the transport protocol (UDP or TCP) that a port mapping
// forwards. The zero value is MapProtocolUDP, preserving the previous
// UDP-only behaviour for callers that do not set a protocol.
type MapProtocol int

const (
	// MapProtocolUDP maps a UDP port. It is the default.
	MapProtocolUDP MapProtocol = iota

	// MapProtocolTCP maps a TCP port.
	MapProtocolTCP
)

func (p MapProtocol) String() string {
	if p == MapProtocolTCP {
		return "TCP"
	}
	return "UDP"
}

var disablePortMapperEnv = registerBoolEnv("PSIPHON_DISABLE_PORTMAPPER")

// DebugKnobs contains debug configuration that can be provided when creating a
// Client. The zero value is valid for use.
type DebugKnobs struct {
	// VerboseLogs tells the Client to print additional debug information
	// to its logger.
	VerboseLogs bool

	// LogHTTP tells the Client to print the raw HTTP logs (from UPnP) to
	// its logger. This is useful when debugging buggy UPnP
	// implementations.
	LogHTTP bool

	// Disable* disables a specific service from mapping.
	// If the funcs are nil or return false, the service is not disabled.
	// Use the corresponding accessor methods without the "Func" suffix
	// to check whether a service is disabled.
	DisableUPnPFunc func() bool
	DisablePMPFunc  func() bool
	DisablePCPFunc  func() bool

	// DisableAll, if non-nil, is a func that reports whether all port
	// mapping attempts should be disabled.
	DisableAll func() bool
}

// DisableUPnP reports whether UPnP is disabled.
func (k *DebugKnobs) DisableUPnP() bool {
	return k != nil && k.DisableUPnPFunc != nil && k.DisableUPnPFunc()
}

// DisablePMP reports whether NAT-PMP is disabled.
func (k *DebugKnobs) DisablePMP() bool {
	return k != nil && k.DisablePMPFunc != nil && k.DisablePMPFunc()
}

// DisablePCP reports whether PCP is disabled.
func (k *DebugKnobs) DisablePCP() bool {
	return k != nil && k.DisablePCPFunc != nil && k.DisablePCPFunc()
}

func (k *DebugKnobs) disableAll() bool {
	if disablePortMapperEnv() {
		return true
	}
	if k.DisableAll != nil {
		return k.DisableAll()
	}
	return false
}

// References:
//
// NAT-PMP: https://tools.ietf.org/html/rfc6886

// The port mapper waits in three places, each for a different reason.
const (
	// discoveryWindow is how long Probe listens for port mapping services
	// (UPnP, NAT-PMP, PCP) to announce themselves. These services are on
	// the same LAN as this machine and a single L3 hop away, so they don't
	// get much time to respond.
	discoveryWindow = 250 * time.Millisecond

	// knownRequestTimeout bounds a mapping request to a NAT-PMP or PCP
	// service that discovery saw. Such a service is expected to answer, and
	// the request is sent again meanwhile, so this only detects a service
	// that has stopped answering. A caller may await the mapping for no
	// more than a couple of seconds, which must leave time for the next
	// protocol to be tried.
	knownRequestTimeout = 1 * time.Second

	// silenceDeadline is how long a mapping request to a NAT-PMP or PCP
	// service that discovery did not see waits before the service is taken
	// to be absent. These protocols have no negative reply of their own, so
	// absence can only be inferred from silence.
	silenceDeadline = 250 * time.Millisecond

	// pxpRetransmitInterval is the first retransmission interval of a
	// request to a known NAT-PMP or PCP service. It doubles after each
	// retransmission, as in RFC 6886 section 3.1.
	pxpRetransmitInterval = 250 * time.Millisecond

	// mappingCreateTimeout bounds one background attempt to create a
	// mapping, across every protocol it tries.
	mappingCreateTimeout = 5 * time.Second
)

// Client is a port mapping client.
type Client struct {
	logf logf

	// control, if non-nil, is set as the Control hook on the net.ListenConfig
	// and net.Dialer used for all port mapping sockets (UPnP/NAT-PMP/PCP
	// discovery and control, and the UPnP SOAP HTTP client). It is built from
	// Config.BindToDevice by bindToDeviceControl and is immutable after
	// construction.
	control func(network, address string, c syscall.RawConn) error

	ipAndGateway func() (gw, ip netip.Addr, ok bool)
	onChange     func()               // or nil
	onOutcome    func(MappingOutcome) // or nil
	debug        DebugKnobs
	testPxPPort  uint16 // if non-zero, pxpPort to use for tests
	testUPnPPort uint16 // if non-zero, uPnPPort to use for tests

	// now is the clock; tests replace it.
	now func() time.Time

	// The waits default to the package constants of the same names; tests
	// shorten them.
	discoveryWindow     time.Duration
	knownRequestTimeout time.Duration
	silenceDeadline     time.Duration

	// lifetimeSec, if non-zero, is the mapping lifetime to ask the gateway
	// for, in place of the default; see mappingLifetimeSec. It is set
	// before the Client is first used.
	lifetimeSec uint32

	mu sync.Mutex // guards following, and all fields thereof

	// runningCreate is whether we're currently working on creating
	// a port mapping (whether GetCachedMappingOrStartCreatingOne kicked
	// off a createMapping goroutine).
	runningCreate bool
	// mappingGeneration counts invalidations of the active mapping. A create
	// publishes its result only if the generation it started under is still
	// current, so a mapping completed after Close, a reconfiguration, or a
	// gateway change is released instead of leaked on the gateway.
	mappingGeneration uint64

	lastMyIP netip.Addr
	lastGW   netip.Addr
	closed   bool

	// The discovery state describes the network the client is on. It is kept
	// until the gateway or this machine's address changes, however long ago
	// it was learned; see invalidateMappingsLocked.

	// discoveryGeneration counts resets of the discovery state. A probe
	// keeps what it learned only if the generation it started under is
	// still current.
	discoveryGeneration uint64

	// probed is whether Probe has completed on this network.
	probed bool

	// services is what is known about each port mapping service, indexed by
	// mappingProtocol.
	services [3]ServiceState

	pmpLastEpoch uint32
	pcpLastEpoch uint32

	uPnPMetas      []uPnPDiscoResponse // UPnP UDP discovery responses
	uPnPHTTPClient *http.Client        // Control-configured HTTP client for UPnP; nil until needed

	localPort uint16

	// protocol is the transport protocol (UDP or TCP) to map. The zero
	// value is MapProtocolUDP. Set via SetProtocol.
	protocol MapProtocol

	// preferredExternalPort, if non-zero, is the external port to suggest to
	// the gateway when creating a new mapping (for example, a port persisted
	// across restarts). It is advisory; see SetPreferredExternalPort.
	preferredExternalPort uint16

	mapping mapping // non-nil if we have a mapping
}

// mappingLifetimeSec returns the mapping lifetime, in seconds, to ask the
// gateway for: defaultSec, unless this Client has a lifetime of its own.
func (c *Client) mappingLifetimeSec(defaultSec uint32) uint32 {
	if c.lifetimeSec != 0 {
		return c.lifetimeSec
	}
	return defaultSec
}

func (c *Client) vlogf(format string, args ...any) {
	if c.debug.VerboseLogs {
		c.logf(format, args...)
	}
}

// mapping represents a created port-mapping over some protocol.  It specifies a lease duration,
// how to release the mapping, and whether the map is still valid.
//
// After a mapping is created, it should be immutable, and thus reads should be safe across
// concurrent goroutines.
type mapping interface {
	// Release will attempt to unmap the established port mapping. It will block until completion,
	// but can be called asynchronously. Release should be idempotent, and thus even if called
	// multiple times should not cause additional side-effects.
	Release(context.Context)
	// GoodUntil will return the lease time that the mapping is valid for.
	GoodUntil() time.Time
	// RenewAfter returns the earliest time that the mapping should be renewed.
	RenewAfter() time.Time
	// External indicates what port the mapping can be reached from on the outside.
	External() netip.AddrPort
	// MappingType returns a descriptive string for this type of mapping.
	MappingType() string
	// MappingDebug returns a debug string for this mapping, for use when
	// printing verbose logs.
	MappingDebug() string
}

func (c *Client) HaveMapping() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mapping != nil && c.mapping.GoodUntil().After(c.clock())
}

// clock returns the current time.
func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// pmpMapping is an already-created PMP mapping.
//
// All fields are immutable once created.
type pmpMapping struct {
	c          *Client
	gw         netip.AddrPort
	external   netip.AddrPort
	internal   netip.AddrPort
	protocol   MapProtocol
	renewAfter time.Time // the time at which we want to renew the mapping
	goodUntil  time.Time // the mapping's total lifetime
	epoch      uint32
}

// externalValid reports whether m.external is valid, with both its IP and Port populated.
func (m *pmpMapping) externalValid() bool {
	return m.external.Addr().IsValid() && m.external.Port() != 0
}

func (p *pmpMapping) MappingType() string      { return "pmp" }
func (p *pmpMapping) GoodUntil() time.Time     { return p.goodUntil }
func (p *pmpMapping) RenewAfter() time.Time    { return p.renewAfter }
func (p *pmpMapping) External() netip.AddrPort { return p.external }

func (p *pmpMapping) MappingDebug() string {
	return fmt.Sprintf("pmpMapping{gw:%v, external:%v, internal:%v, protocol:%v, renewAfter:%d, goodUntil:%d, epoch:%v}",
		p.gw, p.external, p.internal, p.protocol,
		p.renewAfter.Unix(), p.goodUntil.Unix(),
		p.epoch)
}

// Release does a best effort fire-and-forget release of the PMP mapping m.
func (m *pmpMapping) Release(ctx context.Context) {
	uc, err := m.c.listenPacket(ctx, "udp4", ":0")
	if err != nil {
		return
	}
	defer uc.Close()
	pkt := buildPMPRequestMappingPacket(m.internal.Port(), m.external.Port(), pmpMapLifetimeDelete, m.protocol)
	uc.WriteToUDPAddrPort(pkt, m.gw)
}

// Config carries the settings for a [Client].
type Config struct {
	// Logf is called to generate text logs for the client. If nil, logs are
	// discarded.
	Logf logf

	// GatewayLookupFunc returns the machine's gateway (home router) IP and
	// this machine's own IP on the LAN reached through that gateway. It is
	// used as the destination for UPnP/NAT-PMP/PCP queries. If nil, the
	// client has no gateway lookup and Probe reports no port mapping services
	// (ErrGatewayRange); a lookup may be supplied later via
	// Client.SetGatewayLookupFunc.
	//
	// This replaces Tailscale's built-in netmon.LikelyHomeRouterIP so that
	// the caller can supply an interface-aware lookup (e.g. for split-
	// interface configurations); see psiphon/common/portmapper/gateway.
	GatewayLookupFunc func() (gw, myIP netip.Addr, ok bool)

	// BindToDevice, if non-nil, binds every socket the port mapper opens (the
	// UPnP/NAT-PMP/PCP discovery and control sockets, and the UPnP SOAP HTTP
	// client) to a specific network interface, given the socket's file
	// descriptor. It is the per-Client replacement for Tailscale's
	// process-global tailscale.com/net/netns hooks (e.g.
	// netns.SetAndroidProtectFunc).
	//
	// The same hook works on every platform; the caller performs the
	// platform-specific bind (e.g. Android VpnService.protect on Android,
	// SO_BINDTODEVICE on Linux, IP_UNICAST_IF on Windows, IP_BOUND_IF on
	// Darwin). This is the seam that lets split-interface proxies bind the
	// port mapper to a chosen (e.g. downstream/ICE) interface.
	BindToDevice func(fd int) error

	// DebugKnobs, if non-nil, configure the behaviour of the portmapper for
	// debugging.  If nil, a sensible set of defaults will be used.
	DebugKnobs *DebugKnobs

	// OnChange is called to run in a new goroutine whenever the port mapping
	// status has changed. If nil, no callback is issued.
	OnChange func()

	// OnMappingOutcome is called to run in a new goroutine with the result
	// of every attempt to create or renew a mapping that
	// GetCachedMappingOrStartCreatingOne starts, whether or not it produced
	// a mapping. It is not called for an attempt that was overtaken by
	// Close or by a reconfiguration. If nil, no callback is issued.
	OnMappingOutcome func(MappingOutcome)
}

// NewClient constructs a new portmapping [Client] from c. It will panic if any
// required parameters are omitted.
func NewClient(c Config) *Client {
	ret := &Client{
		logf:         c.Logf,
		control:      bindToDeviceControl(c.BindToDevice),
		ipAndGateway: c.GatewayLookupFunc,
		onChange:     c.OnChange,
		onOutcome:    c.OnMappingOutcome,

		now:                 time.Now,
		discoveryWindow:     discoveryWindow,
		knownRequestTimeout: knownRequestTimeout,
		silenceDeadline:     silenceDeadline,
	}
	if ret.logf == nil {
		ret.logf = discardLogf
	}
	if c.DebugKnobs != nil {
		ret.debug = *c.DebugKnobs
	}
	return ret
}

// bindToDeviceControl adapts a BindToDevice(fd) hook into a net.ListenConfig /
// net.Dialer Control function. It returns nil if bind is nil, leaving sockets
// unbound (normal routing).
func bindToDeviceControl(bind func(fd int) error) func(network, address string, c syscall.RawConn) error {
	if bind == nil {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = bind(int(fd))
		}); err != nil {
			return err
		}
		return sockErr
	}
}

// SetOnMappingOutcome sets the callback described at Config.OnMappingOutcome.
// It must be called before the client is used.
func (c *Client) SetOnMappingOutcome(f func(MappingOutcome)) {
	c.onOutcome = f
}

// SetGatewayLookupFunc sets the func that returns the machine's gateway IP and
// the primary IP address for that gateway, overriding Config.GatewayLookupFunc.
// It must be called before the client is used.
func (c *Client) SetGatewayLookupFunc(f func() (gw, myIP netip.Addr, ok bool)) {
	c.ipAndGateway = f
}

// Clone returns a new Client that reuses the port mapping service discovery
// results (the data gathered by Probe) from c. This lets a caller probe the
// network once and then create multiple independent port mappings without
// re-probing for each one.
//
// The returned Client has no active mapping of its own. It inherits c's logf,
// Control (BindToDevice) hook, gateway lookup, and debug knobs, and uses the
// supplied onChange callback (which may be nil). It has no mapping outcome
// callback until SetOnMappingOutcome is called. The caller should set the
// local port with SetLocalPort before creating a mapping.
//
// c must have completed a Probe and be otherwise idle when Clone is called;
// the caller is responsible for not mutating c concurrently with Clone. The
// copied UPnP discovery metadata is treated as read-only after Probe and is
// shared (shallow-copied) with the returned Client.
func (c *Client) Clone(onChange func()) *Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &Client{
		logf:                  c.logf,
		control:               c.control,
		ipAndGateway:          c.ipAndGateway,
		onChange:              onChange,
		debug:                 c.debug,
		testPxPPort:           c.testPxPPort,
		testUPnPPort:          c.testUPnPPort,
		now:                   c.now,
		discoveryWindow:       c.discoveryWindow,
		knownRequestTimeout:   c.knownRequestTimeout,
		silenceDeadline:       c.silenceDeadline,
		protocol:              c.protocol,
		preferredExternalPort: c.preferredExternalPort,

		// Probe-result fields: the port mapping service discovery state.
		lastMyIP:     c.lastMyIP,
		lastGW:       c.lastGW,
		probed:       c.probed,
		services:     c.services,
		pmpLastEpoch: c.pmpLastEpoch,
		pcpLastEpoch: c.pcpLastEpoch,
		uPnPMetas:    c.uPnPMetas,
	}
}

// NoteNetworkDown should be called when the network has transitioned to a down state.
// It's too late to release port mappings at this point (the user might've just turned off
// their wifi), but we can make sure we invalidate mappings for later when the network
// comes back.
func (c *Client) NoteNetworkDown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidateMappingsLocked(false)
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.invalidateMappingsLocked(true)

	// TODO: close some future ever-listening UDP socket(s),
	// waiting for multicast announcements from router.
	return nil
}

// SetLocalPort updates the local port number to which we want to port
// map UDP traffic.
func (c *Client) SetLocalPort(localPort uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.localPort == localPort {
		return
	}
	c.localPort = localPort
	// A local port does not affect which mapping services are reachable. In
	// particular, Clone returns a probed client with a zero local port and its
	// caller must set the destination port before mapping; retain that probe
	// state so the clone can reuse it as documented.
	c.invalidateMappingLocked(true)
}

// SetProtocol sets the transport protocol (UDP or TCP) to map. The default is
// MapProtocolUDP. Changing the protocol invalidates any existing mapping,
// since a UDP and a TCP mapping are distinct on the gateway.
func (c *Client) SetProtocol(protocol MapProtocol) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.protocol == protocol {
		return
	}
	c.protocol = protocol
	c.invalidateMappingLocked(true)
}

// SetPreferredExternalPort sets a preferred external port to suggest to the
// gateway when creating a new mapping -- for example, a port persisted from a
// previous run so that already-distributed external addresses keep working
// across restarts. A value of 0 clears the preference (request any port).
//
// This is advisory: the gateway may assign a different external port (e.g.
// under contention or after a reboot). Unlike SetLocalPort and SetProtocol it
// does not invalidate the current mapping, since it only influences the
// suggested external port of the next fresh mapping create; an existing
// mapping's own port still takes precedence when renewing.
func (c *Client) SetPreferredExternalPort(port uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.preferredExternalPort = port
}

func (c *Client) gatewayAndSelfIP() (gw, myIP netip.Addr, ok bool) {
	if c.ipAndGateway != nil {
		gw, myIP, ok = c.ipAndGateway()
	}
	if !ok {
		gw = netip.Addr{}
		myIP = netip.Addr{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if gw != c.lastGW || myIP != c.lastMyIP || !ok {
		c.lastMyIP = myIP
		c.lastGW = gw
		c.invalidateMappingsLocked(true)
	}
	return
}

// pxpPort returns the NAT-PMP and PCP port number.
// It returns 5351, except for in tests where it varies by run.
func (c *Client) pxpPort() uint16 {
	if c.testPxPPort != 0 {
		return c.testPxPPort
	}
	return pmpDefaultPort
}

// upnpPort returns the UPnP discovery port number.
// It returns 1900, except for in tests where it varies by run.
func (c *Client) upnpPort() uint16 {
	if c.testUPnPPort != 0 {
		return c.testUPnPPort
	}
	return upnpDefaultPort
}

func (c *Client) listenPacket(ctx context.Context, network, addr string) (packetConn, error) {
	// When running under testing conditions, we bind the IGD server to
	// localhost, so we must not apply the Control (BindToDevice) hook: binding
	// a loopback socket to the LAN interface would send packets for 127.0.0.1
	// out the machine's LAN interface, which gets dropped on the floor.
	lc := net.ListenConfig{}
	if c.testPxPPort == 0 && c.testUPnPPort == 0 {
		lc.Control = c.control
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func (c *Client) invalidateMappingsLocked(releaseOld bool) {
	c.invalidateMappingLocked(releaseOld)
	c.resetDiscoveryLocked()
}

// resetDiscoveryLocked discards what is known about the port mapping
// services on the network.
//
// c.mu must be held.
func (c *Client) resetDiscoveryLocked() {
	c.discoveryGeneration++
	c.probed = false
	c.services = [3]ServiceState{}
	c.pmpLastEpoch = 0
	c.pcpLastEpoch = 0
	c.uPnPMetas = nil
}

// invalidateMappingLocked drops only the active port mapping. Changing a
// mapping parameter does not make the network's discovery results stale.
// c.mu must be held.
func (c *Client) invalidateMappingLocked(releaseOld bool) {
	c.mappingGeneration++
	if c.mapping != nil {
		if releaseOld {
			c.vlogf("releasing %s mapping", c.mapping.MappingType())
			releaseMapping(c.mapping)
		}
		c.mapping = nil
	}
}

// releaseTimeout bounds a mapping release. UPnP's is a SOAP request, and the
// callers hold c.mu, so an unresponsive gateway must not wedge the client.
const releaseTimeout = 3 * time.Second

func releaseMapping(m mapping) {
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	m.Release(ctx)
}

// noteServiceSeenLocked records that the service answered discovery.
//
// c.mu must be held.
func (c *Client) noteServiceSeenLocked(p mappingProtocol) {
	if c.services[p] == ServiceNotSeen {
		c.services[p] = ServiceSeen
	}
}

// noteService records that the service refused discovery.
func (c *Client) noteService(p mappingProtocol, state ServiceState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.services[p] = state
}

// noteAttempt records that the service granted or refused a mapping to a
// create that began under generation. It records nothing when the mapping
// was invalidated meanwhile, since the client may be on another network.
func (c *Client) noteAttempt(p mappingProtocol, state ServiceState, generation uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mappingGeneration == generation {
		c.services[p] = state
	}
}

// RespondingPortMappingTypes reports which port mapping protocols have
// responded on this Client's current network, to Probe or to a mapping
// request. A protocol that responded only to refuse a mapping is included.
// Because discovery state is shared by Clone, a Client cloned from a probed
// Client reports the probe's responding types until it makes its own
// observations.
func (c *Client) RespondingPortMappingTypes() (upnp, pmp, pcp bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.services[protocolUPnP] != ServiceNotSeen,
		c.services[protocolPMP] != ServiceNotSeen,
		c.services[protocolPCP] != ServiceNotSeen
}

// closeCloserOnContextDone starts a new goroutine to call c.Close
// if/when ctx becomes done.
// To stop the goroutine, call the returned stop func.
func closeCloserOnContextDone(ctx context.Context, c io.Closer) (stop func()) {
	// Close uc on ctx being done.
	ctxDone := ctx.Done()
	if ctxDone == nil {
		return func() {}
	}
	stopWaitDone := make(chan struct{})
	go func() {
		select {
		case <-stopWaitDone:
		case <-ctxDone:
			c.Close()
		}
	}()
	return func() { close(stopWaitDone) }
}

// NoMappingError is returned when no NAT mapping could be done.
type NoMappingError struct {
	err error
}

func (nme NoMappingError) Unwrap() error { return nme.err }
func (nme NoMappingError) Error() string { return fmt.Sprintf("no NAT mapping available: %v", nme.err) }

// IsNoMappingError reports whether err is of type NoMappingError.
func IsNoMappingError(err error) bool {
	_, ok := err.(NoMappingError)
	return ok
}

// GetCachedMappingOrStartCreatingOne quickly returns with our current cached portmapping, if any.
// If there's not one, it starts up a background goroutine to create one.
// If the background goroutine ends up creating one, the onChange hook registered with the
// NewClient constructor (if any) will fire. Whether or not it creates one, the
// mapping outcome callback (if any) fires with the result.
func (c *Client) GetCachedMappingOrStartCreatingOne() (external netip.AddrPort, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Do we have an existing mapping that's valid?
	now := c.clock()
	if m := c.mapping; m != nil {
		if now.Before(m.GoodUntil()) {
			if now.After(m.RenewAfter()) {
				c.maybeStartMappingLocked()
			}
			return m.External(), true
		}
	}

	c.maybeStartMappingLocked()
	return netip.AddrPort{}, false
}

// needsProbe reports whether a create at time now should probe first: the
// client has no discovery state for this network, and no mapping it can
// simply reuse.
func (c *Client) needsProbe(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.probed || c.closed {
		return false
	}
	return c.mapping == nil || !now.Before(c.mapping.RenewAfter())
}

// maybeStartMappingLocked starts a createMapping goroutine up, if one isn't already running.
//
// c.mu must be held.
func (c *Client) maybeStartMappingLocked() {
	if !c.closed && !c.runningCreate {
		c.runningCreate = true
		go c.createMapping()
	}
}

func (c *Client) createMapping() {
	ctx, cancel := context.WithTimeout(context.Background(), mappingCreateTimeout)
	defer cancel()

	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.runningCreate = false
	}()

	mapping, _, err := c.createOrGetMapping(ctx)
	c.reportOutcome(mapping, err)
	if err != nil {
		if !IsNoMappingError(err) {
			c.logf("createOrGetMapping: %v", err)
		}
		return
	} else if mapping == nil {
		return

		// TODO(creachadair): This was already logged in createOrGetMapping.
		// It really should not happen at all, but we will need to untangle
		// the control flow to eliminate that possibility. Meanwhile, this
		// mitigates a panic downstream, cf. #16662.
	}
	if c.onChange != nil {
		go c.onChange()
	}
}

// wildcardIP is used when the previous external IP is not known for PCP port mapping.
var wildcardIP = netip.MustParseAddr("0.0.0.0")

// createOrGetMapping either creates a new mapping or returns a cached
// valid one. To create one it asks every enabled protocol in turn, in the
// order given by attemptPlanLocked, until one grants a mapping.
//
// If no mapping is available, the error will be of type
// NoMappingError; see IsNoMappingError. It wraps ErrPortMappingRefused when
// a gateway answered without granting a mapping, and
// ErrNoPortMappingServices when nothing answered.
func (c *Client) createOrGetMapping(ctx context.Context) (mapping mapping, external netip.AddrPort, err error) {
	if c.debug.disableAll() {
		return nil, netip.AddrPort{}, NoMappingError{ErrPortMappingDisabled}
	}
	if c.debug.DisableUPnP() && c.debug.DisablePCP() && c.debug.DisablePMP() {
		return nil, netip.AddrPort{}, NoMappingError{ErrNoPortMappingServices}
	}
	gw, myIP, ok := c.gatewayAndSelfIP()
	if !ok {
		return nil, netip.AddrPort{}, NoMappingError{ErrGatewayRange}
	}
	if gw.Is6() {
		return nil, netip.AddrPort{}, NoMappingError{ErrGatewayIPv6}
	}

	now := c.clock()

	// Log what kind of portmap we obtained
	reusedExisting := false
	defer func() {
		if err != nil {
			return
		}

		c.mu.Lock()
		defer c.mu.Unlock()

		portmapType := "none"
		if c.mapping != nil {
			portmapType = c.mapping.MappingType()
		}
		if reusedExisting {
			portmapType = "existing-" + portmapType
		}

		if c.mapping == nil {
			c.logf("[unexpected] no error but no stored mapping: now=%d external=%v type=%s",
				now.Unix(), external, portmapType)
			return
		}

		// TODO(creachadair): This is more subtle than it should be. Ideally we
		// would just return the mapping directly, but there are many different
		// paths through the function with carefully-balanced locks, and not all
		// the paths have a mapping to return. As a workaround, while we're here
		// doing cleanup under the lock, grab the final mapping value and return
		// it, so the caller does not need to grab the lock again and potentially
		// race with a later update. The mapping itself is concurrency-safe.
		//
		// We should restructure this code so the locks are properly scoped.
		mapping = c.mapping

		// Print the internal details of each mapping if we're being verbose.
		if c.debug.VerboseLogs {
			c.logf("successfully obtained mapping: now=%d external=%v type=%s mapping=%s",
				now.Unix(), external, portmapType, c.mapping.MappingDebug())
			return
		}

		c.logf("[v1] successfully obtained mapping: now=%d external=%v type=%s goodUntil=%d renewAfter=%d",
			now.Unix(), external, portmapType,
			c.mapping.GoodUntil().Unix(), c.mapping.RenewAfter().Unix())
	}()

	// A client that knows nothing about this network, because it was never
	// probed or because the gateway or its own address has changed since,
	// probes before it asks for a mapping. UPnP in particular cannot be
	// asked without what discovery learns.
	if c.needsProbe(now) {
		if _, err := c.Probe(ctx); err != nil {
			c.vlogf("probe before mapping failed: %v", err)
		}

		// The probe looked the gateway up for itself. Ask for the mapping
		// on the network that it probed, which may no longer be the one
		// found above.
		gw, myIP, ok = c.gatewayAndSelfIP()
		if !ok {
			return nil, netip.AddrPort{}, NoMappingError{ErrGatewayRange}
		}
		if gw.Is6() {
			return nil, netip.AddrPort{}, NoMappingError{ErrGatewayIPv6}
		}
	}

	c.mu.Lock()
	localPort := c.localPort
	protocol := c.protocol
	generation := c.mappingGeneration
	if c.closed {
		c.mu.Unlock()
		return nil, netip.AddrPort{}, NoMappingError{errMappingInvalidated}
	}
	internalAddr := netip.AddrPortFrom(myIP, localPort)

	// prevPort is the port we had most previously, if any. We try
	// to ask for the same port. 0 means to give us any port.
	var prevPort uint16

	// Do we have an existing mapping that's valid?
	if m := c.mapping; m != nil {
		if now.Before(m.RenewAfter()) {
			defer c.mu.Unlock()
			reusedExisting = true
			return nil, m.External(), nil
		}
		// The mapping might still be valid, so just try to renew it.
		prevPort = m.External().Port()
	} else if c.preferredExternalPort != 0 {
		// No live mapping to renew. Seed the suggested external port with the
		// caller-provided preferred port (e.g. persisted across restarts) so
		// the gateway is asked to reuse the same external port. This flows into
		// the NAT-PMP, PCP, and UPnP requests below. Best-effort: the gateway
		// may assign a different port.
		//
		// Limitation: Only the external port is seeded. PCP can also carry a
		// suggested external IP (buildPCPRequestMappingPacket's prevExternalIP,
		// currently wildcardIP); a preferred external IP could be threaded
		// through here later if needed.
		prevPort = c.preferredExternalPort
	}

	req := mappingRequest{
		gw:         gw,
		internal:   internalAddr,
		protocol:   protocol,
		prevPort:   prevPort,
		generation: generation,
	}
	if m, ok := c.mapping.(*pcpMapping); ok {
		// Reuse the existing mapping's nonce so renewals target the same mapping.
		req.pcpNonce = m.nonce
	} else {
		// New mappings need a random nonce.
		rand.Read(req.pcpNonce[:])
	}
	plan := c.attemptPlanLocked()
	c.mu.Unlock()

	// Try every step of the plan until one is granted a mapping.
	refused := false
	for i, step := range plan {
		if ctx.Err() == context.Canceled {
			return nil, netip.AddrPort{}, ctx.Err()
		}
		if c.mappingInvalidated(generation) {
			return nil, netip.AddrPort{}, NoMappingError{errMappingInvalidated}
		}

		var outcome attemptOutcome
		if step.upnp {
			stepCtx, cancel := c.upnpStepContext(ctx, plan[i+1:])
			external, outcome = c.tryUPnP(stepCtx, req)
			cancel()
		} else {
			external, outcome = c.tryPxP(ctx, req, step)
		}
		switch outcome {
		case attemptGranted:
			return nil, external, nil
		case attemptAbandoned:
			if ctx.Err() == context.Canceled {
				return nil, netip.AddrPort{}, ctx.Err()
			}
			return nil, netip.AddrPort{}, NoMappingError{errMappingInvalidated}
		case attemptRefused:
			refused = true
		}
	}
	if c.mappingInvalidated(generation) {
		return nil, netip.AddrPort{}, NoMappingError{errMappingInvalidated}
	}

	// No protocol granted a mapping, so what is known about the network may
	// be incomplete or out of date: the probe may have missed a service, or
	// one may since have moved or gone. The next create probes again before
	// it asks.
	c.mu.Lock()
	if c.mappingGeneration == generation {
		c.probed = false
	}
	c.mu.Unlock()

	if refused {
		return nil, netip.AddrPort{}, NoMappingError{ErrPortMappingRefused}
	}
	return nil, netip.AddrPort{}, NoMappingError{ErrNoPortMappingServices}
}

// pmpresultcode_string.go is generated from pmpResultCode with
// golang.org/x/tools/cmd/stringer (-type=pmpResultCode -trimprefix=pmpCode).
// It rarely needs regenerating; if the constants change, run stringer manually
// (e.g. with -mod=mod) and re-apply the Psiphon file header. The upstream
// code-generation directive was removed because it referenced Tailscale
// tooling that this fork no longer vendors and would overwrite the Psiphon
// header.

type pmpResultCode uint16

// NAT-PMP constants.
const (
	pmpDefaultPort       = 5351
	pmpMapLifetimeSec    = 7200 // RFC recommended 2 hour map duration
	pmpMapLifetimeDelete = 0    // 0 second lifetime deletes

	pmpVersion         = 0
	pmpOpMapPublicAddr = 0
	pmpOpMapUDP        = 1
	pmpOpMapTCP        = 2
	pmpOpReply         = 0x80 // OR'd into request's op code on response

	pmpCodeOK                 pmpResultCode = 0
	pmpCodeUnsupportedVersion pmpResultCode = 1
	pmpCodeNotAuthorized      pmpResultCode = 2 // "e.g., box supports mapping, but user has turned feature off"
	pmpCodeNetworkFailure     pmpResultCode = 3 // "e.g., NAT box itself has not obtained a DHCP lease"
	pmpCodeOutOfResources     pmpResultCode = 4
	pmpCodeUnsupportedOpcode  pmpResultCode = 5
)

// pmpMapOp returns the NAT-PMP map opcode for the given MapProtocol.
func pmpMapOp(protocol MapProtocol) byte {
	if protocol == MapProtocolTCP {
		return pmpOpMapTCP
	}
	return pmpOpMapUDP
}

func buildPMPRequestMappingPacket(localPort, prevPort uint16, lifetimeSec uint32, protocol MapProtocol) (pkt []byte) {
	pkt = make([]byte, 12)

	pkt[1] = pmpMapOp(protocol)
	binary.BigEndian.PutUint16(pkt[4:], localPort)
	binary.BigEndian.PutUint16(pkt[6:], prevPort)
	binary.BigEndian.PutUint32(pkt[8:], lifetimeSec)

	return pkt
}

type pmpResponse struct {
	OpCode            uint8
	ResultCode        pmpResultCode
	SecondsSinceEpoch uint32

	// For Map ops:
	MappingValidSeconds uint32
	InternalPort        uint16
	ExternalPort        uint16

	// For public addr ops:
	PublicAddr netip.Addr
}

func parsePMPResponse(pkt []byte) (res pmpResponse, ok bool) {
	if len(pkt) < 12 {
		return
	}
	ver := pkt[0]
	if ver != 0 {
		return
	}
	res.OpCode = pkt[1]
	res.ResultCode = pmpResultCode(binary.BigEndian.Uint16(pkt[2:]))
	res.SecondsSinceEpoch = binary.BigEndian.Uint32(pkt[4:])

	// Map replies for UDP and TCP share the same structure; accept either so
	// the caller (which knows the protocol it requested) can use the result.
	if res.OpCode == pmpOpReply|pmpOpMapUDP || res.OpCode == pmpOpReply|pmpOpMapTCP {
		if len(pkt) != 16 {
			return res, false
		}
		res.InternalPort = binary.BigEndian.Uint16(pkt[8:])
		res.ExternalPort = binary.BigEndian.Uint16(pkt[10:])
		res.MappingValidSeconds = binary.BigEndian.Uint32(pkt[12:])
	}

	if res.OpCode == pmpOpReply|pmpOpMapPublicAddr {
		if len(pkt) != 12 {
			return res, false
		}
		res.PublicAddr = netaddrIPv4(pkt[8], pkt[9], pkt[10], pkt[11])
		if res.PublicAddr.IsUnspecified() {
			// Zero it out so it's not Valid and used accidentally elsewhere.
			res.PublicAddr = netip.Addr{}
		}
	}

	return res, true
}

// Probe returns a summary of which port mapping services are
// available on the network.
//
// What Probe learns is kept until the gateway or this machine's address
// changes. If that change happens while Probe runs, Probe returns an error
// and keeps nothing.
func (c *Client) Probe(ctx context.Context) (res ProbeResult, err error) {
	if c.debug.disableAll() {
		return res, ErrPortMappingDisabled
	}
	gw, myIP, ok := c.gatewayAndSelfIP()
	if !ok {
		return res, ErrGatewayRange
	}

	// What the probe learns describes the network it started on. That is
	// kept for as long as the client stays on that network, so it must not
	// be recorded against another one: if the gateway or this machine's
	// address changed while the probe ran, everything is discarded, and
	// the next mapping request probes again.
	c.mu.Lock()
	discoveryGeneration := c.discoveryGeneration
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.discoveryGeneration != discoveryGeneration || c.lastGW != gw || c.lastMyIP != myIP {
			c.resetDiscoveryLocked()
			res, err = ProbeResult{}, errProbeInvalidated
			return
		}
		if err == nil {
			c.probed = true
		}
	}()

	uc, err := c.listenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		c.logf("ProbePCP: %v", err)
		return res, err
	}
	defer uc.Close()
	ctx, cancel := context.WithTimeout(ctx, c.discoveryWindow)
	defer cancel()
	defer closeCloserOnContextDone(ctx, uc)()

	pxpAddr := netip.AddrPortFrom(gw, c.pxpPort())
	upnpAddr := netip.AddrPortFrom(gw, c.upnpPort())
	upnpMulticastAddr := netip.AddrPortFrom(netaddrIPv4(239, 255, 255, 250), c.upnpPort())

	// Every enabled service is asked, including one already known on this
	// network: what is known is kept for as long as the client stays on the
	// network, and a probe is the only thing that refreshes it, for example
	// after the gateway restarted its UPnP service at another address.
	if !c.debug.DisablePMP() {
		metricPMPSent.Add(1)
		uc.WriteToUDPAddrPort(pmpReqExternalAddrPacket, pxpAddr)
	}
	if !c.debug.DisablePCP() {
		metricPCPSent.Add(1)
		uc.WriteToUDPAddrPort(pcpAnnounceRequest(myIP), pxpAddr)
	}
	if !c.debug.DisableUPnP() {
		// Strictly speaking, you discover UPnP services by sending an
		// SSDP query (which uPnPPacket is) to udp/1900 on the SSDP
		// multicast address, and then get a flood of responses back
		// from everything on your network.
		//
		// Empirically, many home routers also respond to SSDP queries
		// directed at udp/1900 on their LAN unicast IP
		// (e.g. 192.168.1.1). This is handy because it means we can
		// probe the router directly and likely get a reply. However,
		// the specs do not _require_ UPnP devices to respond to
		// unicast SSDP queries, so some conformant UPnP
		// implementations only respond to multicast queries.
		//
		// In theory, we could send just the multicast query and get
		// all compliant devices to respond. However, we instead send
		// to both a unicast and a multicast addresses, for a couple
		// of reasons:
		//
		// First, some LANs and OSes have broken multicast in one way
		// or another, so it's possible for the multicast query to be
		// lost while the unicast query gets through. But we still
		// have to send the multicast query to also get a response
		// from strict-UPnP devices on multicast-working networks.
		//
		// Second, SSDP's packet dynamics are a bit weird: you send
		// the SSDP query from your unicast IP to the SSDP multicast
		// IP, but responses are from the UPnP devices's _unicast_ IP
		// to your unicast IP. This can confuse some less-intelligent
		// stateful host firewalls, who might block the responses. To
		// work around this, we send the unicast query first, to teach
		// the firewall to expect a unicast response from the router,
		// and then send our multicast query. That way, even if the
		// device doesn't respond to the unicast query, we've set the
		// stage for the host firewall to accept the response to the
		// multicast query.
		//
		// See https://github.com/tailscale/tailscale/issues/3197 for
		// an example of a device that strictly implements UPnP, and
		// only responds to multicast queries.
		//
		// Then we send a discovery packet looking for
		// urn:schemas-upnp-org:device:InternetGatewayDevice:1 specifically, not
		// just ssdp:all, because there appear to be devices which only send
		// their first descriptor (like urn:schemas-wifialliance-org:device:WFADevice:1)
		// in response to ssdp:all. https://github.com/tailscale/tailscale/issues/3557
		metricUPnPSent.Add(1)
		uc.WriteToUDPAddrPort(uPnPPacket, upnpAddr)
		uc.WriteToUDPAddrPort(uPnPPacket, upnpMulticastAddr)
		uc.WriteToUDPAddrPort(uPnPIGDPacket, upnpMulticastAddr)
	}

	// We can see multiple UPnP responses from LANs with multiple
	// UPnP-capable routers. Rather than randomly picking whichever arrives
	// first, let's collect all UPnP responses and choose at the end.
	//
	// We do this by starting a 50ms timer from when the first UDP packet
	// is received, and waiting at least that long for more UPnP responses
	// to arrive before returning (as long as the first packet is seen
	// within the first 200ms of the context creation, which is likely in
	// the common case).
	//
	// This 50ms timer is distinct from the context timeout; it is used to
	// delay an early return in the case where we see all three portmapping
	// responses (PCP, PMP, UPnP), whereas the context timeout causes the
	// loop to exit regardless of what portmapping responses we've seen.
	//
	// We use an atomic value to signal that the timer has finished.
	var (
		upnpTimer     *time.Timer
		upnpTimerDone atomic.Bool
	)
	defer func() {
		if upnpTimer != nil {
			upnpTimer.Stop()
		}
	}()

	// Store all returned UPnP responses until we're done, at which point
	// we select from all available options.
	var upnpResponses []uPnPDiscoResponse
	defer func() {
		if !res.UPnP || len(upnpResponses) == 0 {
			// We didn't discover any UPnP responses; don't change
			// anything.
			return
		}

		// Deduplicate and sort responses
		upnpResponses = processUPnPResponses(upnpResponses)

		c.mu.Lock()
		c.noteServiceSeenLocked(protocolUPnP)
		if !slices.Equal(c.uPnPMetas, upnpResponses) {
			c.logf("UPnP meta changed: %+v", upnpResponses)
			c.uPnPMetas = upnpResponses
			metricUPnPUpdatedMeta.Add(1)
		}
		c.mu.Unlock()
	}()

	// This is the main loop that receives UDP packets and parses them into
	// PCP, PMP, or UPnP responses, updates our ProbeResult, and stores
	// data for use in GetCachedMappingOrStartCreatingOne.
	buf := make([]byte, 1500)
	pcpHeard := false // true when we get any PCP response
	for {
		if pcpHeard && res.PMP && res.UPnP {
			if upnpTimerDone.Load() {
				// Nothing more to discover.
				return res, nil
			}

			// UPnP timer still running; fall through and keep
			// receiving packets.
		}
		n, src, err := uc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				err = nil
			}
			return res, err
		}
		// Start timer after we get the first response.
		if upnpTimer == nil {
			upnpTimer = time.AfterFunc(50*time.Millisecond, func() { upnpTimerDone.Store(true) })
		}

		ip := src.Addr().Unmap()

		handleUPnPResponse := func() {
			metricUPnPResponse.Add(1)

			if ip != gw {
				// https://github.com/tailscale/tailscale/issues/5502
				c.logf("UPnP discovery response from %v, but gateway IP is %v", ip, gw)
			}
			meta, err := parseUPnPDiscoResponse(buf[:n])
			if err != nil {
				metricUPnPParseErr.Add(1)
				c.logf("unrecognized UPnP discovery response; ignoring: %v", err)
				return
			}
			metricUPnPOK.Add(1)
			c.logf("[v1] UPnP reply %+v, %q", meta, buf[:n])

			// Store the UPnP response for later selection
			res.UPnP = true
			if len(upnpResponses) > 10 {
				c.logf("too many UPnP responses: skipping")
			} else {
				upnpResponses = append(upnpResponses, meta)
			}
		}

		port := src.Port()
		switch port {
		case c.upnpPort():
			if bytes.Contains(buf[:n], []byte(":InternetGatewayDevice:")) {
				handleUPnPResponse()
			}

		default:
			// https://github.com/tailscale/tailscale/issues/7377
			if bytes.Contains(buf[:n], []byte(":InternetGatewayDevice:")) {
				c.logf("UPnP discovery response from non-UPnP port %d", port)
				metricUPnPResponseAlternatePort.Add(1)
				handleUPnPResponse()
			}

		case c.pxpPort(): // same value for PMP and PCP
			metricPXPResponse.Add(1)
			if pres, ok := parsePCPResponse(buf[:n]); ok {
				if pres.OpCode == pcpOpReply|pcpOpAnnounce {
					pcpHeard = true
					c.mu.Lock()
					c.maybeInvalidatePCPMappingLocked(pres.Epoch) // must be before we write to c.pcp*
					c.pcpLastEpoch = pres.Epoch
					c.mu.Unlock()
					switch pres.ResultCode {
					case pcpCodeOK:
						c.logf("[v1] Got PCP response: epoch: %v", pres.Epoch)
						res.PCP = true
						metricPCPOK.Add(1)
						c.mu.Lock()
						c.noteServiceSeenLocked(protocolPCP)
						c.mu.Unlock()
						continue
					case pcpCodeNotAuthorized:
						// A PCP service is running, but refuses to
						// provide port mapping services.
						res.PCP = false
						metricPCPNotAuthorized.Add(1)
						c.noteService(protocolPCP, ServiceRefused)
						continue
					case pcpCodeAddressMismatch:
						// A PCP service is running, but it is behind a NAT, so it can't help us.
						res.PCP = false
						metricPCPAddressMismatch.Add(1)
						c.noteService(protocolPCP, ServiceRefused)
						continue
					default:
						// The service answered, with a result this probe
						// does not know. Whether it grants mappings is
						// for a mapping request to find out.
						c.mu.Lock()
						c.noteServiceSeenLocked(protocolPCP)
						c.mu.Unlock()
						// Fall through to unexpected log line.
					}
				}
				metricPCPUnhandledResponseCode.Add(1)
				c.logf("unexpected PCP probe response: %+v", pres)
			}
			if pres, ok := parsePMPResponse(buf[:n]); ok {
				if pres.OpCode != pmpOpReply|pmpOpMapPublicAddr {
					c.logf("unexpected PMP probe response opcode: %+v", pres)
					metricPMPUnhandledOpcode.Add(1)
					continue
				}
				switch pres.ResultCode {
				case pmpCodeOK:
					metricPMPOK.Add(1)
					c.logf("[v1] Got PMP response; IP: %v, epoch: %v", pres.PublicAddr, pres.SecondsSinceEpoch)
					res.PMP = true
					c.mu.Lock()
					c.maybeInvalidatePMPMappingLocked(pres.SecondsSinceEpoch) // must be before we write to c.pmp*
					c.noteServiceSeenLocked(protocolPMP)
					c.pmpLastEpoch = pres.SecondsSinceEpoch
					c.mu.Unlock()
					continue
				case pmpCodeNotAuthorized:
					metricPMPNotAuthorized.Add(1)
					c.logf("PMP probe failed due result code: %+v", pres)
					c.noteService(protocolPMP, ServiceRefused)
					continue
				case pmpCodeNetworkFailure:
					metricPMPNetworkFailure.Add(1)
					c.logf("PMP probe failed due result code: %+v", pres)
					c.noteService(protocolPMP, ServiceRefused)
					continue
				case pmpCodeOutOfResources:
					metricPMPOutOfResources.Add(1)
					c.logf("PMP probe failed due result code: %+v", pres)
					c.noteService(protocolPMP, ServiceRefused)
					continue
				}
				metricPMPUnhandledResponseCode.Add(1)
				c.logf("unexpected PMP probe response: %+v", pres)
				c.mu.Lock()
				c.noteServiceSeenLocked(protocolPMP)
				c.mu.Unlock()
			}
		}
	}
}

func (c *Client) maybeInvalidatePMPMappingLocked(epoch uint32) {
	if epoch == 0 || c.mapping == nil {
		return
	}
	m, ok := c.mapping.(*pmpMapping)
	if !ok {
		return
	}

	if epoch >= m.epoch {
		// Epoch increased, which is fine.
		//
		// TODO: we should more closely follow RFC6887 § 8.5 which also
		// requires us to check the current time and the time that this
		// epoch was received at.
		return
	}

	// Epoch decreased, so invalidate the mapping and clear PMP fields.
	c.logf("invalidating PMP mappings since returned epoch %d < stored epoch %d", epoch, m.epoch)
	c.mapping = nil
	c.services[protocolPMP] = ServiceNotSeen
	c.pmpLastEpoch = 0
}

func (c *Client) maybeInvalidatePCPMappingLocked(epoch uint32) {
	if epoch == 0 || c.mapping == nil {
		return
	}
	m, ok := c.mapping.(*pcpMapping)
	if !ok {
		return
	}

	if epoch >= m.epoch {
		// Epoch increased, which is fine.
		//
		// TODO: we should more closely follow RFC6887 § 8.5 which also
		// requires us to check the current time and the time that this
		// epoch was received at.
		return
	}

	// Epoch decreased, so invalidate the mapping and clear PCP fields.
	c.logf("invalidating PCP mappings since returned epoch %d < stored epoch %d", epoch, m.epoch)
	c.mapping = nil
	c.services[protocolPCP] = ServiceNotSeen
	c.pcpLastEpoch = 0
}

var pmpReqExternalAddrPacket = []byte{pmpVersion, pmpOpMapPublicAddr} // 0, 0

const (
	upnpDefaultPort = 1900 // for UDP discovery only; TCP port discovered later
)

// uPnPPacket is the UPnP UDP discovery packet's request body.
var uPnPPacket = []byte("M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"ST: ssdp:all\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n\r\n")

// Send a discovery frame for InternetGatewayDevice, since some devices respond
// to ssdp:all with only their first descriptor (which is often not IGD).
// https://github.com/tailscale/tailscale/issues/3557
var uPnPIGDPacket = []byte("M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n\r\n")

// PCP/PMP metrics
var (
	// metricPXPResponse counts the number of times we received a PMP/PCP response.
	metricPXPResponse = newCounter("portmap_pxp_response")

	// metricPCPSent counts the number of times we sent a PCP request.
	metricPCPSent = newCounter("portmap_pcp_sent")

	// metricPCPOK counts the number of times
	// we received a successful PCP response.
	metricPCPOK = newCounter("portmap_pcp_ok")

	// metricPCPAddressMismatch counts the number of times
	// we received a PCP address mismatch result code.
	metricPCPAddressMismatch = newCounter("portmap_pcp_address_mismatch")

	// metricPCPNotAuthorized counts the number of times
	// we received a PCP not authorized result code.
	metricPCPNotAuthorized = newCounter("portmap_pcp_not_authorized")

	// metricPCPUnhandledResponseCode counts the number of times
	// we received an (as yet) unhandled PCP result code.
	metricPCPUnhandledResponseCode = newCounter("portmap_pcp_unhandled_response_code")

	// metricPMPSent counts the number of times we sent a PMP request.
	metricPMPSent = newCounter("portmap_pmp_sent")

	// metricPMPOK counts the number of times
	// we received a successful PMP response.
	metricPMPOK = newCounter("portmap_pmp_ok")

	// metricPMPUnhandledOpcode counts the number of times
	// we received an unhandled PMP opcode.
	metricPMPUnhandledOpcode = newCounter("portmap_pmp_unhandled_opcode")

	// metricPMPUnhandledResponseCode counts the number of times
	// we received an unhandled PMP result code.
	metricPMPUnhandledResponseCode = newCounter("portmap_pmp_unhandled_response_code")

	// metricPMPOutOfResources counts the number of times
	// we received a PCP out of resources result code.
	metricPMPOutOfResources = newCounter("portmap_pmp_out_of_resources")

	// metricPMPNetworkFailure counts the number of times
	// we received a PCP network failure result code.
	metricPMPNetworkFailure = newCounter("portmap_pmp_network_failure")

	// metricPMPNotAuthorized counts the number of times
	// we received a PCP not authorized result code.
	metricPMPNotAuthorized = newCounter("portmap_pmp_not_authorized")
)

// UPnP metrics
var (
	// metricUPnPSent counts the number of times we sent a UPnP request.
	metricUPnPSent = newCounter("portmap_upnp_sent")

	// metricUPnPResponse counts the number of times we received a UPnP response.
	metricUPnPResponse = newCounter("portmap_upnp_response")

	// metricUPnPResponseAlternatePort counts the number of times we
	// received a UPnP response from a port other than the UPnP port.
	metricUPnPResponseAlternatePort = newCounter("portmap_upnp_response_alternate_port")

	// metricUPnPSelectLegacy counts the number of times that a legacy
	// service was found in a UPnP response.
	metricUPnPSelectLegacy = newCounter("portmap_upnp_select_legacy")

	// metricUPnPSelectSingle counts the number of times that only a single
	// UPnP device was available in selectBestService.
	metricUPnPSelectSingle = newCounter("portmap_upnp_select_single")

	// metricUPnPSelectMultiple counts the number of times that we need to
	// select from among multiple UPnP devices in selectBestService.
	metricUPnPSelectMultiple = newCounter("portmap_upnp_select_multiple")

	// metricUPnPSelectExternalPublic counts the number of times that
	// selectBestService picked a UPnP device with an external public IP.
	metricUPnPSelectExternalPublic = newCounter("portmap_upnp_select_external_public")

	// metricUPnPSelectExternalPrivate counts the number of times that
	// selectBestService picked a UPnP device with an external private IP.
	metricUPnPSelectExternalPrivate = newCounter("portmap_upnp_select_external_private")

	// metricUPnPSelectUp counts the number of times that selectBestService
	// picked a UPnP device that was up but with no external IP.
	metricUPnPSelectUp = newCounter("portmap_upnp_select_up")

	// metricUPnPSelectNone counts the number of times that selectBestService
	// picked a UPnP device that is not up.
	metricUPnPSelectNone = newCounter("portmap_upnp_select_none")

	// metricUPnPParseErr counts the number of times we failed to parse a UPnP response.
	metricUPnPParseErr = newCounter("portmap_upnp_parse_err")

	// metricUPnPOK counts the number of times we received a usable UPnP response.
	metricUPnPOK = newCounter("portmap_upnp_ok")

	// metricUPnPUpdatedMeta counts the number of times
	// we received a UPnP response with a new meta.
	metricUPnPUpdatedMeta = newCounter("portmap_upnp_updated_meta")
)

// UPnP error metric that's keyed by code; lazily registered on first read
var (
	metricUPnPErrorsByCode metricMap
)

func getUPnPErrorsMetric(code int) *metric {
	mm := metricUPnPErrorsByCode.loadOrInit(code, func() *metric {
		// Metric names cannot contain a hyphen, so we handle negative
		// numbers by prefixing the name with a "minus_".
		var codeStr string
		if code < 0 {
			codeStr = fmt.Sprintf("portmap_upnp_errors_with_code_minus_%d", -code)
		} else {
			codeStr = fmt.Sprintf("portmap_upnp_errors_with_code_%d", code)
		}

		return newCounter(codeStr)
	})
	return mm
}
