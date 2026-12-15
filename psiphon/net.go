/*
 * Copyright (c) 2015, Psiphon Inc.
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

package psiphon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	std_errors "errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/fragmentor"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/resolver"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/tlsdialer"
	utls "github.com/Psiphon-Labs/utls"
	"golang.org/x/net/bpf"
	"golang.org/x/net/http/httpguts"
)

// listenUnixProxySocket creates a Unix domain socket listener for a local
// proxy, safely handling the case where a socket file already exists at the
// path.
//
// For abstract namespace sockets (paths with a leading "@"), there is no
// filesystem entry, so it simply listens.
//
// For filesystem sockets, it attempts to listen first. If the path is already
// in use, it removes the path and retries only when the path is confirmed to
// be a stale socket: the path must be a socket file and a test dial must fail
// with ECONNREFUSED (confirming no listener is bound to it). An active socket
// is never unlinked. In that case an "address already in use" error is
// returned
func listenUnixProxySocket(path string) (net.Listener, error) {

	if strings.HasPrefix(path, "@") {
		listener, err := net.Listen("unix", path)
		if err != nil {
			return nil, errors.Trace(err)
		}
		return listener, nil
	}

	listener, err := net.Listen("unix", path)
	if err == nil {
		return listener, nil
	}
	if !IsAddressInUseError(err) {
		return nil, errors.Trace(err)
	}

	// The path is in use. Only remove it if it is a confirmed stale socket.

	fileInfo, statErr := os.Lstat(path)
	if statErr != nil {
		// Could not stat the path; surface the original listen error.
		return nil, errors.Trace(err)
	}
	if fileInfo.Mode()&os.ModeSocket == 0 {
		// Not a socket; never remove arbitrary files.
		return nil, errors.Tracef(
			"local proxy Unix socket path is an existing non-socket file: %s", path)
	}

	// Test dial to determine whether the socket is active or stale. A
	// successful dial means another listener is bound; do not unlink it.
	testConn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
	if dialErr == nil {
		testConn.Close()
		return nil, errors.Trace(err)
	}

	// Only ECONNREFUSED reliably indicates a stale socket with no listener.
	// Any other error (EACCES/EPERM, timeout, etc.) does not prove staleness,
	// so do not remove the path; return the original bind error.
	if !std_errors.Is(dialErr, syscall.ECONNREFUSED) {
		return nil, errors.Trace(err)
	}

	// Stale socket: remove it and retry.
	if removeErr := os.Remove(path); removeErr != nil {
		return nil, errors.Trace(removeErr)
	}
	listener, err = net.Listen("unix", path)
	if err != nil {
		return nil, errors.Trace(err)
	}
	return listener, nil
}

// DialConfig contains parameters to determine the behavior
// of a Psiphon dialer (TCPDial, UDPDial, MeekDial, etc.)
type DialConfig struct {

	// DiagnosticID is the server ID to record in any diagnostics notices.
	DiagnosticID string

	// UpstreamProxyURL specifies a proxy to connect through.
	// E.g., "http://proxyhost:8080"
	//       "socks5://user:password@proxyhost:1080"
	//       "socks4a://proxyhost:1080"
	//       "http://NTDOMAIN\NTUser:password@proxyhost:3375"
	//
	// Certain tunnel protocols require HTTP CONNECT support
	// when a HTTP proxy is specified. If CONNECT is not
	// supported, those protocols will not connect.
	//
	// UpstreamProxyURL is not used by UDPDial.
	UpstreamProxyURL string

	// CustomHeaders is a set of additional arbitrary HTTP headers that are
	// added to all plaintext HTTP requests and requests made through an HTTP
	// upstream proxy when specified by UpstreamProxyURL.
	CustomHeaders http.Header

	// BPFProgramInstructions specifies a BPF program to attach to the dial
	// socket before connecting.
	BPFProgramInstructions []bpf.RawInstruction

	// DeviceBinder, when not nil, is applied when dialing UDP/TCP. See:
	// DeviceBinder doc.
	DeviceBinder DeviceBinder

	// IPv6Synthesizer, when not nil, is applied when dialing UDP/TCP. See:
	// IPv6Synthesizer doc.
	IPv6Synthesizer IPv6Synthesizer

	// ResolveIP is used to resolve destination domains. ResolveIP should
	// return either at least one IP address or an error.
	ResolveIP func(context.Context, string) ([]net.IP, error)

	// ResolvedIPCallback, when set, is called with the IP address that was
	// dialed. This is either the specified IP address in the dial address,
	// or the resolved IP address in the case where the dial address is a
	// domain name.
	// The callback may be invoked by a concurrent goroutine.
	ResolvedIPCallback func(string)

	// TrustedCACertificatesFilename specifies a file containing trusted
	// CA certs. See Config.TrustedCACertificatesFilename.
	TrustedCACertificatesFilename string

	// FragmentorConfig specifies whether to layer a fragmentor.Conn on top
	// of dialed TCP conns, and the fragmentation configuration to use.
	FragmentorConfig *fragmentor.Config

	// UpstreamProxyErrorCallback is called when a dial fails due to an upstream
	// proxy error. As the upstream proxy is user configured, the error message
	// may need to be relayed to the user.
	UpstreamProxyErrorCallback func(error)

	// CustomDialer overrides the dialer created by NewNetDialer/NewTCPDialer.
	// When CustomDialer is set, all other DialConfig parameters are ignored by
	// NewNetDialer/NewTCPDialer. Other DialConfig consumers may still reference
	// other DialConfig parameters; for example MeekConfig still uses
	// TrustedCACertificatesFilename.
	CustomDialer common.Dialer
}

// NetworkConnectivityChecker defines the interface to the external
// HasNetworkConnectivity provider, which call into the host application to
// check for network connectivity.
type NetworkConnectivityChecker interface {
	// TODO: change to bool return value once gobind supports that type
	HasNetworkConnectivity() int
}

// DeviceBinder defines the interface to the external BindToDevice provider
// which calls into the host application to bind sockets to specific devices.
// This is used for VPN routing exclusion.
// The string return value should report device information for diagnostics.
type DeviceBinder interface {
	BindToDevice(fileDescriptor int) (string, error)
}

// DNSServerGetter defines the interface to the external GetDNSServers provider
// which calls into the host application to discover the native network DNS
// server settings.
type DNSServerGetter interface {
	GetDNSServers() []string
}

// IPv6Synthesizer defines the interface to the external IPv6Synthesize
// provider which calls into the host application to synthesize IPv6 addresses
// from IPv4 ones. This is used to correctly lookup IPs on DNS64/NAT64
// networks.
type IPv6Synthesizer interface {
	IPv6Synthesize(IPv4Addr string) string
}

// HasIPv6RouteGetter defines the interface to the external HasIPv6Route
// provider which calls into the host application to determine if the host
// has an IPv6 route.
type HasIPv6RouteGetter interface {
	// TODO: change to bool return value once gobind supports that type
	HasIPv6Route() int
}

// NetworkIDGetter defines the interface to the external GetNetworkID
// provider, which returns an identifier for the host's current active
// network.
//
// The identifier is a string that indicates the network type and
// identity; for example "WIFI-<interface address>" or "MOBILE-<MCC/MNC>". As
// this network ID is personally identifying, it is only used locally in the
// client to determine network context and is not sent to the Psiphon server.
// The identifer will be logged in diagnostics messages; in this case only the
// substring before the first "-" is logged, so all PII must appear after the
// first "-".
//
// NetworkIDGetter.GetNetworkID must always return an identifier value, as
// logic that uses GetNetworkID, including tactics, is intended to proceed
// regardless of whether an accurate network identifier can be obtained. The
// the provider shall return "UNKNOWN" when an accurate network
// identifier cannot be obtained. Best-effort is acceptable: e.g., return just
// "WIFI" when only the type of the network but no details can be determined.
//
// Network IDs are best-effort local keys, not exact network identities. A key
// that is stable but shared by more than one network is preferable to one
// that changes repeatedly on a single network, as each new key starts with no
// stored network-specific state. Callers must tolerate both outcomes:
//   - The key for a single interface can change as addresses arrive or are
//     renumbered; for example, an IPv6 prefix-based ID followed by the
//     existing IPv4-based ID after DHCP completes, or a different ID when a
//     preferred unique local IPv6 prefix appears later.
//   - Distinct networks can produce the same key.
//
// The network type is sent to Psiphon servers and logged as
// server_tunnel.network_type. To ensure consistency in stats, all providers
// must use the same network type string values, currently consisting of:
// - "WIFI" for a Wi-Fi network
// - "MOBILE" for a mobile/cellular network
// - "WIRED" for a wired network
// - "VPN" for a VPN network
// - "UNKNOWN" for when the network type cannot be determined
//
// Note that the functions psiphon.GetNetworkType, psiphon.getInproxyNetworkType,
// and inproxy.GetNetworkType must all be updated when new network types are added.
type NetworkIDGetter interface {
	GetNetworkID() string
}

// RefractionNetworkingDialer implements psiphon/common/refraction.Dialer.
type RefractionNetworkingDialer struct {
	config *DialConfig
}

// NewRefractionNetworkingDialer creates a new RefractionNetworkingDialer.
func NewRefractionNetworkingDialer(config *DialConfig) *RefractionNetworkingDialer {
	return &RefractionNetworkingDialer{
		config: config,
	}
}

func (d *RefractionNetworkingDialer) DialContext(
	ctx context.Context,
	network string,
	laddr string,
	raddr string) (net.Conn, error) {

	switch network {
	case "tcp", "tcp4", "tcp6":

		if laddr != "" {
			return nil, errors.TraceNew("unexpected laddr for tcp dial")
		}
		tcpDialer := NewTCPDialer(d.config)
		conn, err := tcpDialer(ctx, "tcp", raddr)
		if err != nil {
			return nil, errors.Trace(err)
		}
		return conn, nil

	case "udp", "udp4", "udp6":

		udpConn, _, err := NewUDPConn(ctx, network, true, laddr, raddr, d.config)
		if err != nil {
			return nil, errors.Trace(err)
		}
		// Ensure blocked packet writes eventually timeout.
		conn := &common.WriteTimeoutUDPConn{
			UDPConn: udpConn,
		}
		return conn, nil

	default:
		return nil, errors.Tracef("unsupported network: %s", network)
	}
}

// LocalProxyRelay sends to remoteConn bytes received from localConn,
// and sends to localConn bytes received from remoteConn.
//
// LocalProxyRelay must close localConn in order to interrupt blocking
// I/O calls when the upstream port forward is closed. remoteConn is
// also closed before returning.
//
// Limitation: if one copy is blocked writing localConn while the other is
// blocked reading it, closing only the remote transport may not promptly stop
// the relay.
func LocalProxyRelay(config *Config, proxyType string, localConn, remoteConn net.Conn) {

	closing := int32(0)

	copyWaitGroup := new(sync.WaitGroup)
	copyWaitGroup.Add(1)

	go func() {
		defer copyWaitGroup.Done()

		_, err := RelayCopyBuffer(config, localConn, remoteConn)
		if err != nil && atomic.LoadInt32(&closing) != 1 {
			NoticeLocalProxyError(proxyType, errors.TraceMsg(err, "Relay failed"))
		}

		// When the server closes a port forward, ex. due to idle timeout,
		// remoteConn.Read will return EOF, which causes the downstream io.Copy to
		// return (with a nil error). To ensure the downstream local proxy
		// connection also closes at this point, we interrupt the blocking upstream
		// io.Copy by closing localConn.

		atomic.StoreInt32(&closing, 1)
		localConn.Close()
	}()

	_, err := RelayCopyBuffer(config, remoteConn, localConn)
	if err != nil && atomic.LoadInt32(&closing) != 1 {
		NoticeLocalProxyError(proxyType, errors.TraceMsg(err, "Relay failed"))
	}

	// When a local proxy peer connection closes, localConn.Read will return EOF.
	// As above, close the other end of the relay to ensure immediate shutdown,
	// as no more data can be relayed.

	atomic.StoreInt32(&closing, 1)
	remoteConn.Close()

	copyWaitGroup.Wait()
}

// RelayCopyBuffer performs an io.Copy, optionally using a smaller buffer when
// config.LimitRelayBufferSizes is set.
func RelayCopyBuffer(config *Config, dst io.Writer, src io.Reader) (int64, error) {

	// By default, io.CopyBuffer will allocate a 32K buffer when a nil buffer
	// is passed in. When configured, make and specify a smaller buffer. But
	// only if src doesn't implement WriterTo and dst doesn't implement
	// ReaderFrom, as in those cases io.CopyBuffer entirely avoids a buffer
	// allocation.

	var buffer []byte
	if config.LimitRelayBufferSizes {
		_, isWT := src.(io.WriterTo)
		_, isRF := dst.(io.ReaderFrom)
		if !isWT && !isRF {
			buffer = make([]byte, 4096)
		}
	}

	// Do not wrap any I/O errors
	return io.CopyBuffer(dst, src, buffer)
}

// WaitForNetworkConnectivity uses a NetworkConnectivityChecker to
// periodically check for network connectivity. It returns true if no
// NetworkConnectivityChecker is provided (waiting is disabled) or when
// NetworkConnectivityChecker.HasNetworkConnectivity() indicates
// connectivity. It waits and polls the checker once a second. When
// additionalConditionChecker is not nil, it must also return true for
// WaitForNetworkConnectivity to return true. When the context is done, false
// is returned immediately.
func WaitForNetworkConnectivity(
	ctx context.Context,
	connectivityChecker NetworkConnectivityChecker,
	additionalConditionChecker func() bool) bool {

	if (connectivityChecker == nil || connectivityChecker.HasNetworkConnectivity() == 1) &&
		(additionalConditionChecker == nil || additionalConditionChecker()) {
		return true
	}

	NoticeInfo("waiting for network connectivity")

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		if (connectivityChecker == nil || connectivityChecker.HasNetworkConnectivity() == 1) &&
			(additionalConditionChecker == nil || additionalConditionChecker()) {
			return true
		}

		select {
		case <-ticker.C:
			// Check HasNetworkConnectivity again
		case <-ctx.Done():
			return false
		}
	}
}

// NewResolver creates a new resolver using the specified config.
// deviceBinder, when non-nil, is applied to the resolver's UDP DNS sockets;
// pass nil when the resolve doesn't need to be excluded from any VPN
// routing.
func NewResolver(config *Config, deviceBinder DeviceBinder) *resolver.Resolver {

	p := config.GetParameters().Get()

	networkConfig := &resolver.NetworkConfig{
		LogWarning:                func(err error) { NoticeWarning("ResolveIP: %v", err) },
		LogHostnames:              config.EmitDiagnosticNetworkParameters,
		CacheExtensionInitialTTL:  p.Duration(parameters.DNSResolverCacheExtensionInitialTTL),
		CacheExtensionVerifiedTTL: p.Duration(parameters.DNSResolverCacheExtensionVerifiedTTL),
	}

	if config.DNSServerGetter != nil {
		networkConfig.GetDNSServers = config.DNSServerGetter.GetDNSServers
	}

	if deviceBinder != nil {
		networkConfig.BindToDevice = deviceBinder.BindToDevice
		networkConfig.AllowDefaultResolverWithBindToDevice =
			config.AllowDefaultDNSResolverWithBindToDevice
	}

	if config.IPv6Synthesizer != nil {
		networkConfig.IPv6Synthesize = config.IPv6Synthesizer.IPv6Synthesize
	}

	if config.HasIPv6RouteGetter != nil {
		networkConfig.HasIPv6Route = func() bool {
			return config.HasIPv6RouteGetter.HasIPv6Route() == 1
		}
	}

	return resolver.NewResolver(networkConfig, config.GetNetworkID())
}

// UntunneledResolveIP is used to resolve domains for untunneled dials,
// including remote server list and upgrade downloads.
func UntunneledResolveIP(
	ctx context.Context,
	config *Config,
	resolver *resolver.Resolver,
	hostname string,
	frontingProviderID string) ([]net.IP, error) {

	// Limitations: for untunneled resolves, there is currently no resolve
	// parameter replay.

	params, err := resolver.MakeResolveParameters(
		config.GetParameters().Get(), frontingProviderID, hostname)
	if err != nil {
		return nil, errors.Trace(err)
	}

	IPs, err := resolver.ResolveIP(
		ctx,
		config.GetNetworkID(),
		params,
		hostname)
	if err != nil {
		return nil, errors.Trace(err)
	}

	return IPs, nil
}

// makeFrontedHTTPClient returns a net/http.Client which is
// configured to use domain fronting and custom dialing features -- including
// BindToDevice, etc. One or more fronting specs must be provided, i.e.
// len(frontingSpecs) must be greater than 0. A function is returned which,
// if non-nil, can be called after each request made with the net/http.Client
// completes to retrieve the set of API parameter values applied to the request.
//
// The caller is responsible for applying a context to requests made with the
// returned http.Client. Each request establishes its own meek connection,
// which is dialed with the request context.
//
// payloadSecure must only be set if all HTTP plaintext payloads sent through
// the returned net/http.Client will be wrapped in their own transport security
// layer, which permits skipping of server certificate verification.
func makeFrontedHTTPClient(
	config *Config,
	tunnel *Tunnel,
	frontingSpecs parameters.FrontingSpecs,
	selectedFrontingProviderID func(string),
	useDeviceBinder,
	skipVerify,
	disableSystemRootCAs,
	payloadSecure bool,
	tlsCache utls.ClientSessionCache) (*http.Client, func() common.APIParameters, error) {

	frontedHTTPClient, err := newFrontedHTTPClientInstance(
		config, tunnel, frontingSpecs, selectedFrontingProviderID,
		useDeviceBinder, skipVerify, disableSystemRootCAs, payloadSecure, tlsCache)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}

	getParams := func() common.APIParameters {
		return common.APIParameters(frontedHTTPClient.frontedHTTPDialParameters.GetMetrics())
	}

	return &http.Client{
		Transport: common.NewHTTPRoundTripper(frontedHTTPClient.RoundTrip),
	}, getParams, nil
}

// meekHTTPResponseReadCloser wraps an http.Response.Body received over a
// MeekConn in MeekModePlaintextRoundTrip and exposes an io.ReadCloser. Close
// closes the meek conn and response body.
type meekHTTPResponseReadCloser struct {
	conn         *MeekConn
	responseBody io.ReadCloser
}

// newMeekHTTPResponseReadCloser creates a meekHTTPResponseReadCloser.
func newMeekHTTPResponseReadCloser(meekConn *MeekConn, responseBody io.ReadCloser) *meekHTTPResponseReadCloser {
	return &meekHTTPResponseReadCloser{
		conn:         meekConn,
		responseBody: responseBody,
	}
}

// Read implements the io.Reader interface.
func (meek *meekHTTPResponseReadCloser) Read(p []byte) (n int, err error) {
	return meek.responseBody.Read(p)
}

// Read implements the io.Closer interface.
func (meek *meekHTTPResponseReadCloser) Close() error {
	err := meek.responseBody.Close()
	_ = meek.conn.Close()
	return err
}

// MakeUntunneledHTTPClient returns a net/http.Client which is configured to
// use custom dialing features -- including BindToDevice, etc. A function is
// returned which, if non-nil, can be called after each request made with the
// net/http.Client completes to retrieve the set of API parameter values
// applied to the request.
//
// The caller is responsible for applying a context to requests made with the
// returned http.Client. The request context is applied to underlying TCP and
// TLS dials when domain fronting is not used; fronted requests also use the
// request context for dialing.
func MakeUntunneledHTTPClient(
	config *Config,
	untunneledDialConfig *DialConfig,
	tlsCache utls.ClientSessionCache,
	skipVerify bool,
	disableSystemRootCAs bool,
	payloadSecure bool,
	frontingSpecs parameters.FrontingSpecs,
	frontingUseDeviceBinder bool,
	selectedFrontingProviderID func(string)) (*http.Client, func() common.APIParameters, error) {

	if untunneledDialConfig != nil && len(frontingSpecs) != 0 ||
		untunneledDialConfig == nil && len(frontingSpecs) == 0 {
		return nil, nil, errors.TraceNew("expected either dial configuration or fronting specs")
	}

	if len(frontingSpecs) > 0 {

		// Ignore skipVerify because it only applies when there are no
		// fronting specs.
		httpClient, getParams, err := makeFrontedHTTPClient(
			config,
			nil,
			frontingSpecs,
			selectedFrontingProviderID,
			frontingUseDeviceBinder,
			false,
			disableSystemRootCAs,
			payloadSecure,
			tlsCache,
		)
		if err != nil {
			return nil, nil, errors.Trace(err)
		}
		return httpClient, getParams, nil
	}

	dialer := NewTCPDialer(untunneledDialConfig)

	tlsConfig := &tlsdialer.Config{
		Parameters:                    config.GetParameters(),
		Dial:                          dialer,
		UseDialAddrSNI:                true,
		SNIServerName:                 "",
		SkipVerify:                    skipVerify,
		DisableSystemRootCAs:          disableSystemRootCAs,
		TrustedCACertificatesFilename: untunneledDialConfig.TrustedCACertificatesFilename,
		ClientSessionCache:            tlsCache,
	}

	tlsDialer := tlsdialer.NewDialer(tlsConfig)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer(ctx, network, addr)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tlsDialer(ctx, network, addr)
		},
	}

	httpClient := &http.Client{
		Transport: transport,
	}

	return httpClient, nil, nil
}

// MakeTunneledHTTPClient returns a net/http.Client which is configured to use
// custom dialing features including tunneled dialing and, optionally,
// UseTrustedCACertificatesForStockTLS. This http.Client uses stock TLS for
// HTTPS. The caller is responsible for applying a context to requests made
// with the returned http.Client.
func MakeTunneledHTTPClient(
	config *Config,
	tunnel *Tunnel,
	tlsCache utls.ClientSessionCache,
	skipVerify,
	disableSystemRootCAs,
	payloadSecure bool,
	frontingSpecs parameters.FrontingSpecs,
	selectedFrontingProviderID func(string)) (*http.Client, func() common.APIParameters, error) {

	// Note: there is no dial context since SSH port forward dials cannot
	// be interrupted directly. Closing the tunnel will interrupt the dials.

	if len(frontingSpecs) > 0 {

		// Ignore skipVerify because it only applies when there are no
		// fronting specs.
		httpClient, getParams, err := makeFrontedHTTPClient(
			config,
			tunnel,
			frontingSpecs,
			selectedFrontingProviderID,
			false,
			false,
			disableSystemRootCAs,
			payloadSecure,
			tlsCache)
		if err != nil {
			return nil, nil, errors.Trace(err)
		}
		return httpClient, getParams, nil
	}

	tunneledDialer := func(_, addr string) (net.Conn, error) {
		// Set alwaysTunneled to ensure the http.Client traffic is always tunneled,
		// even when split tunnel mode is enabled.
		conn, _, err := tunnel.DialTCPChannel(addr, true, nil)
		return conn, errors.Trace(err)
	}

	transport := &http.Transport{
		Dial: tunneledDialer,
	}

	if skipVerify {

		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	} else if config.TrustedCACertificatesFilename != "" {

		rootCAs := x509.NewCertPool()
		certData, err := ioutil.ReadFile(config.TrustedCACertificatesFilename)
		if err != nil {
			return nil, nil, errors.Trace(err)
		}
		rootCAs.AppendCertsFromPEM(certData)
		transport.TLSClientConfig = &tls.Config{RootCAs: rootCAs}
	}

	return &http.Client{
		Transport: transport,
	}, nil, nil
}

// MakeDownloadHTTPClient is a helper that sets up a http.Client for use either
// untunneled or through a tunnel. True is returned if the http.Client is setup
// for use through a tunnel; otherwise it is setup for untunneled use. A
// function is returned which, if non-nil, can be called after each request
// made with the http.Client completes to retrieve the set of API
// parameter values applied to the request.
func MakeDownloadHTTPClient(
	config *Config,
	tunnel *Tunnel,
	untunneledDialConfig *DialConfig,
	tlsCache utls.ClientSessionCache,
	skipVerify,
	disableSystemRootCAs,
	payloadSecure bool,
	frontingSpecs parameters.FrontingSpecs,
	frontingUseDeviceBinder bool,
	selectedFrontingProviderID func(string)) (*http.Client, bool, func() common.APIParameters, error) {

	var httpClient *http.Client
	var getParams func() common.APIParameters
	var err error

	tunneled := tunnel != nil

	if tunneled {

		httpClient, getParams, err = MakeTunneledHTTPClient(
			config,
			tunnel,
			tlsCache,
			skipVerify || disableSystemRootCAs,
			disableSystemRootCAs,
			payloadSecure,
			frontingSpecs,
			selectedFrontingProviderID)
		if err != nil {
			return nil, false, nil, errors.Trace(err)
		}

	} else {

		var dialConfig *DialConfig
		if len(frontingSpecs) == 0 {
			// Must only set DialConfig if there are no fronting specs.
			dialConfig = untunneledDialConfig
		}

		httpClient, getParams, err = MakeUntunneledHTTPClient(
			config,
			dialConfig,
			tlsCache,
			skipVerify,
			disableSystemRootCAs,
			payloadSecure,
			frontingSpecs,
			frontingUseDeviceBinder,
			selectedFrontingProviderID)
		if err != nil {
			return nil, false, nil, errors.Trace(err)
		}
	}

	return httpClient, tunneled, getParams, nil
}

// maxResumeDownloadSize limits the size of a download. See also
// maxAuthenticatedDataPackageDecompressedSize in
// psiphon/common/authPackage.go.
const maxResumeDownloadSize = 1 << 30

// ResumeDownload is a reusable helper that downloads requestUrl via the
// httpClient, storing the result in downloadFilename when the download is
// complete. Intermediate, partial downloads state is stored in
// downloadFilename.part and downloadFilename.part.etag.
// Any existing downloadFilename file will be overwritten.
// Downloads larger than 1 GiB, including partial data, are rejected.
//
// In the case where the remote object has changed while a partial download
// is to be resumed, the partial state is reset and resumeDownload fails.
// The caller must restart the download.
//
// When ifNoneMatchETag is specified, no download is made if the remote
// object has the same ETag. ifNoneMatchETag has an effect only when no
// partial download is in progress.
func ResumeDownload(
	ctx context.Context,
	httpClient *http.Client,
	downloadURL string,
	userAgent string,
	downloadFilename string,
	ifNoneMatchETag string) (int64, string, error) {

	partialFilename := fmt.Sprintf("%s.part", downloadFilename)

	partialETagFilename := fmt.Sprintf("%s.part.etag", downloadFilename)

	file, err := os.OpenFile(partialFilename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return 0, "", errors.Trace(err)
	}
	defer file.Close()

	resetPartialDownload := func() {
		// On Windows, file must be closed before it can be deleted.
		file.Close()

		err := os.Remove(partialFilename)
		if err != nil && !os.IsNotExist(err) {
			NoticeWarning("reset partial download failed: %s", err)
		}

		err = os.Remove(partialETagFilename)
		if err != nil && !os.IsNotExist(err) {
			NoticeWarning("reset partial download ETag failed: %s", err)
		}
	}

	fileInfo, err := file.Stat()
	if err != nil {
		return 0, "", errors.Trace(err)
	}

	if fileInfo.Size() > maxResumeDownloadSize {
		resetPartialDownload()
		return 0, "", errors.TraceNew("download exceeds maximum size")
	}

	// A partial download should have an ETag which is to be sent with the
	// Range request to ensure that the source object is the same as the
	// one that is partially downloaded.
	var partialETag []byte
	if fileInfo.Size() > 0 {

		partialETag, err = ioutil.ReadFile(partialETagFilename)
		if err == nil && (len(partialETag) == 0 ||
			!httpguts.ValidHeaderFieldValue(string(partialETag))) {
			err = std_errors.New("empty or invalid ETag")
		}

		// When the ETag can't be loaded or is invalid, delete the partial download.
		// To keep the code simple, there is no immediate, inline retry here;
		// the caller is expected to retry on its normal schedule.
		if err != nil {
			resetPartialDownload()

			return 0, "", errors.Tracef(
				"failed to load partial download ETag: %s", err)
		}
	}

	request, err := http.NewRequest("GET", downloadURL, nil)
	if err != nil {
		return 0, "", errors.Trace(err)
	}

	request = request.WithContext(ctx)

	request.Header.Set("User-Agent", userAgent)

	request.Header.Add("Range", fmt.Sprintf("bytes=%d-", fileInfo.Size()))

	if partialETag != nil {

		// Note: not using If-Range, since not all host servers support it.
		// Using If-Match means we need to check for status code 412 and reset
		// when the ETag has changed since the last partial download.
		request.Header.Add("If-Match", string(partialETag))

	} else if ifNoneMatchETag != "" {

		// Can't specify both If-Match and If-None-Match. Behavior is undefined.
		// https://www.w3.org/Protocols/rfc2616/rfc2616-sec14.html#sec14.26
		// So for downloaders that store an ETag and wish to use that to prevent
		// redundant downloads, that ETag is sent as If-None-Match in the case
		// where a partial download is not in progress. When a partial download
		// is in progress, the partial ETag is sent as If-Match: either that's
		// a version that was never fully received, or it's no longer current in
		// which case the response will be StatusPreconditionFailed, the partial
		// download will be discarded, and then the next retry will use
		// If-None-Match.

		// Note: in this case, fileInfo.Size() == 0

		request.Header.Add("If-None-Match", ifNoneMatchETag)
	}

	response, err := httpClient.Do(request)

	// The resumeable download may ask for bytes past the resource range
	// since it doesn't store the "completed download" state. In this case,
	// the HTTP server returns 416. Otherwise, we expect 206. We may also
	// receive 412 on ETag mismatch.
	if err == nil &&
		(response.StatusCode != http.StatusPartialContent &&

			// Certain http servers return 200 OK where we expect 206, so accept that.
			response.StatusCode != http.StatusOK &&

			response.StatusCode != http.StatusRequestedRangeNotSatisfiable &&
			response.StatusCode != http.StatusPreconditionFailed &&
			response.StatusCode != http.StatusNotModified) {
		response.Body.Close()
		err = fmt.Errorf("unexpected response status code: %d", response.StatusCode)
	}
	if err != nil {

		// Redact URL from "net/http" error message.
		if !GetEmitNetworkParameters() {
			errStr := err.Error()
			err = std_errors.New(strings.Replace(errStr, downloadURL, "[redacted]", -1))
		}

		return 0, "", errors.Trace(err)
	}
	defer response.Body.Close()

	responseETag := response.Header.Get("ETag")

	if response.StatusCode == http.StatusPreconditionFailed {
		// When the ETag no longer matches, delete the partial download. As above,
		// simply failing and relying on the caller's retry schedule.
		resetPartialDownload()
		return 0, "", errors.TraceNew("partial download ETag mismatch")

	} else if response.StatusCode == http.StatusNotModified {
		// This status code is possible in the "If-None-Match" case. Don't leave
		// any partial download in progress. Caller should check that responseETag
		// matches ifNoneMatchETag.
		resetPartialDownload()
		return 0, responseETag, nil
	}

	partialSize := fileInfo.Size()
	if response.StatusCode == http.StatusOK && partialSize > 0 {
		// The server ignored Range and sent the whole resource, so restart
		// the download. Truncate by name: on Windows, an append-only handle
		// can't be truncated.
		err = os.Truncate(partialFilename, 0)
		if err != nil {
			resetPartialDownload()
			return 0, "", errors.Trace(err)
		}
		partialSize = 0
	}

	if response.StatusCode == http.StatusRequestedRangeNotSatisfiable {

		// The Range request started at the end of the resource, so the
		// partial download is already complete; this happens when a previous
		// attempt was interrupted after the body was received and before the
		// rename. The response body is an error message, not resource data,
		// and must not be appended to the download.
		//
		// When the response reports the complete resource size and it doesn't
		// match the partial download, the partial download is not a complete
		// copy of the resource; discard it.
		//
		// A 416 response typically doesn't include an ETag, so the partial
		// download ETag, which was sent as If-Match, is returned.

		contentRange := response.Header.Get("Content-Range")
		if strings.HasPrefix(contentRange, "bytes */") {
			size, err := strconv.ParseInt(
				strings.TrimPrefix(contentRange, "bytes */"), 10, 64)
			if err == nil && size != fileInfo.Size() {
				resetPartialDownload()
				return 0, "", errors.TraceNew("partial download size mismatch")
			}
		}

		if responseETag == "" && partialETag != nil {
			responseETag = string(partialETag)
		}

		err = file.Close()
		if err != nil {
			return 0, "", errors.Trace(err)
		}

		// Remove if exists, to enable rename
		os.Remove(downloadFilename)

		err = os.Rename(partialFilename, downloadFilename)
		if err != nil {
			return 0, "", errors.Trace(err)
		}

		os.Remove(partialETagFilename)

		return 0, responseETag, nil
	}

	remainingBytes := maxResumeDownloadSize - partialSize
	if response.ContentLength > remainingBytes {
		resetPartialDownload()
		return 0, "", errors.TraceNew("download exceeds maximum size")
	}

	// Not making failure to write ETag file fatal, in case the entire download
	// succeeds in this one request.
	_ = ioutil.WriteFile(partialETagFilename, []byte(responseETag), 0600)

	// A partial download occurs when this copy is interrupted. The io.Copy
	// will fail, leaving a partial download in place (.part and .part.etag).
	n, err := io.Copy(
		NewSyncFileWriter(file), io.LimitReader(response.Body, remainingBytes+1))

	// From this point, n bytes are indicated as downloaded, even if there is
	// an error; the caller may use this to report partial download progress.

	if n > remainingBytes {
		resetPartialDownload()
		return n, "", errors.TraceNew("download exceeds maximum size")
	}
	if err != nil {
		return n, "", errors.Trace(err)
	}

	// Ensure the file is flushed to disk. The deferred close
	// will be a noop when this succeeds.
	err = file.Close()
	if err != nil {
		return n, "", errors.Trace(err)
	}

	// Remove if exists, to enable rename
	os.Remove(downloadFilename)

	err = os.Rename(partialFilename, downloadFilename)
	if err != nil {
		return n, "", errors.Trace(err)
	}

	os.Remove(partialETagFilename)

	return n, responseETag, nil
}

// UntunneledTransferHTTPClientFactory creates HTTP clients for successive
// untunneled transfer attempts. Each attempt selects a URL from the
// TransferURLs input, adhering to OnlyAfterAttempts, and applying fronting
// specs where configured.
//
// Fronted HTTP dial parameter replay implicitly uses any already open
// datastore and proceeds without replay when the datastore is unavailable.
// See SendFeedback for details and limitations.
//
// Downloaded payloads are expected to be independently authenticated by the
// caller as some TransferURL configurations may not authenticate the origin
// server.
//
// The caller owns every HTTP client returned by NextHTTPClient. Before
// calling the factory Close, the caller must stop using factory HTTP clients
// as Close stops their shared resolver.
//
// The device binder is always applied to all dials. When the config specifies
// a split-interface configuration, the upstream device binder is applied.
// Unlike SendFeedback, there is no VPN mode that skips the device binder.
//
// UntunneledTransferHTTPClientFactory is not safe for concurrent use.
type UntunneledTransferHTTPClientFactory struct {
	config               *Config
	transferURLs         parameters.TransferURLs
	nextAttempt          int
	resolver             *resolver.Resolver
	untunneledDialConfig *DialConfig
	tlsCache             utls.ClientSessionCache
	closed               bool
}

// NewUntunneledTransferHTTPClientFactory creates an
// UntunneledTransferHTTPClientFactory using the specified transferURLs.
//
// The input transferURLs must have already been decoded with
// TransferURLs.DecodeAndValidate
//
// The config must not be used concurrently by a running Controller or other
// operation.
//
// The returned factory is not safe for concurrent use.
func NewUntunneledTransferHTTPClientFactory(
	config *Config,
	transferURLs parameters.TransferURLs) (*UntunneledTransferHTTPClientFactory, error) {

	networkResolver := NewResolver(config, config.deviceBinder())

	factory, err := newUntunneledTransferHTTPClientFactoryWithResolver(
		config, transferURLs, networkResolver)
	if err != nil {
		// On error, the resolver was not installed on the config.
		networkResolver.Stop()
		return nil, errors.Trace(err)
	}

	return factory, nil
}

func newUntunneledTransferHTTPClientFactoryWithResolver(
	config *Config,
	transferURLs parameters.TransferURLs,
	networkResolver *resolver.Resolver) (*UntunneledTransferHTTPClientFactory, error) {

	if len(transferURLs) == 0 {
		return nil, errors.TraceNew("missing transfer URLs")
	}

	err := transferURLs.Validate()
	if err != nil {
		return nil, errors.Trace(err)
	}

	config.SetResolver(networkResolver)

	untunneledDialConfig := &DialConfig{
		UpstreamProxyURL: config.UpstreamProxyURL,
		CustomHeaders:    config.CustomHeaders,
		DeviceBinder:     config.deviceBinder(),
		IPv6Synthesizer:  config.IPv6Synthesizer,
		ResolveIP: func(ctx context.Context, hostname string) ([]net.IP, error) {
			IPs, err := UntunneledResolveIP(
				ctx, config, networkResolver, hostname, "")
			if err != nil {
				return nil, errors.Trace(err)
			}
			return IPs, nil
		},
		TrustedCACertificatesFilename: config.TrustedCACertificatesFilename,
	}

	return &UntunneledTransferHTTPClientFactory{
		config:               config,
		transferURLs:         transferURLs,
		resolver:             networkResolver,
		untunneledDialConfig: untunneledDialConfig,
		tlsCache:             utls.NewLRUClientSessionCache(0),
	}, nil
}

// NextHTTPClient creates an HTTP client for the next transfer attempt.
//
// The returned URL and headers must be used for requests made with the
// client. Every request should provide its own context which controls
// dialing and the request lifecycle.
//
// The returned client may be reused for multiple requests in the same attempt.
// When fronting is used, each request establishes its own meek connection.
//
// The caller owns the returned client. The client must not be used after
// Close.
func (f *UntunneledTransferHTTPClientFactory) NextHTTPClient() (
	*http.Client, *url.URL, http.Header, error) {

	if f.closed {
		return nil, nil, nil, errors.TraceNew(
			"untunneled transfer HTTP client factory is closed")
	}

	transferURL := f.transferURLs.Select(f.nextAttempt)
	if transferURL == nil {
		return nil, nil, nil, errors.TraceNew(
			"no transfer URL available for attempt")
	}

	// Increment even if initialization below fails; this allows a
	// OnlyAfterAttempts > 0 candidate to eventually be attempted in case of
	// initialization errors.
	f.nextAttempt++

	requestURL, err := url.Parse(transferURL.URL)
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	requestHeaders := make(http.Header, len(transferURL.RequestHeaders))
	for name, value := range transferURL.RequestHeaders {
		requestHeaders.Set(name, value)
	}

	dialConfig := f.untunneledDialConfig
	if len(transferURL.FrontingSpecs) > 0 {
		dialConfig = nil
	}

	// The device binder is applied to fronted dials; see
	// UntunneledTransferHTTPClientFactory comment.
	frontingUseDeviceBinder := true

	httpClient, _, err := MakeUntunneledHTTPClient(
		f.config,
		dialConfig,
		f.tlsCache,
		transferURL.SkipVerify,
		f.config.DisableSystemRootCAs,
		true, // payloadSecure
		transferURL.FrontingSpecs,
		frontingUseDeviceBinder,
		func(frontingProviderID string) {
			NoticeInfo(
				"UntunneledTransferHTTPClientFactory.NextHTTPClient: "+
					"selected fronting provider %s for %s",
				frontingProviderID,
				requestURL.String())
		})
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	return httpClient, requestURL, requestHeaders, nil
}

// Close releases resources retained by the factory.
//
// Before calling Close, the caller must cancel or complete all requests, close
// all response bodies, and call CloseIdleConnections on every HTTP client
// returned by NextHTTPClient.
//
// Close stops the shared resolver. Returned clients must not be used after
// Close. Close is not safe for concurrent use.
func (f *UntunneledTransferHTTPClientFactory) Close() {
	if f.closed {
		return
	}
	f.closed = true

	f.config.SetResolver(nil)
	f.resolver.Stop()
}
