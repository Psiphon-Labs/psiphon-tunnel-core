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
	"bytes"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	tls "github.com/Psiphon-Labs/psiphon-tls"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/deviceregion"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/inproxy"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/light"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/networkid"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/quic"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/resolver"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/transforms"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/tun"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	TUNNEL_POOL_SIZE     = 1
	MAX_TUNNEL_POOL_SIZE = 32

	// Psiphon data directory name, relative to config.DataRootDirectory.
	// See config.GetPsiphonDataDirectory().
	PsiphonDataDirectoryName = "ca.psiphon.PsiphonTunnel.tunnel-core"

	// Filename constants, all relative to config.GetPsiphonDataDirectory().
	HomepageFilename        = "homepage"
	NoticesFilename         = "notices"
	OldNoticesFilename      = "notices.1"
	UpgradeDownloadFilename = "upgrade"
)

// Config is the Psiphon configuration specified by the application. This
// configuration controls the behavior of the core tunnel functionality.
//
// To distinguish omitted timeout params from explicit 0 value timeout params,
// corresponding fields are int pointers. nil means no value was supplied and
// to use the default; a non-nil pointer to 0 means no timeout.
type Config struct {
	// DataRootDirectory is the directory in which to store persistent files,
	// which contain information such as server entries. By default, current
	// working directory.
	//
	// Psiphon will assume full control of files under this directory. They may
	// be deleted, moved or overwritten.
	DataRootDirectory string `json:",omitempty"`

	// DisableDataStoreFileLock disables the datastore's process-level file lock.
	//
	// The library user MUST ensure that no other library instance, in this
	// or any other process, accesses the same datastore until it is closed,
	// including while this process is suspended. Otherwise, data corruption
	// may occur. Internal transaction synchronization and disk syncing
	// remain enabled.
	//
	// One use case for this flag is to avoid 0xdead10cc in an iOS extension
	// which has its own exclusive datastore.
	//
	// Currently, this applies only to the Bolt datastore adapter and ignored
	// by other adapters.
	DisableDataStoreFileLock bool `json:",omitempty"`

	// DisableForcedGarbageCollection disables DoGarbageCollection and its
	// debug.SetGCPercent and debug.FreeOSMemory calls.
	//
	// This setting applies to the whole process; the last successful Commit
	// determines its value. It does not undo a GC percentage set by an earlier
	// DoGarbageCollection call.
	DisableForcedGarbageCollection bool `json:",omitempty"`

	// UseNoticeFiles configures notice files for writing. If set, homepages
	// will be written to a file created at config.GetHomePageFilename()
	// and notices will be written to a file created at
	// config.GetNoticesFilename().
	//
	// The homepage file may be read after the Tunnels notice with count of 1.
	//
	// The value of UseNoticeFiles sets the size and frequency at which the
	// notices file, config.GetNoticesFilename(), will be rotated. See the
	// comment for UseNoticeFiles for more details. One rotated older file,
	// config.GetOldNoticesFilename(), is retained.
	//
	// The notice files may be may be read at any time; and should be opened
	// read-only for reading. Diagnostic notices are omitted from the notice
	// files.
	//
	// See comment for setNoticeFiles in notice.go for further details.
	UseNoticeFiles *UseNoticeFiles `json:",omitempty"`

	// PropagationChannelId is a string identifier which indicates how the
	// Psiphon client was distributed. This parameter is required. This value
	// is supplied by and depends on the Psiphon Network, and is typically
	// embedded in the client binary.
	PropagationChannelId string `json:",omitempty"`

	// SponsorId is a string identifier which indicates who is sponsoring this
	// Psiphon client. One purpose of this value is to determine the home
	// pages for display. This parameter is required. This value is supplied
	// by and depends on the Psiphon Network, and is typically embedded in the
	// client binary.
	SponsorId string `json:",omitempty"`

	// ClientVersion is the client version number that the client reports to
	// the server. The version number refers to the host client application,
	// not the core tunnel library. One purpose of this value is to enable
	// automatic updates. This value is supplied by and depends on the Psiphon
	// Network, and is typically embedded in the client binary.
	//
	// Note that sending a ClientPlatform string which includes "windows"
	// (case insensitive) and a ClientVersion of <= 44 will cause an error in
	// processing the response to DoConnectedRequest calls.
	ClientVersion string `json:",omitempty"`

	// ClientPlatform is the client platform ("Windows", "Android", etc.) that
	// the client reports to the server.
	ClientPlatform string `json:",omitempty"`

	// ClientAPILevel is the client API or SDK level, such as
	// Build.VERSION.SDK_INT on Android. This value is used for local
	// configuration, as required, and not reported to the server.
	// ClientAPILevel is ignored when 0.
	ClientAPILevel int `json:",omitempty"`

	// ClientFeatures is a list of feature names denoting enabled application
	// features. Clients report enabled features to the server for stats
	// purposes.
	ClientFeatures []string `json:",omitempty"`

	// EgressRegion is a ISO 3166-1 alpha-2 country code which indicates which
	// country to egress from. For the default, "", the best performing server
	// in any country is selected.
	EgressRegion string `json:",omitempty"`

	// SplitTunnelOwnRegion enables split tunnel mode for the client's own
	// country. When enabled, TCP port forward destinations that resolve to
	// the same GeoIP country as the client are connected to directly,
	// untunneled.
	SplitTunnelOwnRegion bool `json:",omitempty"`

	// SplitTunnelRegions enables selected split tunnel mode in which the
	// client specifies a list of ISO 3166-1 alpha-2 country codes for which
	// traffic should be untunneled. TCP port forwards destined to any
	// country specified in SplitTunnelRegions will be untunneled, regardless
	// of whether SplitTunnelOwnRegion is on or off.
	SplitTunnelRegions []string `json:",omitempty"`

	// ListenInterface specifies which interface to listen on.  If no
	// interface is provided then listen on 127.0.0.1. If 'any' is provided
	// then use 0.0.0.0. If there are multiple IP addresses on an interface
	// use the first IPv4 address.
	ListenInterface string `json:",omitempty"`

	// DisableLocalSocksProxy disables running the local SOCKS proxy.
	DisableLocalSocksProxy bool `json:",omitempty"`

	// LocalSocksProxyPort specifies a port number for the local SOCKS proxy
	// running at 127.0.0.1. For the default value, 0, the system selects a
	// free port (a notice reporting the selected port is emitted).
	LocalSocksProxyPort int `json:",omitempty"`

	// LocalHttpProxyPort specifies a port number for the local HTTP proxy
	// running at 127.0.0.1. For the default value, 0, the system selects a
	// free port (a notice reporting the selected port is emitted).
	LocalHttpProxyPort int `json:",omitempty"`

	// DisableLocalHTTPProxy disables running the local HTTP proxy.
	DisableLocalHTTPProxy bool `json:",omitempty"`

	// EnableLocalHTTPProxyDirect enables the local HTTP proxy's /direct/ URL
	// relay, which connects to origins without using a Psiphon tunnel. The
	// endpoint is disabled by default.
	EnableLocalHTTPProxyDirect bool `json:",omitempty"`

	// UseUnixDomainSockets indicates that the local SOCKS and HTTP proxies
	// should listen on Unix domain sockets instead of TCP. When enabled, the
	// TCP listeners are not created and LocalSocksProxyPort/LocalHttpProxyPort
	// are ignored. This is intended for intra-application IPC where all
	// components share a trust boundary (for example, Android processes with
	// the same UID, or iOS app extensions that share an App Group container).
	// When enabled, LocalSocksProxyUnixPath and LocalHttpProxyUnixPath must be
	// set for each proxy that is not disabled.
	//
	// The library creates the listeners but does not authenticate peer
	// credentials. The host app must restrict access to the socket paths:
	// - Android: use an app-private directory accessible to the intended
	//   same-UID processes. Abstract sockets rely on SELinux policy, which
	//   varies with the Android version and target SDK.
	// - iOS: use the app's private container, or an App Group container shared
	//   only with trusted apps and extensions.
	// - Linux: create an owned directory with mode 0700 before starting;
	//   same-UID processes can still connect. Abstract sockets have no
	//   filesystem access controls; use them only with other peer isolation.
	//
	// Note: the HTTP proxy's URL proxy M3U8 rewrite feature is not supported
	// when listening on a Unix domain socket, as it requires an IP:port to
	// construct rewritten URLs.
	UseUnixDomainSockets bool `json:",omitempty"`

	// LocalSocksProxyUnixPath specifies the Unix domain socket path for the
	// local SOCKS proxy, used when UseUnixDomainSockets is enabled. The path
	// must be an absolute path that all participating processes can access. On
	// Android and Linux, a path with a leading "@" specifies a socket in the
	// abstract namespace, which has no filesystem entry. See
	// UseUnixDomainSockets for access-control requirements.
	LocalSocksProxyUnixPath string `json:",omitempty"`

	// LocalHttpProxyUnixPath specifies the Unix domain socket path for the
	// local HTTP proxy, used when UseUnixDomainSockets is enabled. The path
	// must be an absolute path that all participating processes can access. On
	// Android and Linux, a path with a leading "@" specifies a socket in the
	// abstract namespace, which has no filesystem entry. See
	// UseUnixDomainSockets for access-control requirements.
	LocalHttpProxyUnixPath string `json:",omitempty"`

	// NetworkLatencyMultiplier is a multiplier that is to be applied to
	// default network event timeouts. Set this to tune performance for
	// slow networks.
	// When set, must be >= 1.0.
	NetworkLatencyMultiplier float64 `json:",omitempty"`

	// LimitTunnelProtocols indicates which protocols to use. Valid values
	// include: "SSH", "OSSH", "TLS-OSSH", "UNFRONTED-MEEK-OSSH",
	// "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
	// "FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH", "QUIC-OSSH",
	// "FRONTED-MEEK-QUIC-OSSH", "TAPDANCE-OSSH", "CONJURE-OSSH", and
	// "SHADOWSOCKS-OSSH".
	// For the default, an empty list, all protocols are used.
	LimitTunnelProtocols []string `json:",omitempty"`

	// InitialLimitTunnelProtocols is an optional initial phase of limited
	// protocols for the first InitialLimitTunnelProtocolsCandidateCount
	// candidates; after these candidates, LimitTunnelProtocols applies.
	//
	// For the default, an empty list, InitialLimitTunnelProtocols is off.
	InitialLimitTunnelProtocols []string `json:",omitempty"`

	// InitialLimitTunnelProtocolsCandidateCount is the number of candidates
	// to which InitialLimitTunnelProtocols is applied instead of
	// LimitTunnelProtocols.
	//
	// For the default, 0, InitialLimitTunnelProtocols is off.
	InitialLimitTunnelProtocolsCandidateCount int `json:",omitempty"`

	// LimitTLSProfiles indicates which TLS profiles to select from. Valid
	// values are listed in protocols.SupportedTLSProfiles.
	// For the default, an empty list, all profiles are candidates for
	// selection.
	LimitTLSProfiles []string `json:",omitempty"`

	// LimitQUICVersions indicates which QUIC versions to select from. Valid
	// values are listed in protocols.SupportedQUICVersions.
	// For the default, an empty list, all versions are candidates for
	// selection.
	LimitQUICVersions []string `json:",omitempty"`

	// EstablishTunnelTimeoutSeconds specifies a time limit after which to
	// halt the core tunnel controller if no tunnel has been established. The
	// default is parameters.EstablishTunnelTimeout.
	// This timeout takes effect regardless of light proxy configuration.
	EstablishTunnelTimeoutSeconds *int `json:",omitempty"`

	// EstablishTunnelPausePeriodSeconds specifies the delay between attempts
	// to establish tunnels. Briefly pausing allows for network conditions to
	// improve and for asynchronous operations such as fetch remote server
	// list to complete. If omitted, a default value is used. This value is
	// typical overridden for testing.
	EstablishTunnelPausePeriodSeconds *int `json:",omitempty"`

	// EstablishTunnelPausePeriodSeconds specifies the grace period, or head
	// start, provided to the affinity server candidate when establishing. The
	// affinity server is the server used for the last established tunnel.
	EstablishTunnelServerAffinityGracePeriodMilliseconds *int `json:",omitempty"`

	// ConnectionWorkerPoolSize specifies how many connection attempts to
	// attempt in parallel. If omitted or when 0, a default is used; this is
	// recommended.
	ConnectionWorkerPoolSize int `json:",omitempty"`

	// PersonalPairingConnectionWorkerPoolSize specifies the value for
	// ConnectionWorkerPoolSize in in-proxy and Light personal pairing modes.
	// If omitted or when 0, a default is used; this is recommended.
	PersonalPairingConnectionWorkerPoolSize int `json:",omitempty"`

	// ConnectionWorkerPoolMaxSize specifies a cap for ConnectionWorkerPoolSize
	// that will not be exceeded by any tactics setting. This is intended for
	// use in low memory environments. If omitted or when 0, it has no effect.
	ConnectionWorkerPoolMaxSize int `json:",omitempty"`

	// DisableConnectionWorkerPool forces ConnectionWorkerPoolSize to 0; this
	// may be used to load cached tactics or perform an untunneled tactics
	// request and then post tactics-related notices, including Application
	// Parameters, without establishing a tunnel. When
	// DisableConnectionWorkerPool is set, server list bootstrapping remains
	// enabled.
	DisableConnectionWorkerPool bool `json:",omitempty"`

	// TunnelPoolSize specifies how many tunnels to run in parallel. Port
	// forwards are multiplexed over multiple tunnels. If omitted or when 0,
	// the default is TUNNEL_POOL_SIZE, which is recommended. Any value over
	// MAX_TUNNEL_POOL_SIZE is treated as MAX_TUNNEL_POOL_SIZE.
	TunnelPoolSize int `json:",omitempty"`

	// StaggerConnectionWorkersMilliseconds adds a specified delay before
	// making each server candidate available to connection workers. This
	// option is enabled when StaggerConnectionWorkersMilliseconds > 0.
	StaggerConnectionWorkersMilliseconds int `json:",omitempty"`

	// LimitIntensiveConnectionWorkers limits the number of concurrent
	// connection workers attempting connections with resource intensive
	// protocols. This option is enabled when LimitIntensiveConnectionWorkers
	// > 0.
	LimitIntensiveConnectionWorkers int `json:",omitempty"`

	// LimitMeekBufferSizes selects smaller buffers for meek protocols.
	LimitMeekBufferSizes bool `json:",omitempty"`

	// LimitCPUThreads minimizes the number of CPU threads -- and associated
	// overhead -- the are used.
	LimitCPUThreads bool `json:",omitempty"`

	// LimitRelayBufferSizes selects smaller buffers for port forward relaying.
	LimitRelayBufferSizes bool `json:",omitempty"`

	// UpstreamProxyURL is a URL specifying an upstream proxy to use for all
	// outbound connections. The URL should include proxy type and
	// authentication information, as required. See example URLs here:
	// https://github.com/Psiphon-Labs/psiphon-tunnel-core/tree/master/psiphon/upstreamproxy
	UpstreamProxyURL string `json:",omitempty"`

	// CustomHeaders is a set of additional arbitrary HTTP headers that are
	// added to all plaintext HTTP requests and requests made through an HTTP
	// upstream proxy when specified by UpstreamProxyURL.
	CustomHeaders http.Header `json:",omitempty"`

	// MeekAdditionalHeaders is a set of additional arbitrary HTTP headers
	// that are added to all meek HTTP requests. An additional header is
	// ignored when the header name is already present in a meek request.
	MeekAdditionalHeaders http.Header `json:",omitempty"`

	// NetworkConnectivityChecker is an interface that enables tunnel-core to
	// call into the host application to check for network connectivity. See:
	// NetworkConnectivityChecker doc.
	NetworkConnectivityChecker NetworkConnectivityChecker `json:",omitempty"`

	// DeviceBinder is an interface that enables tunnel-core to call into the
	// host application to bind sockets to specific devices. See: DeviceBinder
	// doc.
	//
	// When DeviceBinder is set, the "VPN" feature name is automatically added
	// when reporting ClientFeatures.
	DeviceBinder DeviceBinder `json:",omitempty"`

	// AllowDefaultDNSResolverWithBindToDevice indicates that it's safe to use
	// the default resolver when DeviceBinder is configured, as the host OS
	// will automatically exclude DNS requests from the VPN.
	AllowDefaultDNSResolverWithBindToDevice bool `json:",omitempty"`

	// IPv6Synthesizer is an interface that allows tunnel-core to call into
	// the host application to synthesize IPv6 addresses. See: IPv6Synthesizer
	// doc.
	IPv6Synthesizer IPv6Synthesizer `json:",omitempty"`

	// HasIPv6RouteGetter is an interface that allows tunnel-core to call into
	// the host application to determine if the host has an IPv6 route. See:
	// HasIPv6RouteGetter doc.
	HasIPv6RouteGetter HasIPv6RouteGetter `json:",omitempty"`

	// DNSServerGetter is an interface that enables tunnel-core to call into
	// the host application to discover the native network DNS server
	// settings. See: DNSServerGetter doc.
	DNSServerGetter DNSServerGetter `json:",omitempty"`

	// NetworkIDGetter in an interface that enables tunnel-core to call into
	// the host application to get an identifier for the host's current active
	// network. See: NetworkIDGetter doc.
	NetworkIDGetter NetworkIDGetter `json:",omitempty"`

	// NetworkID, when set, specifies an identifier for the host's current
	// network. For valid values, see the NetworkIDGetter type doc.
	// NetworkID is ignored when NetworkIDGetter is set. When NetworkID is blank
	// and no NetworkIDGetter is set, common/networkid is used when enabled.
	NetworkID string `json:",omitempty"`

	// DisableTactics disables tactics operations including requests, payload
	// handling, and application of parameters.
	DisableTactics bool `json:",omitempty"`

	// DisableReplay causes any persisted dial parameters to be ignored when
	// they would otherwise be used for replay.
	DisableReplay bool `json:",omitempty"`

	// TargetServerEntry is an encoded server entry. When specified, this
	// server entry is used exclusively and all other known servers are
	// ignored; also, when set, ConnectionWorkerPoolSize is ignored and
	// the pool size is 1.
	TargetServerEntry string `json:",omitempty"`

	// TargetAPIEncoding specifies whether to use "json" or "cbor" API
	// protocol parameter encodings. When blank, the default is to use "cbor"
	// where supported.
	TargetAPIEncoding string `json:",omitempty"`

	// RemoteServerListURLs is list of URLs which specify locations to fetch
	// out-of-band server entries. This facility is used when a tunnel cannot
	// be established to known servers. This value is supplied by and depends
	// on the Psiphon Network, and is typically embedded in the client binary.
	// All URLs must point to the same entity with the same ETag. At least one
	// TransferURL must have OnlyAfterAttempts = 0.
	RemoteServerListURLs parameters.TransferURLs `json:",omitempty"`

	// RemoteServerListSignaturePublicKey specifies a public key that's used
	// to authenticate the remote server list payload. This value is supplied
	// by and depends on the Psiphon Network, and is typically embedded in the
	// client binary.
	RemoteServerListSignaturePublicKey string `json:",omitempty"`

	// DisableRemoteServerListFetcher disables fetching remote server lists.
	// This is used for special case temporary tunnels.
	DisableRemoteServerListFetcher bool `json:",omitempty"`

	// FetchRemoteServerListRetryPeriodMilliseconds specifies the delay before
	// resuming a remote server list download after a failure. If omitted, a
	// default value is used. This value is typical overridden for testing.
	FetchRemoteServerListRetryPeriodMilliseconds *int `json:",omitempty"`

	// ObfuscatedServerListRootURLs is a list of URLs which specify root
	// locations from which to fetch obfuscated server list files. This value
	// is supplied by and depends on the Psiphon Network, and is typically
	// embedded in the client binary. All URLs must point to the same entity
	// with the same ETag. At least one DownloadURL must have
	// OnlyAfterAttempts = 0.
	ObfuscatedServerListRootURLs parameters.TransferURLs `json:",omitempty"`

	// EnableUpgradeDownload indicates whether to check for and download
	// upgrades. When set, UpgradeDownloadURLs and
	// UpgradeDownloadClientVersionHeader must also be set. ClientPlatform
	// and ClientVersion should also be set.
	EnableUpgradeDownload bool `json:",omitempty"`

	// UpgradeDownloadURLs is list of URLs which specify locations from which
	// to download a host client upgrade file, when one is available. The core
	// tunnel controller provides a resumable download facility which
	// downloads this resource and emits a notice when complete. This value is
	// supplied by and depends on the Psiphon Network, and is typically
	// embedded in the client binary. All URLs must point to the same entity
	// with the same ETag. At least one DownloadURL must have
	// OnlyAfterAttempts = 0.
	UpgradeDownloadURLs parameters.TransferURLs `json:",omitempty"`

	// UpgradeDownloadClientVersionHeader specifies the HTTP header name for
	// the entity at UpgradeDownloadURLs which specifies the client version
	// (an integer value). A HEAD request may be made to check the version
	// number available at UpgradeDownloadURLs.
	// UpgradeDownloadClientVersionHeader is required when UpgradeDownloadURLs
	// is specified.
	UpgradeDownloadClientVersionHeader string `json:",omitempty"`

	// FetchUpgradeRetryPeriodMilliseconds specifies the delay before resuming
	// a client upgrade download after a failure. If omitted, a default value
	// is used. This value is typical overridden for testing.
	FetchUpgradeRetryPeriodMilliseconds *int `json:",omitempty"`

	// EnableFeedbackUpload indicates whether to enable uploading feedback
	// data. When set, FeedbackUploadURLs and FeedbackEncryptionPublicKey
	// must also be set.
	EnableFeedbackUpload bool `json:",omitempty"`

	// FeedbackUploadURLs is a list of SecureTransferURLs which specify
	// locations where feedback data can be uploaded, pairing with each
	// location a public key with which to encrypt the feedback data. This
	// value is supplied by and depends on the Psiphon Network, and is
	// typically embedded in the client binary. At least one TransferURL must
	// have OnlyAfterAttempts = 0.
	FeedbackUploadURLs parameters.TransferURLs `json:",omitempty"`

	// FeedbackEncryptionPublicKey is a default base64-encoded, RSA public key
	// value used to encrypt feedback data. Used when uploading feedback with a
	// TransferURL which has no public key value configured, i.e.
	// B64EncodedPublicKey = "".
	FeedbackEncryptionPublicKey string `json:",omitempty"`

	// TrustedCACertificatesFilename specifies a file containing trusted CA
	// certs. When set, this toggles use of the trusted CA certs, specified in
	// TrustedCACertificatesFilename, for tunneled TLS connections that expect
	// server certificates signed with public certificate authorities
	// (currently, only upgrade downloads). This option is used with stock Go
	// TLS in cases where Go may fail to obtain a list of root CAs from the
	// operating system.
	TrustedCACertificatesFilename string `json:",omitempty"`

	// DisableSystemRootCAs, when true, disables loading system root CAs when
	// verifying TLS certificates for all remote server list downloads, upgrade
	// downloads, and feedback uploads. Each of these transfers has additional
	// security at the payload level. Verifying TLS certificates is preferred,
	// as an additional security and circumvention layer; set
	// DisableSystemRootCAs only in cases where system root CAs cannot be
	// loaded; for example, if unsupported (iOS < 12) or insufficient memory
	// (VPN extension on iOS < 15).
	DisableSystemRootCAs bool `json:",omitempty"`

	// DisablePeriodicSshKeepAlive indicates whether to send an SSH keepalive
	// every 1-2 minutes, when the tunnel is idle. If the SSH keepalive times
	// out, the tunnel is considered to have failed.
	DisablePeriodicSshKeepAlive bool `json:",omitempty"`

	// DeviceLocation is the optional, reported location the host device is
	// running in. This input value should be a string representing location
	// geohash. The device location is reported to the server in the connected
	// request and recorded for Psiphon stats.
	DeviceLocation string `json:",omitempty"`

	// DeviceRegion is the optional, reported region the host device is
	// running in. This input value should be a ISO 3166-1 alpha-2 country
	// code. The device region is reported to the server in the connected
	// request and recorded for Psiphon stats.
	//
	// When provided, this value may be used, pre-connection, to select
	// performance or circumvention optimization strategies for the given
	// region.
	//
	// When not provided, Commit sets DeviceRegion to a best effort
	// approximation made from operating system settings. see the deviceregion
	// package. Host applications with a better signal, as the mobile libraries
	// have, should continue to provide this value.
	DeviceRegion string `json:",omitempty"`

	// EmitDiagnosticNotices indicates whether to output notices containing
	// detailed information about the Psiphon session. As these notices may
	// contain sensitive information, they should not be insecurely distributed
	// or displayed to users. Default is off.
	EmitDiagnosticNotices bool `json:",omitempty"`

	// EmitDiagnosticNetworkParameters indicates whether to include network
	// parameters in diagnostic notices. As these parameters are sensitive
	// circumvention network information, they should not be insecurely
	// distributed or displayed to users. Default is off.
	EmitDiagnosticNetworkParameters bool `json:",omitempty"`

	// EmitBytesTransferred indicates whether to emit frequent notices showing
	// bytes sent and received.
	EmitBytesTransferred bool `json:",omitempty"`

	// EmitSLOKs indicates whether to emit notices for each seeded SLOK. As
	// this could reveal user browsing activity, it's intended for debugging
	// and testing only.
	EmitSLOKs bool `json:",omitempty"`

	// EmitRefractionNetworkingLogs indicates whether to emit gotapdance log
	// messages to stdout. Note that gotapdance log messages do not conform to
	// the Notice format standard. Default is off.
	EmitRefractionNetworkingLogs bool `json:",omitempty"`

	// EmitServerAlerts indicates whether to emit notices for server alerts.
	EmitServerAlerts bool `json:",omitempty"`

	// EmitClientAddress indicates whether to emit the client's public network
	// address, IP and port, as seen by the server. For non-direct protocols,
	// such as FRONTED and INPROXY, where the client isn't connecting
	// directly to the server, the reported port number is 0.
	EmitClientAddress bool `json:",omitempty"`

	// RateLimits specify throttling configuration for the tunnel.
	RateLimits *common.RateLimits `json:",omitempty"`

	// PacketTunnelTunDeviceFileDescriptor specifies a tun device file
	// descriptor to use for running a packet tunnel. When this value is > 0,
	// a packet tunnel is established through the server and packets are
	// relayed via the tun device file descriptor. The file descriptor is
	// duped in NewController. When PacketTunnelTunDeviceFileDescriptor is
	// set, TunnelPoolSize must be 1.
	PacketTunnelTunFileDescriptor int `json:",omitempty"`

	// PacketTunnelTransparentDNSIPv4Address is the IPv4 address of the DNS
	// server configured by a VPN using a packet tunnel. All DNS packets
	// destined to this DNS server are transparently redirected to the
	// Psiphon server DNS.
	PacketTunnelTransparentDNSIPv4Address string `json:",omitempty"`

	// PacketTunnelTransparentDNSIPv6Address is the IPv6 address of the DNS
	// server configured by a VPN using a packet tunnel. All DNS packets
	// destined to this DNS server are transparently redirected to the
	// Psiphon server DNS.
	PacketTunnelTransparentDNSIPv6Address string `json:",omitempty"`

	// SessionID specifies a client session ID to use in the Psiphon API. The
	// session ID should be a randomly generated value that is used only for a
	// single session, which is defined as the period between a user starting
	// a Psiphon client and stopping the client.
	//
	// A session ID must be 32 hex digits (lower case). When blank, a random
	// session ID is automatically generated. Supply a session ID when a
	// single client session will cross multiple Controller instances.
	SessionID string `json:",omitempty"`

	// Authorizations is a list of encoded, signed access control
	// authorizations that the client has obtained and will present to the
	// server.
	Authorizations []string `json:",omitempty"`

	// ServerEntrySignaturePublicKey is a base64-encoded, ed25519 public
	// key value used to verify individual server entry signatures. This value
	// is supplied by and depends on the Psiphon Network, and is typically
	// embedded in the client binary.
	ServerEntrySignaturePublicKey string `json:",omitempty"`

	// ExchangeObfuscationKey is a base64-encoded, NaCl secretbox key used to
	// obfuscate server info exchanges between clients.
	// Required for the exchange functionality.
	ExchangeObfuscationKey string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateHomepageNoticesFilename string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateRotatingNoticesFilename string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateDataStoreDirectory string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateRemoteServerListDownloadFilename string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateObfuscatedServerListDownloadDirectory string `json:",omitempty"`

	// Deprecated: ignored.
	MigrateUpgradeDownloadFilename string `json:",omitempty"`

	// DisableTunnels disables establishing a client tunnel. Set
	// DisableTunnels when running a stand-alone proxy.
	DisableTunnels bool `json:",omitempty"`

	// InproxyEnableProxy enables running an in-proxy proxy.
	InproxyEnableProxy bool `json:",omitempty"`

	// ProxySessionPrivateKey specifies the base64-encoded private key shared
	// by in-proxy and Light proxies. Their proxy ID is derived from this key.
	// When blank, NewController generates an ephemeral key for its lifetime,
	// including across network changes and broker client resets, so that
	// concurrent broker clients and the Light proxy present one proxy ID.
	// Controller.GetLightProxyID returns the ID to include in Light proxy
	// entries.
	ProxySessionPrivateKey string `json:",omitempty"`

	// ProxySplitUpstreamInterfaceName specifies a network interface
	// that proxies will use for upstream destination dialing,
	// including the broker connection, the proxy/server connection, and any
	// other proxy upstream traffic. The specified interface is
	// also excluded from in-proxy ICE gathering. This is intended to support
	// split interface setups with the proxy/client connection on one
	// interface and the proxy/server connection on the other.
	//
	// Setting either ProxySplitUpstreamInterfaceName or
	// ProxySplitDownstreamInterfaceName activates split-interface
	// mode. When only one is set, tunnel-core fills in the counterpart by
	// selecting the first non-loopback, up interface that has at least one
	// address and is not the set interface. This auto-detection is
	// best-effort and may not select the intended interface in systems with
	// more than two eligible interfaces; setting both fields explicitly is
	// recommended.
	//
	// Limitation: in-proxy split-interface mode serves personal clients only:
	// ProxyMaxCommonClients must be 0. The broker requires common client
	// answer candidates to match the GeoIP of the proxy's broker connection,
	// which the two interfaces cannot both satisfy; only personal pairing is
	// exempt from that check.
	//
	// Cannot be used with DeviceBinder.
	// On Windows, interface names must match the FriendlyName that Go
	// exposes as net.Interface.Name. The Windows binding uses IP_UNICAST_IF
	// / IPV6_UNICAST_IF, which is semantically "route via interface X"
	// rather than the stronger Linux SO_BINDTODEVICE.
	ProxySplitUpstreamInterfaceName string `json:",omitempty"`

	// ProxySplitDownstreamInterfaceName specifies the network interface for
	// proxy/client connections, including Light listeners, ICE, STUN, and
	// WebRTC. It complements ProxySplitUpstreamInterfaceName
	// in a split-interface setup. See ProxySplitUpstreamInterfaceName
	// for the activation, auto-detection, and platform support rules that
	// apply to both fields.
	ProxySplitDownstreamInterfaceName string `json:",omitempty"`

	// ProxyLimits specifies optional shared, dynamic limits for in-proxy
	// and Light proxies. When set, other proxy limit fields are ignored.
	// Otherwise, omitted Proxy* limits use their deprecated Inproxy*
	// counterparts, and reduced schedule fields remain applicable.
	//
	// Note: personal max clients must be 0 when ProxyPersonalCompartmentID
	// is not set. Commit and Controller.SetPersonalProxyLimits check this;
	// calling ProxyLimits.SetPersonalLimits directly does not, and the
	// in-proxy proxy would then announce for common pairing under the
	// personal limits.
	ProxyLimits *common.ProxyLimits `json:"-"`

	// ProxyMaxCommonClients limits concurrent common clients.
	// Zero disables common clients.
	ProxyMaxCommonClients *int `json:",omitempty"`

	// ProxyCommonUpstreamBytesPerSecond limits each common client's upstream
	// rate. Zero means unlimited.
	ProxyCommonUpstreamBytesPerSecond *int `json:",omitempty"`

	// ProxyCommonDownstreamBytesPerSecond limits each common client's
	// downstream rate. Zero means unlimited.
	ProxyCommonDownstreamBytesPerSecond *int `json:",omitempty"`

	// ProxyMaxPersonalClients limits concurrent personal clients.
	// Zero disables personal clients.
	ProxyMaxPersonalClients *int `json:",omitempty"`

	// ProxyPersonalUpstreamBytesPerSecond limits each personal client's
	// upstream rate. Zero means unlimited.
	ProxyPersonalUpstreamBytesPerSecond *int `json:",omitempty"`

	// ProxyPersonalDownstreamBytesPerSecond limits each personal client's
	// downstream rate. Zero means unlimited.
	ProxyPersonalDownstreamBytesPerSecond *int `json:",omitempty"`

	// ProxyPersonalCompartmentID specifies the unpadded base64 personal pairing
	// secret shared by in-proxy and Light proxies and distributed out-of-band.
	ProxyPersonalCompartmentID string `json:",omitempty"`

	// ProxyReducedStartTime specifies the time of day (HH:MM, 24-hour, UTC)
	// at which reduced proxy limits begin.
	ProxyReducedStartTime *string `json:",omitempty"`

	// ProxyReducedEndTime specifies the time of day (HH:MM, 24-hour, UTC)
	// at which reduced proxy limits end.
	ProxyReducedEndTime *string `json:",omitempty"`

	// ProxyReducedMaxCommonClients limits concurrent common clients during the
	// reduced time range. Zero uses the configured common client limit.
	// A nonzero value must be positive and no greater than that limit.
	// Connected clients are not disconnected when the limit decreases.
	ProxyReducedMaxCommonClients *int `json:",omitempty"`

	// ProxyReducedUpstreamBytesPerSecond limits each proxied client's upstream
	// rate during the reduced time range. Zero uses the configured base rates.
	// Rates for connected clients change when the reduced settings begin or end.
	ProxyReducedUpstreamBytesPerSecond *int `json:",omitempty"`

	// ProxyReducedDownstreamBytesPerSecond limits each proxied client's downstream
	// rate during the reduced time range. Zero uses the configured base rates.
	// Rates for connected clients change when the reduced settings begin or end.
	ProxyReducedDownstreamBytesPerSecond *int `json:",omitempty"`

	// InproxyClientPersonalCompartmentID specifies the personal compartment
	// ID used by an in-proxy client. Personal compartment IDs are
	// distributed from proxy operators to client users out-of-band and
	// provide a mechanism to ensure a client uses only a certain proxy for
	// all tunnels connections.
	//
	// When an InproxyClientPersonalCompartmentID is set, the client will use
	// only in-proxy protocols, unless EnablePersonalLightProxyTunnels is also
	// set, in which case the client races in-proxy and Light protocols.
	InproxyClientPersonalCompartmentID string `json:",omitempty"`

	// EmitInproxyProxyActivity indicates whether to emit frequent notices
	// showing proxy connection information and bytes transferred.
	EmitInproxyProxyActivity bool `json:",omitempty"`

	// ShutdownGoroutineProfileDeadlineSeconds is the number of seconds to
	// await shutdown in Controller.Run before dumping a goroutine profile to
	// diagnostics. Specify 0 to disable. When not specified, the default is
	// 60 seconds.
	ShutdownGoroutineProfileDeadlineSeconds *int `json:",omitempty"`

	// DisableDSLFetcher disables DSL fetches. If set, this overrides the
	// EnableDSLFetcher tactics parameter. This may be used for special case
	// temporary tunnels.
	DisableDSLFetcher bool `json:",omitempty"`

	// EnableDSLAccessTokenRegistration indicates whether DSL discovery requests ask
	// the DSL backend to issue an opaque token. A DSLAccessTokenAvailable notice is
	// emitted for a persisted token at startup and when a newly issued token
	// differs from the previously stored token; the token itself is delivered to
	// OnAccessToken, if set, and may also be fetched with GetDSLAccessToken.
	EnableDSLAccessTokenRegistration bool `json:",omitempty"`

	// OnAccessToken is an optional callback that receives the persisted opaque
	// DSL access token as unpadded Base64URL text at startup, if available, and
	// whenever a changed token has been persisted. Requires
	// EnableDSLAccessTokenRegistration. The callback runs synchronously and
	// should return promptly.
	// The token is never included in notices.
	OnAccessToken func(token string) `json:"-"`

	// PushPayloadObfuscationKey is a base64-encoded, secret key value used to
	// deobfuscate push payloads. This value is supplied by the Psiphon
	// Network. Required for push payload imports.
	PushPayloadObfuscationKey string `json:",omitempty"`

	// PushPayloadSignaturePublicKey is a base64-encoded, public key value
	// used to verify push payloads. This value is supplied by the Psiphon
	// Network. Required for push payload imports.
	PushPayloadSignaturePublicKey string `json:",omitempty"`

	// EnableProxyProtocolHeaders is an optional parameter that is passed to
	// the Psiphon server to explicitly opt-in or opt-out of HAProxy PROXY
	// protocol headers added to port forwards, as configured on the server.
	EnableProxyProtocolHeaders *bool `json:",omitempty"`

	// SSHChannelWindowSize specifies the SSH channel window size, in terms of
	// number of maximum sized 32K SSH packets. The valid range is 1-128.
	// When 0, the default of 4 is used.
	SSHChannelWindowSize *int `json:",omitempty"`

	// SSHPacketTunnelChannelWindowSize specifies the packet tunnel mode SSH
	// channel window size, in terms of number of maximum sized 32K SSH
	// packets. The valid range is 1-128. When 0, the default of 16 is used.
	SSHPacketTunnelChannelWindowSize *int `json:",omitempty"`

	// DisableServerEntriesReporter disables the server entry scan that
	// reports the AvailableEgressRegions notice, as well as CandidateServers
	// diagnostics. When the egress region list is not required, disabling
	// this expensive scan can improve datastore performance on slower devices.
	DisableServerEntriesReporter *bool `json:",omitempty"`

	// EnableLightProxyFallback enables using a light proxy as fallback if a
	// tunnel is not available to tunnel traffic. When a light proxy is used,
	// neither EgressRegion nor any SplitTunnel configuration is applied.
	EnableLightProxyFallback bool `json:",omitempty"`

	// EnablePersonalLightProxyTunnels enables using PersonalLightProxyEntries
	// as first hops for Psiphon tunnel establishment in personal pairing mode.
	// Each entry must contain a personal compartment ID. When
	// InproxyClientPersonalCompartmentID is also configured, the client races
	// Light and in-proxy protocols. This mode does not use push-imported or
	// stored light proxies.
	EnablePersonalLightProxyTunnels bool `json:",omitempty"`

	// PersonalLightProxyEntries are the encoded light proxy entries.
	//
	// The host app is responsible for enforcing any limits on the number and
	// size of entries. Entry addresses may be loopback, private or
	// link-local, for a proxy on the same local network.
	PersonalLightProxyEntries [][]byte `json:",omitempty"`

	// FallbackLightProxyEntry is an optional encoded light proxy entry for
	// EnableLightProxyFallback. When specified, the light proxy entry is
	// always chosen; any TTL in the entry is ignored and any previously
	// stored light proxy entry is ignored.
	FallbackLightProxyEntry []byte `json:",omitempty"`

	// FallbackLightProxyEntryTracker is the light proxy entry tracker value
	// to report.
	FallbackLightProxyEntryTracker int64 `json:",omitempty"`

	// LightProxyLimitDestinationAddresses limits light proxy dial attempts to
	// the specified destination addresses, in host:port form. When empty,
	// light proxy dials are not limited by destination address.
	LightProxyLimitDestinationAddresses []string `json:",omitempty"`

	// EnableRunningLightProxy enables Controller.StartLightProxy and
	// StopLightProxy and validates the proxy inputs in Commit.
	// It does not start the proxy. UpstreamProxyURL must be empty.
	EnableRunningLightProxy bool `json:",omitempty"`

	// EmitLightProxyActivity enables LightProxyActivity notices for app
	// activity monitoring, and LightProxyEventCounts notices, which report
	// counts of rejected, failed pre-header and irregular connections.
	// LightProxyEventCounts is a diagnostic notice. When
	// EmitLightProxyActivity is not set, these counts are instead logged in
	// an Info notice, for diagnostics.
	EmitLightProxyActivity bool `json:",omitempty"`

	// LightProxyDialAddresses specifies the proxy's public endpoints.
	// It may be omitted until port mapping discovers them, provided local
	// LightProxyListenAddresses are configured. Proxy entries still need addresses.
	LightProxyDialAddresses []light.ProxyAddress `json:",omitempty"`

	// LightProxyListenAddresses specifies local endpoints paired by index
	// with LightProxyDialAddresses. When omitted, the dial addresses are used.
	LightProxyListenAddresses []light.ProxyAddress `json:",omitempty"`

	// LightProxyObfuscationKey is the hex ingress obfuscation key.
	LightProxyObfuscationKey string `json:",omitempty"`

	// LightProxyTLSCertificate is the PEM-encoded TLS/QUIC certificate.
	LightProxyTLSCertificate string `json:",omitempty"`

	// LightProxyTLSPrivateKey is the PEM-encoded certificate private key.
	LightProxyTLSPrivateKey string `json:",omitempty"`

	// LightProxyPassthroughAddress is the passthrough target for TLS connections.
	// It is required when a TLS listener is configured.
	LightProxyPassthroughAddress string `json:",omitempty"`

	// LightProxyDialAuthorizationPublicKey is the base64-encoded Ed25519 key
	// used to verify tunnel destination authorizations.
	LightProxyDialAuthorizationPublicKey string `json:",omitempty"`

	// LightProxyTrustedProxyAuthorization is an optional base64-encoded
	// trusted proxy authorization, verified by the Psiphon server.
	// It requires a configured ProxySessionPrivateKey.
	LightProxyTrustedProxyAuthorization string `json:",omitempty"`

	// LightProxyAllowBogons permits upstream connections to bogon addresses
	// and configured proxy IPs.
	LightProxyAllowBogons bool `json:",omitempty"`

	// LightProxyLookupGeoIP is an optional callback providing GeoIP lookup for
	// the hosted Light proxy. When nil, proxy activity is reported in the
	// None region bucket.
	LightProxyLookupGeoIP func(IP string) common.GeoIPData `json:"-"`

	//
	// The following parameters are deprecated.
	//

	// Deprecated: Use PersonalPairingConnectionWorkerPoolSize.
	// Ignored when that field is nonzero.
	InproxyPersonalPairingConnectionWorkerPoolSize int `json:",omitempty"`

	// Deprecated: Use FallbackLightProxyEntry.
	// Ignored when that field is set.
	LightProxyEntry []byte `json:",omitempty"`

	// Deprecated: Use FallbackLightProxyEntryTracker.
	LightProxyEntryTracker int64 `json:",omitempty"`

	// Deprecated: Use ProxySessionPrivateKey. Ignored when that field is set.
	InproxyProxySessionPrivateKey string `json:",omitempty"`

	// Deprecated: Use ProxySplitUpstreamInterfaceName.
	// Ignored when that field is set.
	InproxyProxySplitUpstreamInterfaceName string `json:",omitempty"`

	// Deprecated: Use ProxySplitDownstreamInterfaceName.
	// Ignored when that field is set.
	InproxyProxySplitDownstreamInterfaceName string `json:",omitempty"`

	// Deprecated: Use ProxyLimits. Ignored when that field is set.
	InproxyProxyLimits *common.ProxyLimits `json:"-"`

	// Deprecated: Use ProxyMaxCommonClients. Used only when that field is
	// omitted and InproxyMaxCommonClients is zero.
	InproxyMaxClients int `json:",omitempty"`

	// Deprecated: Use ProxyMaxCommonClients. Ignored when that field is set.
	InproxyMaxCommonClients int `json:",omitempty"`

	// Deprecated: Use ProxyMaxPersonalClients. Ignored when that field is set.
	InproxyMaxPersonalClients int `json:",omitempty"`

	// Deprecated: Use ProxyCommonUpstreamBytesPerSecond and
	// ProxyPersonalUpstreamBytesPerSecond. Supplies either omitted value.
	InproxyLimitUpstreamBytesPerSecond int `json:",omitempty"`

	// Deprecated: Use ProxyCommonDownstreamBytesPerSecond and
	// ProxyPersonalDownstreamBytesPerSecond. Supplies either omitted value.
	InproxyLimitDownstreamBytesPerSecond int `json:",omitempty"`

	// Deprecated: Use ProxyReducedStartTime. Ignored when that field is set.
	InproxyReducedStartTime string `json:",omitempty"`

	// Deprecated: Use ProxyReducedEndTime. Ignored when that field is set.
	InproxyReducedEndTime string `json:",omitempty"`

	// Deprecated: Use ProxyReducedMaxCommonClients. Ignored when that field is set.
	InproxyReducedMaxCommonClients int `json:",omitempty"`

	// Deprecated: Use ProxyReducedUpstreamBytesPerSecond.
	// Ignored when that field is set.
	InproxyReducedLimitUpstreamBytesPerSecond int `json:",omitempty"`

	// Deprecated: Use ProxyReducedDownstreamBytesPerSecond.
	// Ignored when that field is set.
	InproxyReducedLimitDownstreamBytesPerSecond int `json:",omitempty"`

	// Deprecated: Use ProxyReducedMaxCommonClients. Used only when that field
	// is omitted and InproxyReducedMaxCommonClients is zero.
	InproxyReducedMaxClients int `json:",omitempty"`

	// Deprecated: Use ProxyPersonalCompartmentID. Ignored when that field is set.
	InproxyProxyPersonalCompartmentID string `json:",omitempty"`

	// Deprecated: ignored. Use DataRootDirectory.
	DataStoreDirectory string `json:",omitempty"`

	// Deprecated: ignored. Use DataRootDirectory.
	RemoteServerListDownloadFilename string `json:",omitempty"`

	// Deprecated: ignored. Use DataRootDirectory.
	ObfuscatedServerListDownloadDirectory string `json:",omitempty"`

	// Deprecated: ignored. Use DataRootDirectory.
	UpgradeDownloadFilename string `json:",omitempty"`

	// TunnelProtocol indicates which protocol to use. For the default, "",
	// all protocols are used.
	//
	// Deprecated: Use LimitTunnelProtocols. When LimitTunnelProtocols is not
	// nil, this parameter is ignored.
	TunnelProtocol string `json:",omitempty"`

	// Deprecated: Use CustomHeaders. When CustomHeaders is not nil, this
	// parameter is ignored.
	UpstreamProxyCustomHeaders http.Header `json:",omitempty"`

	// RemoteServerListUrl is a URL which specifies a location to fetch out-
	// of-band server entries. This facility is used when a tunnel cannot be
	// established to known servers. This value is supplied by and depends on
	// the Psiphon Network, and is typically embedded in the client binary.
	//
	// Deprecated: Use RemoteServerListURLs. When RemoteServerListURLs is not
	// nil, this parameter is ignored.
	RemoteServerListUrl string `json:",omitempty"`

	// ObfuscatedServerListRootURL is a URL which specifies the root location
	// from which to fetch obfuscated server list files. This value is
	// supplied by and depends on the Psiphon Network, and is typically
	// embedded in the client binary.
	//
	// Deprecated: Use ObfuscatedServerListRootURLs. When
	// ObfuscatedServerListRootURLs is not nil, this parameter is ignored.
	ObfuscatedServerListRootURL string `json:",omitempty"`

	// UpgradeDownloadUrl specifies a URL from which to download a host client
	// upgrade file, when one is available. The core tunnel controller
	// provides a resumable download facility which downloads this resource
	// and emits a notice when complete. This value is supplied by and depends
	// on the Psiphon Network, and is typically embedded in the client binary.
	//
	// Deprecated: Use UpgradeDownloadURLs. When UpgradeDownloadURLs is not
	// nil, this parameter is ignored.
	UpgradeDownloadUrl string `json:",omitempty"`

	// EnableLightProxy enables using a light proxy as fallback if a tunnel is
	// not available to tunnel traffic. When a light proxy is used, neither
	// EgressRegion nor any SplitTunnel configuration is applied.
	//
	// Deprecated: Use EnableLightProxyFallback.
	EnableLightProxy bool `json:",omitempty"`

	// DisableApi disables Psiphon server API calls including handshake,
	// connected, status, etc. This is used for special case temporary tunnels
	// (Windows VPN mode).
	//
	// Deprecated and no longer supported: Psiphon API calls may no longer be
	// disabled.
	DisableApi bool `json:",omitempty"`

	// TargetAPIProtocol must be blank or "ssh"; both select SSH.
	//
	// Deprecated: SSH is the only supported Psiphon API protocol.
	TargetAPIProtocol string `json:",omitempty"`

	//
	// The following parameters are for testing purposes.
	//

	// TransformHostNameProbability is for testing purposes.
	TransformHostNameProbability *float64 `json:",omitempty"`

	PickUserAgentProbability *float64 `json:",omitempty"`

	// FragmentorProbability and associated Fragmentor fields are for testing
	// purposes.
	FragmentorProbability          *float64 `json:",omitempty"`
	FragmentorLimitProtocols       []string `json:",omitempty"`
	FragmentorMinTotalBytes        *int     `json:",omitempty"`
	FragmentorMaxTotalBytes        *int     `json:",omitempty"`
	FragmentorMinWriteBytes        *int     `json:",omitempty"`
	FragmentorMaxWriteBytes        *int     `json:",omitempty"`
	FragmentorMinDelayMicroseconds *int     `json:",omitempty"`
	FragmentorMaxDelayMicroseconds *int     `json:",omitempty"`

	// MeekTrafficShapingProbability and associated fields are for testing
	// purposes.
	MeekTrafficShapingProbability       *float64 `json:",omitempty"`
	MeekTrafficShapingLimitProtocols    []string `json:",omitempty"`
	MeekMinTLSPadding                   *int     `json:",omitempty"`
	MeekMaxTLSPadding                   *int     `json:",omitempty"`
	MeekMinLimitRequestPayloadLength    *int     `json:",omitempty"`
	MeekMaxLimitRequestPayloadLength    *int     `json:",omitempty"`
	MeekRedialTLSProbability            *float64 `json:",omitempty"`
	MeekAlternateCookieNameProbability  *float64 `json:",omitempty"`
	MeekAlternateContentTypeProbability *float64 `json:",omitempty"`
	MeekPayloadPaddingProbability       *float64 `json:",omitempty"`
	MeekPayloadPaddingMinSize           *int     `json:",omitempty"`
	MeekPayloadPaddingMaxSize           *int     `json:",omitempty"`
	MeekPayloadPaddingOmitProbability   *float64 `json:",omitempty"`

	// ObfuscatedSSHMinPadding and ObfuscatedSSHMaxPadding are for testing
	// purposes.
	ObfuscatedSSHMinPadding *int `json:",omitempty"`
	ObfuscatedSSHMaxPadding *int `json:",omitempty"`

	// LivenessTestMinUpstreamBytes and other LivenessTest fields are for
	// testing purposes.
	InitialLivenessTest            parameters.LivenessTestSpecs `json:",omitempty"`
	LivenessTest                   parameters.LivenessTestSpecs `json:",omitempty"`
	LivenessTestMinUpstreamBytes   *int                         `json:",omitempty"`
	LivenessTestMaxUpstreamBytes   *int                         `json:",omitempty"`
	LivenessTestMinDownstreamBytes *int                         `json:",omitempty"`
	LivenessTestMaxDownstreamBytes *int                         `json:",omitempty"`

	SSHKeepAliveSpeedTestSampleProbability                   *float64 `json:",omitempty"`
	SSHKeepAlivePaddingMinBytes                              *int     `json:",omitempty"`
	SSHKeepAlivePaddingMaxBytes                              *int     `json:",omitempty"`
	SSHKeepAlivePeriodMinMilliseconds                        *int     `json:",omitempty"`
	SSHKeepAlivePeriodMaxMilliseconds                        *int     `json:",omitempty"`
	SSHKeepAlivePeriodicTimeoutMilliseconds                  *int     `json:",omitempty"`
	SSHKeepAlivePeriodicInactivePeriodMilliseconds           *int     `json:",omitempty"`
	SSHKeepAliveProbeTimeoutMilliseconds                     *int     `json:",omitempty"`
	SSHKeepAliveProbeInactivePeriodMilliseconds              *int     `json:",omitempty"`
	SSHKeepAliveNetworkConnectivityPollingPeriodMilliseconds *int     `json:",omitempty"`
	SSHKeepAliveResetOnFailureProbability                    *float64 `json:",omitempty"`
	SSHKeepAliveResumeProbeTimeoutMilliseconds               *int     `json:",omitempty"`
	SSHKeepAliveResumeProbeInactivePeriodMilliseconds        *int     `json:",omitempty"`
	SSHKeepAliveResumeReconnectInactivePeriodMilliseconds    *int     `json:",omitempty"`

	// ReplayCandidateCount and other Replay fields are for testing purposes.
	ReplayCandidateCount                      *int     `json:",omitempty"`
	ReplayDialParametersTTLSeconds            *int     `json:",omitempty"`
	ReplayTargetUpstreamBytes                 *int     `json:",omitempty"`
	ReplayTargetDownstreamBytes               *int     `json:",omitempty"`
	ReplayTargetTunnelDurationSeconds         *int     `json:",omitempty"`
	ReplayLaterRoundMoveToFrontProbability    *float64 `json:",omitempty"`
	ReplayRetainFailedProbability             *float64 `json:",omitempty"`
	ReplayIgnoreChangedConfigStateProbability *float64 `json:",omitempty"`

	// NetworkLatencyMultiplierMin and other NetworkLatencyMultiplier fields are
	// for testing purposes.
	NetworkLatencyMultiplierMin    float64 `json:",omitempty"`
	NetworkLatencyMultiplierMax    float64 `json:",omitempty"`
	NetworkLatencyMultiplierLambda float64 `json:",omitempty"`

	// UseOnlyCustomTLSProfiles and other TLS configuration fields are for
	// testing purposes.
	UseOnlyCustomTLSProfiles              *bool                       `json:",omitempty"`
	CustomTLSProfiles                     protocol.CustomTLSProfiles  `json:",omitempty"`
	SelectRandomizedTLSProfileProbability *float64                    `json:",omitempty"`
	NoDefaultTLSSessionIDProbability      *float64                    `json:",omitempty"`
	DisableFrontingProviderTLSProfiles    protocol.LabeledTLSProfiles `json:",omitempty"`

	// ClientBurstUpstreamTargetBytes and other burst metric fields are for
	// testing purposes.
	ClientBurstUpstreamTargetBytes            *int `json:",omitempty"`
	ClientBurstUpstreamDeadlineMilliseconds   *int `json:",omitempty"`
	ClientBurstDownstreamTargetBytes          *int `json:",omitempty"`
	ClientBurstDownstreamDeadlineMilliseconds *int `json:",omitempty"`

	// CustomHostNameRegexes and other custom host name fields are for testing
	// purposes.
	CustomHostNameRegexes        []string `json:",omitempty"`
	CustomHostNameProbability    *float64 `json:",omitempty"`
	CustomHostNameLimitProtocols []string `json:",omitempty"`

	// ConjureCachedRegistrationTTLSeconds and other Conjure fields are for
	// testing purposes.
	ConjureCachedRegistrationTTLSeconds       *int                       `json:",omitempty"`
	ConjureAPIRegistrarBidirectionalURL       string                     `json:",omitempty"`
	ConjureAPIRegistrarFrontingSpecs          parameters.FrontingSpecs   `json:",omitempty"`
	ConjureAPIRegistrarMinDelayMilliseconds   *int                       `json:",omitempty"`
	ConjureAPIRegistrarMaxDelayMilliseconds   *int                       `json:",omitempty"`
	ConjureDecoyRegistrarProbability          *float64                   `json:",omitempty"`
	ConjureDecoyRegistrarWidth                *int                       `json:",omitempty"`
	ConjureDecoyRegistrarMinDelayMilliseconds *int                       `json:",omitempty"`
	ConjureDecoyRegistrarMaxDelayMilliseconds *int                       `json:",omitempty"`
	ConjureEnableIPv6Dials                    *bool                      `json:",omitempty"`
	ConjureEnablePortRandomization            *bool                      `json:",omitempty"`
	ConjureEnableRegistrationOverrides        *bool                      `json:",omitempty"`
	ConjureLimitTransports                    protocol.ConjureTransports `json:",omitempty"`
	ConjureSTUNServerAddresses                []string                   `json:",omitempty"`
	ConjureDTLSEmptyInitialPacketProbability  *float64                   `json:",omitempty"`

	// HoldOffTunnelProtocolMinDurationMilliseconds and other
	// HoldOffTunnelProtocol fields are for testing purposes.
	HoldOffTunnelProtocolMinDurationMilliseconds *int     `json:",omitempty"`
	HoldOffTunnelProtocolMaxDurationMilliseconds *int     `json:",omitempty"`
	HoldOffTunnelProtocolNames                   []string `json:",omitempty"`
	HoldOffTunnelProtocolProbability             *float64 `json:",omitempty"`

	// HoldOffFrontingTunnelMinDurationMilliseconds and other
	// HoldOffFrontingTunnel fields are for testing purposes.
	HoldOffFrontingTunnelMinDurationMilliseconds *int     `json:",omitempty"`
	HoldOffFrontingTunnelMaxDurationMilliseconds *int     `json:",omitempty"`
	HoldOffFrontingTunnelProviderIDs             []string `json:",omitempty"`
	HoldOffFrontingTunnelProbability             *float64 `json:",omitempty"`

	// RestrictFrontingProviderIDs and other RestrictFrontingProviderIDs fields
	// are for testing purposes.
	RestrictFrontingProviderIDs                  []string `json:",omitempty"`
	RestrictFrontingProviderIDsClientProbability *float64 `json:",omitempty"`

	// HoldOffDirectTunnelMinDurationMilliseconds and other HoldOffDirect
	// fields are for testing purposes.
	HoldOffDirectTunnelMinDurationMilliseconds *int                `json:",omitempty"`
	HoldOffDirectTunnelMaxDurationMilliseconds *int                `json:",omitempty"`
	HoldOffDirectTunnelProviderRegions         map[string][]string `json:",omitempty"`
	HoldOffDirectTunnelProbability             *float64            `json:",omitempty"`

	// RestrictDirectProviderRegions and other RestrictDirect fields are for
	// testing purposes.
	RestrictDirectProviderRegions              map[string][]string `json:",omitempty"`
	RestrictDirectProviderIDsClientProbability *float64            `json:",omitempty"`

	// HoldOffInproxyTunnelMinDurationMilliseconds and other HoldOffInproxy
	// fields are for testing purposes.
	HoldOffInproxyTunnelMinDurationMilliseconds *int                `json:",omitempty"`
	HoldOffInproxyTunnelMaxDurationMilliseconds *int                `json:",omitempty"`
	HoldOffInproxyTunnelProviderRegions         map[string][]string `json:",omitempty"`
	HoldOffInproxyTunnelProbability             *float64            `json:",omitempty"`

	// RestrictInproxyProviderRegions and other RestrictInproxy fields are for
	// testing purposes.
	RestrictInproxyProviderRegions              map[string][]string `json:",omitempty"`
	RestrictInproxyProviderIDsClientProbability *float64            `json:",omitempty"`

	// UpstreamProxyAllowAllServerEntrySources is for testing purposes.
	UpstreamProxyAllowAllServerEntrySources *bool `json:",omitempty"`

	// LimitTunnelDialPortNumbers is for testing purposes.
	LimitTunnelDialPortNumbers parameters.TunnelProtocolPortLists `json:",omitempty"`

	// QUICDialEarlyProbability is for testing purposes.
	QUICDialEarlyProbability *float64 `json:",omitempty"`

	// QUICObfuscatedPSKProbability is for testing purposes.
	QUICObfuscatedPSKProbability *float64 `json:",omitempty"`

	// QUICDisablePathMTUDiscoveryProbability is for testing purposes.
	QUICDisablePathMTUDiscoveryProbability *float64 `json:",omitempty"`

	// DNSResolverAttemptsPerServer and other DNSResolver fields are for
	// testing purposes.
	DNSResolverAttemptsPerServer                     *int                       `json:",omitempty"`
	DNSResolverAttemptsPerPreferredServer            *int                       `json:",omitempty"`
	DNSResolverRequestTimeoutMilliseconds            *int                       `json:",omitempty"`
	DNSResolverAwaitTimeoutMilliseconds              *int                       `json:",omitempty"`
	DNSResolverPreresolvedIPAddressCIDRs             parameters.LabeledCIDRs    `json:",omitempty"`
	DNSResolverPreresolvedIPAddressProbability       *float64                   `json:",omitempty"`
	DNSResolverAlternateServers                      []string                   `json:",omitempty"`
	DNSResolverPreferredAlternateServers             []string                   `json:",omitempty"`
	DNSResolverPreferAlternateServerProbability      *float64                   `json:",omitempty"`
	DNSResolverProtocolTransformSpecs                transforms.Specs           `json:",omitempty"`
	DNSResolverProtocolTransformScopedSpecNames      transforms.ScopedSpecNames `json:",omitempty"`
	DNSResolverProtocolTransformProbability          *float64                   `json:",omitempty"`
	DNSResolverQNameRandomizeCasingProbability       *float64                   `json:",omitempty"`
	DNSResolverQNameMustMatchProbability             *float64                   `json:",omitempty"`
	DNSResolverIncludeEDNS0Probability               *float64                   `json:",omitempty"`
	DNSResolverCacheExtensionInitialTTLMilliseconds  *int                       `json:",omitempty"`
	DNSResolverCacheExtensionVerifiedTTLMilliseconds *int                       `json:",omitempty"`

	DirectHTTPProtocolTransformSpecs            transforms.Specs           `json:",omitempty"`
	DirectHTTPProtocolTransformScopedSpecNames  transforms.ScopedSpecNames `json:",omitempty"`
	DirectHTTPProtocolTransformProbability      *float64                   `json:",omitempty"`
	FrontedHTTPProtocolTransformSpecs           transforms.Specs           `json:",omitempty"`
	FrontedHTTPProtocolTransformScopedSpecNames transforms.ScopedSpecNames `json:",omitempty"`
	FrontedHTTPProtocolTransformProbability     *float64                   `json:",omitempty"`

	OSSHObfuscatorSeedTransformSpecs           transforms.Specs           `json:",omitempty"`
	OSSHObfuscatorSeedTransformScopedSpecNames transforms.ScopedSpecNames `json:",omitempty"`
	OSSHObfuscatorSeedTransformProbability     *float64                   `json:",omitempty"`

	ObfuscatedQUICNonceTransformSpecs           transforms.Specs           `json:",omitempty"`
	ObfuscatedQUICNonceTransformScopedSpecNames transforms.ScopedSpecNames `json:",omitempty"`
	ObfuscatedQUICNonceTransformProbability     *float64                   `json:",omitempty"`

	// OSSHPrefix parameters are for testing purposes only.
	OSSHPrefixSpecs                     transforms.Specs           `json:",omitempty"`
	OSSHPrefixScopedSpecNames           transforms.ScopedSpecNames `json:",omitempty"`
	OSSHPrefixProbability               *float64                   `json:",omitempty"`
	OSSHPrefixSplitMinDelayMilliseconds *int                       `json:",omitempty"`
	OSSHPrefixSplitMaxDelayMilliseconds *int                       `json:",omitempty"`
	OSSHPrefixEnableFragmentor          *bool                      `json:",omitempty"`

	// ShadowsocksPrefix parameters are for testing purposes only.
	ShadowsocksPrefixSpecs           transforms.Specs           `json:",omitempty"`
	ShadowsocksPrefixScopedSpecNames transforms.ScopedSpecNames `json:",omitempty"`
	ShadowsocksPrefixProbability     *float64                   `json:",omitempty"`

	// TLSTunnelTrafficShapingProbability and associated fields are for testing.
	TLSTunnelObfuscatedPSKProbability  *float64 `json:",omitempty"`
	TLSTunnelTrafficShapingProbability *float64 `json:",omitempty"`
	TLSTunnelMinTLSPadding             *int     `json:",omitempty"`
	TLSTunnelMaxTLSPadding             *int     `json:",omitempty"`

	// TLSFragmentClientHello fields are for testing purposes only.
	TLSFragmentClientHelloProbability    *float64 `json:",omitempty"`
	TLSFragmentClientHelloLimitProtocols []string `json:",omitempty"`

	// AdditionalParameters is used for testing.
	AdditionalParameters string `json:",omitempty"`

	// SteeringIP fields are for testing purposes only.
	SteeringIPCacheTTLSeconds *int     `json:",omitempty"`
	SteeringIPCacheMaxEntries *int     `json:",omitempty"`
	SteeringIPProbability     *float64 `json:",omitempty"`

	// FrontedHTTPClientReplayDialParametersTTL and other FrontedHTTPClient
	// fields are for testing purposes only.
	FrontedHTTPClientReplayDialParametersTTLSeconds  *int     `json:",omitempty"`
	FrontedHTTPClientReplayUpdateFrequencySeconds    *int     `json:",omitempty"`
	FrontedHTTPClientReplayDialParametersProbability *float64 `json:",omitempty"`
	FrontedHTTPClientReplayRetainFailedProbability   *float64 `json:",omitempty"`

	// The following in-proxy fields are for testing purposes only.
	InproxyAllowProxy                                       *bool                                            `json:",omitempty"`
	InproxyAllowClient                                      *bool                                            `json:",omitempty"`
	InproxyTunnelProtocolSelectionProbability               *float64                                         `json:",omitempty"`
	InproxyBrokerSpecs                                      parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyPersonalPairingBrokerSpecs                       parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyProxyBrokerSpecs                                 parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyProxyPersonalPairingBrokerSpecs                  parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyPersonalPairingMaxBrokerSpecCount                *int                                             `json:",omitempty"`
	InproxyClientBrokerSpecs                                parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyClientPersonalPairingBrokerSpecs                 parameters.InproxyBrokerSpecsValue               `json:",omitempty"`
	InproxyReplayBrokerDialParametersTTLSeconds             *int                                             `json:",omitempty"`
	InproxyReplayBrokerUpdateFrequencySeconds               *int                                             `json:",omitempty"`
	InproxyReplayBrokerDialParametersProbability            *float64                                         `json:",omitempty"`
	InproxyReplayBrokerRetainFailedProbability              *float64                                         `json:",omitempty"`
	InproxyCommonCompartmentIDs                             parameters.InproxyCompartmentIDsValue            `json:",omitempty"`
	InproxyMaxCompartmentIDListLength                       *int                                             `json:",omitempty"`
	InproxyProxyAnnounceRequestTimeoutMilliseconds          *int                                             `json:",omitempty"`
	InproxyProxyAnnounceDelayMilliseconds                   *int                                             `json:",omitempty"`
	InproxyProxyAnnounceMaxBackoffDelayMilliseconds         *int                                             `json:",omitempty"`
	InproxyProxyAnnounceDelayJitter                         *float64                                         `json:",omitempty"`
	InproxyProxyAnnounceCommonOverride                      *int                                             `json:",omitempty"`
	InproxyProxyAnnouncePersonalOverride                    *int                                             `json:",omitempty"`
	InproxyProxyAnswerRequestTimeoutMilliseconds            *int                                             `json:",omitempty"`
	InproxyClientOfferRequestTimeoutMilliseconds            *int                                             `json:",omitempty"`
	InproxyClientOfferRequestPersonalTimeoutMilliseconds    *int                                             `json:",omitempty"`
	InproxyClientRelayedPacketRequestTimeoutMilliseconds    *int                                             `json:",omitempty"`
	InproxyDTLSRandomizationProbability                     *float64                                         `json:",omitempty"`
	InproxyWebRTCMediaStreamsProbability                    *float64                                         `json:",omitempty"`
	InproxyWebRTCDataChannelTrafficShapingProbability       *float64                                         `json:",omitempty"`
	InproxyWebRTCDataChannelTrafficShapingParameters        *parameters.InproxyTrafficShapingParametersValue `json:",omitempty"`
	InproxyWebRTCMediaStreamsTrafficShapingProbability      *float64                                         `json:",omitempty"`
	InproxyWebRTCMediaStreamsTrafficShapingParameters       *parameters.InproxyTrafficShapingParametersValue `json:",omitempty"`
	InproxySTUNServerAddresses                              []string                                         `json:",omitempty"`
	InproxySTUNServerAddressesRFC5780                       []string                                         `json:",omitempty"`
	InproxyProxySTUNServerAddresses                         []string                                         `json:",omitempty"`
	InproxyProxySTUNServerAddressesRFC5780                  []string                                         `json:",omitempty"`
	InproxyClientSTUNServerAddresses                        []string                                         `json:",omitempty"`
	InproxyClientSTUNServerAddressesRFC5780                 []string                                         `json:",omitempty"`
	InproxyClientDiscoverNATProbability                     *float64                                         `json:",omitempty"`
	InproxyDisableSTUN                                      *bool                                            `json:",omitempty"`
	InproxyDisableSTUNCandidateGathering                    *bool                                            `json:",omitempty"`
	InproxyDisablePortMapping                               *bool                                            `json:",omitempty"`
	InproxyDisableInboundForMobileNetworks                  *bool                                            `json:",omitempty"`
	InproxyDisableIPv6ICECandidates                         *bool                                            `json:",omitempty"`
	InproxyProxyDisableSTUN                                 *bool                                            `json:",omitempty"`
	InproxyProxyDisableSTUNCandidateGathering               *bool                                            `json:",omitempty"`
	InproxyProxyDisablePortMapping                          *bool                                            `json:",omitempty"`
	InproxyProxyDisableInboundForMobileNetworks             *bool                                            `json:",omitempty"`
	InproxyProxyDisableIPv6ICECandidates                    *bool                                            `json:",omitempty"`
	InproxyClientDisableSTUN                                *bool                                            `json:",omitempty"`
	InproxyClientDisableSTUNCandidateGathering              *bool                                            `json:",omitempty"`
	InproxyClientDisablePortMapping                         *bool                                            `json:",omitempty"`
	InproxyClientDisableInboundForMobileNetworks            *bool                                            `json:",omitempty"`
	InproxyClientDisableIPv6ICECandidates                   *bool                                            `json:",omitempty"`
	InproxyProxyDiscoverNATTimeoutMilliseconds              *int                                             `json:",omitempty"`
	InproxyClientDiscoverNATTimeoutMilliseconds             *int                                             `json:",omitempty"`
	InproxyWebRTCAnswerTimeoutMilliseconds                  *int                                             `json:",omitempty"`
	InproxyProxyWebRTCAwaitReadyToProxyTimeoutMilliseconds  *int                                             `json:",omitempty"`
	InproxyClientWebRTCAwaitReadyToProxyTimeoutMilliseconds *int                                             `json:",omitempty"`
	InproxyProxyDestinationDialTimeoutMilliseconds          *int                                             `json:",omitempty"`
	InproxyPsiphonAPIRequestTimeoutMilliseconds             *int                                             `json:",omitempty"`
	InproxyProxyTotalActivityNoticePeriodMilliseconds       *int                                             `json:",omitempty"`
	InproxyClientDialRateLimitQuantity                      *int                                             `json:",omitempty"`
	InproxyClientDialRateLimitIntervalMilliseconds          *int                                             `json:",omitempty"`
	InproxyClientNoMatchFailoverProbability                 *float64                                         `json:",omitempty"`
	InproxyClientNoMatchFailoverPersonalProbability         *float64                                         `json:",omitempty"`
	InproxyFrontingProviderClientMaxRequestTimeouts         map[string]string                                `json:",omitempty"`
	InproxyProxyOnBrokerClientFailedRetryPeriodMilliseconds *int                                             `json:",omitempty"`
	InproxyClientMaxBrokerClients                           *int                                             `json:",omitempty"`
	InproxyProxyMaxBrokerClients                            *int                                             `json:",omitempty"`
	InproxyClientBrokerClientIdleTimeoutSeconds             *int                                             `json:",omitempty"`
	InproxyClientShareBrokerClientTransportProbability      *float64                                         `json:",omitempty"`
	InproxyProxyShareBrokerClientTransportProbability       *float64                                         `json:",omitempty"`
	InproxyProxyPersonalReturnHomePeriodSeconds             *int                                             `json:",omitempty"`
	InproxyProxyPersonalReturnHomeJitter                    *float64                                         `json:",omitempty"`
	InproxyProxyIncompatibleNetworkTypes                    []string                                         `json:",omitempty"`
	InproxyClientIncompatibleNetworkTypes                   []string                                         `json:",omitempty"`
	InproxyReplayRetainFailedProbability                    *float64                                         `json:",omitempty"`
	InproxyProxyDisableWaitToShareSession                   *bool                                            `json:",omitempty"`
	InproxyClientDisableWaitToShareSession                  *bool                                            `json:",omitempty"`
	InproxyTunnelProtocolPreferProbability                  *float64                                         `json:",omitempty"`
	InproxyTunnelProtocolForceSelectionCount                *int                                             `json:",omitempty"`
	InproxySkipAwaitFullyConnected                          bool                                             `json:",omitempty"`
	InproxyEnableWebRTCDebugLogging                         bool                                             `json:",omitempty"`

	NetworkIDCacheTTLMilliseconds *int `json:",omitempty"`

	CompressTactics *bool `json:",omitempty"`

	EnableDSLFetcher                                *bool    `json:",omitempty"`
	DSLPrioritizeDialNewServerEntryProbability      *float64 `json:",omitempty"`
	DSLPrioritizeDialExistingServerEntryProbability *float64 `json:",omitempty"`
	DSLPrioritizeDialRetainFailedProbability        *float64 `json:",omitempty"`
	DSLPrioritizeDialPlaceholderTTLSeconds          *int     `json:",omitempty"`

	ServerEntryIteratorMaxMoveToFront   *int     `json:",omitempty"`
	ServerEntryIteratorResetProbability *float64 `json:",omitempty"`

	TunnelConnectTimeoutSeconds *int `json:",omitempty"`

	LightProxyUseRecommendedSNIProbability        *float64 `json:",omitempty"`
	LightProxyCustomHostNameRegexes               []string `json:",omitempty"`
	LightProxyCustomHostNameProbability           *float64 `json:",omitempty"`
	LightProxyTunnelInactiveThresholdMilliseconds *int     `json:",omitempty"`
	LightProxyDialTimeoutMilliseconds             *int     `json:",omitempty"`
	LightProxyInactivityTimeoutMilliseconds       *int     `json:",omitempty"`

	LightTunnelProxyPreHeaderDeadlineMinMilliseconds      *int `json:",omitempty"`
	LightTunnelProxyPreHeaderDeadlineMaxMilliseconds      *int `json:",omitempty"`
	LightTunnelProxyUpstreamDialTimeoutMilliseconds       *int `json:",omitempty"`
	LightTunnelProxyRelayInactivityTimeoutMilliseconds    *int `json:",omitempty"`
	LightTunnelProxyPerIPRateLimitQuantity                *int `json:",omitempty"`
	LightTunnelProxyPerIPRateLimitIntervalMilliseconds    *int `json:",omitempty"`
	LightTunnelProxyPerIPMaxConcurrent                    *int `json:",omitempty"`
	LightTunnelProxyTotalActivityNoticePeriodMilliseconds *int `json:",omitempty"`
	LightTunnelProxyReportPaddingMinBytes                 *int `json:",omitempty"`
	LightTunnelProxyReportPaddingMaxBytes                 *int `json:",omitempty"`

	LightTunnelPersonalPairingDialRateLimitQuantity             *int `json:",omitempty"`
	LightTunnelPersonalPairingDialRateLimitIntervalMilliseconds *int `json:",omitempty"`

	LightTunnelIngressLimitTLSProfiles                      []string `json:",omitempty"`
	LightTunnelIngressLimitTLSProfilesProbability           *float64 `json:",omitempty"`
	LightTunnelIngressSelectRandomizedTLSProfileProbability *float64 `json:",omitempty"`
	LightTunnelIngressLimitQUICVersions                     []string `json:",omitempty"`
	LightTunnelIngressLimitQUICVersionsProbability          *float64 `json:",omitempty"`
	LightTunnelIngressCustomHostNameRegexes                 []string `json:",omitempty"`
	LightTunnelIngressCustomHostNameProbability             *float64 `json:",omitempty"`
	LightTunnelTLSFragmentClientHelloProbability            *float64 `json:",omitempty"`
	LightTunnelTLSPaddingProbability                        *float64 `json:",omitempty"`
	LightTunnelMinTLSPadding                                *int     `json:",omitempty"`
	LightTunnelMaxTLSPadding                                *int     `json:",omitempty"`
	LightTunnelEgressLimitTLSProfiles                       []string `json:",omitempty"`
	LightTunnelEgressSelectRandomizedTLSProfileProbability  *float64 `json:",omitempty"`
	LightTunnelEgressLimitQUICVersions                      []string `json:",omitempty"`
	LightTunnelEgressCustomHostNameRegexes                  []string `json:",omitempty"`
	LightTunnelEgressCustomHostNameProbability              *float64 `json:",omitempty"`

	TacticsWaitPeriodMilliseconds     *int     `json:",omitempty"`
	TacticsRetryPeriodMilliseconds    *int     `json:",omitempty"`
	TacticsRetryPeriodMaxMilliseconds *int     `json:",omitempty"`
	TacticsRetryPeriodJitter          *float64 `json:",omitempty"`
	TacticsTimeoutMilliseconds        *int     `json:",omitempty"`

	LightProxyTestFetchAddress string `json:",omitempty"`

	// params is the active parameters.Parameters with defaults, config values,
	// and, optionally, tactics applied.
	//
	// New tactics must be applied by calling Config.SetParameters; calling
	// params.Set directly will fail to add config values.
	paramsMutex sync.Mutex
	params      *parameters.Parameters

	dialParametersHash []byte

	dynamicConfigMutex sync.Mutex
	sponsorID          string
	authorizations     []string

	hostDeviceBinder DeviceBinder
	splitInterface   *splitInterfaceState
	networkIDGetter  *cachingNetworkIDGetter

	clientFeatures []string

	resolverMutex sync.Mutex
	resolver      *resolver.Resolver
	splitResolver *resolver.Resolver

	committed bool

	loadTimestamp string

	tacticsAppliedReceiversMutex sync.Mutex
	tacticsAppliedReceivers      []TacticsAppliedReceiver

	signalComponentFailure atomic.Value

	inproxyMustUpgrade int32

	serverEntryIterationMetricsUpdater atomic.Value

	lightFallbackProxyClient               atomic.Pointer[light.Client]
	lightFallbackDialParams                atomic.Value
	lightFallbackTunnelInactiveThreshold   atomic.Int64
	lightFallbackDialTimeout               atomic.Int64
	lightFallbackLimitDestinationAddresses atomic.Value

	personalLightProxyEntries []personalLightProxyEntry
}

// TacticsAppliedReceiver specifies the interface for a component that is
// signaled when tactics are applied. TacticsApplied is invoked when any
// tactics are applied after initial start up, and then whenever new tactics
// are received and applied while running.
type TacticsAppliedReceiver interface {
	TacticsApplied() error
}

// Config field which specifies if notice files should be used and at which
// frequency and size they should be rotated.
//
// If either RotatingFileSize or RotatingSyncFrequency are <= 0, default values
// are used.
//
// See comment for setNoticeFiles in notice.go for further details.
type UseNoticeFiles struct {
	RotatingFileSize      int
	RotatingSyncFrequency int
}

// LoadConfig parses a JSON format Psiphon config JSON string and returns a
// Config struct populated with config values.
//
// The Config struct may then be programmatically populated with additional
// values, including callbacks such as DeviceBinder.
//
// Before using the Config, Commit must be called, which will perform further
// validation and initialize internal data structures.
func LoadConfig(configJson []byte) (*Config, error) {
	var config Config
	err := json.Unmarshal(configJson, &config)
	if err != nil {
		return nil, errors.Trace(err)
	}

	config.loadTimestamp = common.TruncateTimestampToHour(
		common.GetCurrentTimestamp())

	config.signalComponentFailure.Store(func() {})
	config.serverEntryIterationMetricsUpdater.Store(func(int) {})

	return &config, nil
}

// IsCommitted checks if Commit was called.
func (config *Config) IsCommitted() bool {
	return config.committed
}

// Commit validates Config fields and finalizes initialization.
//
// Config fields should not be set after calling Commit, as any changes may
// not be reflected in internal data structures.
//
// The boolean argument is ignored and retained for compatibility.
func (config *Config) Commit(_ bool) error {
	// Apply any additional parameters first
	additionalParametersInfoMsgs, err := config.applyAdditionalParameters()
	if err != nil {
		return errors.TraceMsg(err, "failed to apply additional parameters")
	}

	// Do SetEmitDiagnosticNotices first, to ensure config file errors are
	// emitted.
	if config.EmitDiagnosticNotices {
		SetEmitDiagnosticNotices(
			true, config.EmitDiagnosticNetworkParameters)
	}

	// Set notice files before any operations that may emit an
	// error. This is to ensure config file errors are written to file when
	// notice files are configured with config.UseNoticeFiles.
	//
	// Note:
	// Errors encountered while configuring the data directory cannot be written
	// to notice files. This is because notices files are created within the
	// data directory.

	if config.DataRootDirectory == "" {
		wd, err := os.Getwd()
		if err != nil {
			return errors.Trace(common.RedactFilePathsError(err))
		}
		config.DataRootDirectory = wd
	}

	// Create root directory
	dataDirectoryPath := config.GetPsiphonDataDirectory()
	if !common.FileExists(dataDirectoryPath) {
		err := os.Mkdir(dataDirectoryPath, 0700)
		if err != nil {
			return errors.Tracef(
				"failed to create datastore directory with error: %s",
				common.RedactFilePathsError(err, dataDirectoryPath))
		}
	}

	if config.UseNoticeFiles != nil {
		err := setNoticeFiles(
			config.GetHomePageFilename(),
			config.GetNoticesFilename(),
			config.UseNoticeFiles.RotatingFileSize,
			config.UseNoticeFiles.RotatingSyncFrequency)
		if err != nil {
			return errors.Trace(err)
		}
	}

	// Emit notices now that notice files are set if configured
	for _, msg := range additionalParametersInfoMsgs {
		NoticeInfo(msg)
	}

	// Promote legacy fields.

	if config.CustomHeaders == nil {
		config.CustomHeaders = config.UpstreamProxyCustomHeaders
		config.UpstreamProxyCustomHeaders = nil
	}

	if config.RemoteServerListUrl != "" && config.RemoteServerListURLs == nil {
		config.RemoteServerListURLs = promoteLegacyTransferURL(config.RemoteServerListUrl)
	}

	if config.ObfuscatedServerListRootURL != "" && config.ObfuscatedServerListRootURLs == nil {
		config.ObfuscatedServerListRootURLs = promoteLegacyTransferURL(config.ObfuscatedServerListRootURL)
	}

	if config.UpgradeDownloadUrl != "" && config.UpgradeDownloadURLs == nil {
		config.UpgradeDownloadURLs = promoteLegacyTransferURL(config.UpgradeDownloadUrl)
	}

	if config.TunnelProtocol != "" && len(config.LimitTunnelProtocols) == 0 {
		config.LimitTunnelProtocols = []string{config.TunnelProtocol}
	}

	if config.InproxyMaxClients != 0 && config.InproxyMaxCommonClients == 0 {
		config.InproxyMaxCommonClients = config.InproxyMaxClients
	}

	if config.ProxySessionPrivateKey == "" {
		config.ProxySessionPrivateKey = config.InproxyProxySessionPrivateKey
	}
	if config.ProxySplitUpstreamInterfaceName == "" {
		config.ProxySplitUpstreamInterfaceName =
			config.InproxyProxySplitUpstreamInterfaceName
	}
	if config.ProxySplitDownstreamInterfaceName == "" {
		config.ProxySplitDownstreamInterfaceName =
			config.InproxyProxySplitDownstreamInterfaceName
	}
	if config.ProxyLimits == nil {
		config.ProxyLimits = config.InproxyProxyLimits
	}
	if config.ProxyPersonalCompartmentID == "" {
		config.ProxyPersonalCompartmentID = config.InproxyProxyPersonalCompartmentID
	}

	if config.InproxyReducedMaxClients != 0 && config.InproxyReducedMaxCommonClients == 0 {
		config.InproxyReducedMaxCommonClients = config.InproxyReducedMaxClients
	}

	if config.EnableLightProxy {
		config.EnableLightProxyFallback = true
	}
	if len(config.FallbackLightProxyEntry) == 0 {
		config.FallbackLightProxyEntry = config.LightProxyEntry
	}
	if config.FallbackLightProxyEntryTracker == 0 {
		config.FallbackLightProxyEntryTracker = config.LightProxyEntryTracker
	}

	// Supply default values.

	// Create datastore directory.
	dataStoreDirectoryPath := config.GetDataStoreDirectory()
	if !common.FileExists(dataStoreDirectoryPath) {
		err := os.Mkdir(dataStoreDirectoryPath, 0700)
		if err != nil {
			return errors.Tracef(
				"failed to create datastore directory with error: %s",
				common.RedactFilePathsError(err, dataStoreDirectoryPath))
		}
	}

	// Create OSL directory.
	oslDirectoryPath := config.GetObfuscatedServerListDownloadDirectory()
	if !common.FileExists(oslDirectoryPath) {
		err := os.Mkdir(oslDirectoryPath, 0700)
		if err != nil {
			return errors.Tracef(
				"failed to create osl directory with error: %s",
				common.RedactFilePathsError(err, oslDirectoryPath))
		}
	}

	if config.ClientVersion == "" {
		config.ClientVersion = "0"
	}

	if config.TunnelPoolSize == 0 {
		config.TunnelPoolSize = TUNNEL_POOL_SIZE
	}

	// The mobile libraries normally supply DeviceRegion, using signals such as
	// the mobile network and SIM that are unavailable here. Otherwise,
	// approximate the region from operating system settings, so that desktop
	// clients and inproxy proxies report it as well. The value remains empty
	// when no setting yields a region.
	//
	// Limitation: the source is logged as a diagnostic but is not reported, so
	// the metric does not distinguish a region derived from a locale from one
	// derived from a SIM.
	if config.DeviceRegion == "" {
		detail := deviceregion.GetDetail()
		config.DeviceRegion = detail.Region
		NoticeInfo("DeviceRegion: '%s' from '%s'", detail.Region, detail.Source)
	}

	// Validate config fields.

	if !common.FileExists(config.DataRootDirectory) {
		return errors.TraceNew("DataRootDirectory does not exist")
	}

	if config.PropagationChannelId == "" {
		return errors.TraceNew("propagation channel ID is missing from the configuration file")
	}
	if config.SponsorId == "" {
		return errors.TraceNew("sponsor ID is missing from the configuration file")
	}

	clientVersion, err := strconv.Atoi(config.ClientVersion)
	if err != nil {
		return errors.Tracef("invalid client version: %s", err)
	}
	if clientVersion < 0 {
		return errors.TraceNew("client version must be non-negative")
	}

	if config.DisableApi {
		return errors.TraceNew("DisableApi is not supported")
	}

	if config.TargetAPIProtocol != "" &&
		!protocol.PsiphonAPIProtocolIsValid(config.TargetAPIProtocol) {

		return errors.TraceNew("invalid TargetAPIProtocol")
	}

	if config.TargetAPIEncoding != "" &&
		!protocol.PsiphonAPIEncodingIsValid(config.TargetAPIEncoding) {

		return errors.TraceNew("invalid TargetAPIEncoding")
	}

	if !config.DisableRemoteServerListFetcher {

		if config.RemoteServerListURLs != nil {
			if config.RemoteServerListSignaturePublicKey == "" {
				return errors.TraceNew("missing RemoteServerListSignaturePublicKey")
			}
		}

		if config.ObfuscatedServerListRootURLs != nil {
			if config.RemoteServerListSignaturePublicKey == "" {
				return errors.TraceNew("missing RemoteServerListSignaturePublicKey")
			}
		}
	}

	if config.EnableUpgradeDownload {
		if len(config.UpgradeDownloadURLs) == 0 {
			return errors.TraceNew("missing UpgradeDownloadURLs")
		}
		if config.UpgradeDownloadClientVersionHeader == "" {
			return errors.TraceNew("missing UpgradeDownloadClientVersionHeader")
		}
	}

	if config.EnableFeedbackUpload {
		if len(config.FeedbackUploadURLs) == 0 {
			return errors.TraceNew("missing FeedbackUploadURLs")
		}
		if config.FeedbackEncryptionPublicKey == "" {
			return errors.TraceNew("missing FeedbackEncryptionPublicKey")
		}
	}

	splitInterfaceMode := config.ProxySplitUpstreamInterfaceName != "" ||
		config.ProxySplitDownstreamInterfaceName != ""
	if splitInterfaceMode && !tun.IsBindToDeviceSupported() {
		return errors.TraceNew("split interface is not supported")
	}
	if splitInterfaceMode && config.DeviceBinder != nil {
		return errors.TraceNew("ProxySplit{Upstream,Downstream}InterfaceName cannot be used with DeviceBinder")
	}
	if config.ProxySplitUpstreamInterfaceName != "" &&
		config.ProxySplitDownstreamInterfaceName == config.ProxySplitUpstreamInterfaceName {
		return errors.TraceNew("ProxySplitDownstreamInterfaceName must differ from ProxySplitUpstreamInterfaceName")
	}

	if config.UseUnixDomainSockets {

		unixSocketsSupported, abstractSocketsSupported := IsUnixDomainSocketsSupported()
		if !unixSocketsSupported {
			return errors.TraceNew("UseUnixDomainSockets is not supported on this platform")
		}

		// validateUnixSocketPath checks that a Unix domain socket path is set
		// and within the platform sockaddr_un length limit. The tightest
		// limit, Darwin's 104-byte sun_path (including the NUL terminator,
		// leaving 103 usable bytes), is applied on all supported platforms.
		// Linux and Android allow a slightly larger 108-byte sun_path, so
		// applying the Darwin limit everywhere is safe and avoids a
		// per-platform value. A leading "@" specifies an abstract namespace
		// socket, which is not supported on all platforms (for example,
		// Darwin).
		validateUnixSocketPath := func(name, path string) error {
			if path == "" {
				return errors.Tracef("missing %s", name)
			}
			if len(path) > 103 {
				return errors.Tracef("%s exceeds maximum length", name)
			}
			if strings.HasPrefix(path, "@") {
				if !abstractSocketsSupported {
					return errors.Tracef("%s abstract namespace socket is not supported on this platform", name)
				}
			} else if !filepath.IsAbs(path) {
				// Filesystem paths must be absolute. A relative path binds
				// relative to the process working directory, which is fragile
				// for IPC across processes that may have different working
				// directories.
				return errors.Tracef("%s must be an absolute path", name)
			}
			return nil
		}

		if !config.DisableLocalSocksProxy {
			if err := validateUnixSocketPath(
				"LocalSocksProxyUnixPath", config.LocalSocksProxyUnixPath); err != nil {
				return errors.Trace(err)
			}
		}

		if !config.DisableLocalHTTPProxy {
			if err := validateUnixSocketPath(
				"LocalHttpProxyUnixPath", config.LocalHttpProxyUnixPath); err != nil {
				return errors.Trace(err)
			}
		}

		// When both local proxies are enabled, they must listen on distinct
		// paths; otherwise one proxy's listener would bind the shared path and
		// the other would be unreachable.
		if !config.DisableLocalSocksProxy && !config.DisableLocalHTTPProxy &&
			config.LocalSocksProxyUnixPath == config.LocalHttpProxyUnixPath {
			return errors.TraceNew(
				"LocalSocksProxyUnixPath and LocalHttpProxyUnixPath must differ")
		}
	}

	if config.InproxyEnableProxy || config.EnableRunningLightProxy {

		if config.ProxyPersonalCompartmentID != "" {
			if _, err := inproxy.IDFromString(config.ProxyPersonalCompartmentID); err != nil {
				return errors.TraceNew("invalid ProxyPersonalCompartmentID")
			}
		}

		if config.ProxySessionPrivateKey != "" {
			privateKey, err := inproxy.SessionPrivateKeyFromString(
				config.ProxySessionPrivateKey)
			if err != nil || privateKey.IsZero() {
				return errors.TraceNew("invalid ProxySessionPrivateKey")
			}
		}

		limitsConfig := config.getProxyLimitsConfig()
		if config.ProxyLimits == nil {

			if limitsConfig.MaxCommonClients < 0 {
				return errors.TraceNew("invalid ProxyMaxCommonClients")
			}

			if limitsConfig.MaxPersonalClients < 0 {
				return errors.TraceNew("invalid ProxyMaxPersonalClients")
			}

			if limitsConfig.MaxCommonClients <= 0 &&
				limitsConfig.MaxPersonalClients <= 0 {
				return errors.TraceNew(
					"invalid ProxyMaxCommonClients and ProxyMaxPersonalClients")
			}

			if limitsConfig.CommonUpstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyCommonUpstreamBytesPerSecond")
			}

			if limitsConfig.CommonDownstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyCommonDownstreamBytesPerSecond")
			}

			if limitsConfig.PersonalUpstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyPersonalUpstreamBytesPerSecond")
			}

			if limitsConfig.PersonalDownstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyPersonalDownstreamBytesPerSecond")
			}
		}

		maxCommonClients := limitsConfig.MaxCommonClients
		maxPersonalClients := limitsConfig.MaxPersonalClients
		if config.ProxyLimits != nil {
			_, maxCommonClients, _, _, _ = config.ProxyLimits.GetCommonLimits()
			_, maxPersonalClients, _, _, _ = config.ProxyLimits.GetPersonalLimits()
		}
		if len(config.ProxyPersonalCompartmentID) > 0 &&
			maxPersonalClients <= 0 {

			return errors.TraceNew(
				"invalid ProxyMaxPersonalClients when personal compartment IDs are provided")
		}
		if config.ProxyPersonalCompartmentID == "" &&
			maxPersonalClients > 0 {

			return errors.TraceNew(
				"invalid ProxyMaxPersonalClients when no personal compartment ID is provided")
		}
		if config.EnableRunningLightProxy &&
			config.ProxyPersonalCompartmentID == "" &&
			maxCommonClients <= 0 {

			return errors.TraceNew(
				"EnableRunningLightProxy requires ProxyPersonalCompartmentID or common client capacity")
		}

		// In split-interface mode, the broker connection egresses via the
		// upstream interface while ICE candidates are gathered on the
		// downstream interface. The broker requires common client answer
		// candidates to match the GeoIP country and ASN of the proxy's broker
		// connection, so, common connection cannot establish as is in split
		// interface mode.
		if config.InproxyEnableProxy && splitInterfaceMode && maxCommonClients > 0 {
			return errors.TraceNew(
				"ProxyMaxCommonClients must be 0 for in-proxy split interface mode")
		}

		if config.ProxyLimits == nil &&
			(limitsConfig.ReducedStartTime != "" ||
				limitsConfig.ReducedEndTime != "" ||
				limitsConfig.ReducedMaxCommonClients != 0 ||
				limitsConfig.ReducedUpstreamBytesPerSecond != 0 ||
				limitsConfig.ReducedDownstreamBytesPerSecond != 0) {

			if limitsConfig.ReducedMaxCommonClients < 0 {
				return errors.TraceNew("invalid ProxyReducedMaxCommonClients")
			}

			if limitsConfig.ReducedUpstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyReducedUpstreamBytesPerSecond")
			}

			if limitsConfig.ReducedDownstreamBytesPerSecond < 0 {
				return errors.TraceNew("invalid ProxyReducedDownstreamBytesPerSecond")
			}

			startMinute, err := common.ParseTimeOfDayMinutes(limitsConfig.ReducedStartTime)
			if err != nil {
				return errors.Tracef("invalid ProxyReducedStartTime: %v", err)
			}

			endMinute, err := common.ParseTimeOfDayMinutes(limitsConfig.ReducedEndTime)
			if err != nil {
				return errors.Tracef("invalid ProxyReducedEndTime: %v", err)
			}

			// Reduced all day is not a valid configuration.
			if startMinute == endMinute {
				return errors.TraceNew("invalid ProxyReducedStartTime/ProxyReducedEndTime")
			}

			// A ProxyReducedMaxCommonClients value of 0 means max common
			// clients are not reduced.
			if limitsConfig.ReducedMaxCommonClients > limitsConfig.MaxCommonClients {
				return errors.TraceNew("invalid ProxyReducedMaxCommonClients")
			}
		}
	}

	if !config.DisableTunnels &&
		config.UpstreamProxyURL != "" &&
		config.IsPersonalPairingMode() {

		return errors.TraceNew(
			"UpstreamProxyURL is incompatible with personal pairing")
	}

	if !config.DisableTunnels &&
		config.InproxyEnableProxy &&
		!GetAllowOverlappingPersonalCompartmentIDs() &&
		len(config.ProxyPersonalCompartmentID) > 0 &&
		config.ProxyPersonalCompartmentID ==
			config.InproxyClientPersonalCompartmentID {

		// Don't allow an in-proxy client and proxy run in the same app to match.
		return errors.TraceNew("invalid overlapping personal compartment IDs")
	}

	if config.InproxyEnableProxy &&
		len(config.ProxyPersonalCompartmentID) > 0 &&
		!inproxy.Enabled() {

		// When in-proxy personal pairing mode is on, fail if the build was
		// made with the PSIPHON_DISABLE_INPROXY build tag.
		//
		// Note that this check could also be enforced in the case of a
		// LimitTunnelProtocols.IsOnlyInproxyTunnelProtocols configuration,
		// but that can be overridden by tactics so we allow it.
		return errors.TraceNew("build does not enable required in-proxy functionality")
	}

	if config.EnableRunningLightProxy {
		if err := config.validateRunningLightProxyConfig(); err != nil {
			return errors.Trace(err)
		}
	}

	if config.EnableLightProxyFallback && config.EnablePersonalLightProxyTunnels {

		// Light proxy fallback and personal light proxy tunnel modes are mutually
		// exclusive for now, as each case requires light proxies with different configs and
		// allowed destinations.
		return errors.TraceNew(
			"EnableLightProxyFallback is incompatible with EnablePersonalLightProxyTunnels")
	}

	if config.EnableLightProxyFallback {

		if config.DisableTunnels {
			return errors.TraceNew(
				"EnableLightProxyFallback is incompatible with DisableTunnels")
		}

		if config.PacketTunnelTunFileDescriptor > 0 {
			return errors.TraceNew(
				"EnableLightProxyFallback is incompatible with packet tunnel mode")
		}

		if config.DisableLocalSocksProxy && config.DisableLocalHTTPProxy {
			return errors.TraceNew(
				"EnableLightProxyFallback is incompatible with disabled local proxies")
		}
	}

	if config.EnablePersonalLightProxyTunnels {

		if config.DisableTunnels {
			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels is incompatible with DisableTunnels")
		}

		if len(config.FallbackLightProxyEntry) > 0 {
			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels is incompatible with FallbackLightProxyEntry")
		}

		if len(config.PersonalLightProxyEntries) == 0 {
			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels requires PersonalLightProxyEntries")
		}

		// Split tunnel requires the server to know the client's region. A
		// Light proxy's reported client IP is trusted only for trusted
		// proxies, which aren't guaranteed here, and an untrusted proxy could
		// misreport it to control which traffic is sent untunneled.
		//
		// This applies even when in-proxy personal pairing is also configured,
		// since, with split tunnel enabled, every Light candidate is skipped.
		if config.IsSplitTunnelEnabled() {

			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels is incompatible with split tunnel")
		}

		config.personalLightProxyEntries = nil
		for _, entry := range config.PersonalLightProxyEntries {

			lightProxyEntry, err := light.DecodeAndValidateProxyEntry(entry)
			if err != nil {
				return errors.Trace(err)
			}
			if len(lightProxyEntry.PersonalCompartmentID) == 0 {
				return errors.TraceNew(
					"PersonalLightProxyEntries requires a personal compartment ID in each entry")
			}

			_, err = inproxy.IDFromString(lightProxyEntry.ProxyID)
			if err != nil {
				return errors.TraceNew(
					"PersonalLightProxyEntries requires a tunnel proxy ID in each entry")
			}

			if config.EnableRunningLightProxy &&
				!GetAllowOverlappingPersonalCompartmentIDs() &&
				config.ProxyPersonalCompartmentID ==
					base64.RawStdEncoding.EncodeToString(lightProxyEntry.PersonalCompartmentID) {

				return errors.TraceNew("invalid overlapping personal compartment IDs")
			}

			proxyEntryHash := sha256.Sum256(entry)
			for _, existing := range config.personalLightProxyEntries {
				if bytes.Equal(existing.proxyEntryHash, proxyEntryHash[:]) {
					return errors.TraceNew("duplicate PersonalLightProxyEntries entry")
				}
			}

			var protocols []string
			for _, address := range lightProxyEntry.DialAddresses {
				if address.Protocol == light.LIGHT_PROTOCOL_QUIC && !quic.Enabled() {
					continue
				}
				if !common.Contains(protocols, address.Protocol) {
					protocols = append(protocols, address.Protocol)
				}
			}
			if len(protocols) == 0 {
				return errors.TraceNew("PersonalLightProxyEntries entry has no supported proxy protocols")
			}

			// config.personalLightProxyEntries supports protocol-specific Light
			// entry iteration and replay based on the Light entry hash.
			config.personalLightProxyEntries = append(
				config.personalLightProxyEntries,
				personalLightProxyEntry{
					proxyEntry:     entry,
					proxyEntryHash: proxyEntryHash[:],
					protocols:      protocols,
				})
		}

		if config.LightProxyLimitDestinationAddresses != nil {
			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels is incompatible with destination limits")
		}

		if config.LightProxyTestFetchAddress != "" {
			return errors.TraceNew(
				"EnablePersonalLightProxyTunnels is incompatible with LightProxyTestFetchAddress")
		}
	}

	// This constraint is expected by logic in Controller.runTunnels().

	if config.PacketTunnelTunFileDescriptor > 0 && config.TunnelPoolSize != 1 {
		return errors.TraceNew("packet tunnel mode requires TunnelPoolSize to be 1")
	}

	// SessionID must be PSIPHON_API_CLIENT_SESSION_ID_LENGTH lowercase hex-encoded bytes.

	if config.SessionID == "" {
		sessionID, err := MakeSessionId()
		if err != nil {
			return errors.Trace(err)
		}
		config.SessionID = sessionID
	}

	if len(config.SessionID) != 2*protocol.PSIPHON_API_CLIENT_SESSION_ID_LENGTH ||
		-1 != strings.IndexFunc(config.SessionID, func(c rune) bool {
			return !unicode.Is(unicode.ASCII_Hex_Digit, c) || unicode.IsUpper(c)
		}) {
		return errors.TraceNew("invalid SessionID")
	}

	config.paramsMutex.Lock()
	config.params, err = parameters.NewParameters(
		func(err error) {
			NoticeWarning("Parameters getValue failed: %s", err)
		})
	config.paramsMutex.Unlock()
	if err != nil {
		return errors.Trace(err)
	}

	// parameters.Parameters.Set will validate the config fields applied to
	// parameters.Parameters.

	err = config.SetParameters("", false, nil)
	if err != nil {
		return errors.Trace(err)
	}

	// Calculate and set the dial parameters hash. After this point, related
	// config fields must not change.

	err = config.setDialParametersHash()
	if err != nil {
		return errors.Trace(err)
	}

	// Set defaults for dynamic config fields.

	config.SetDynamicConfig(config.SponsorId, config.Authorizations)

	// Initialize config.hostDeviceBinder and config.networkIDGetter. These
	// wrap config.DeviceBinder and config.NetworkIDGetter/NetworkID with
	// loggers.
	//
	// The network ID getter is further wrapped with a cache (see
	// cachingNetworkIDGetter doc).
	//
	// New variables are set to avoid mutating input config fields.
	// Internally, code must use Config.deviceBinder /
	// Config.splitDeviceBinder and config.networkIDGetter and not the
	// input/exported fields.

	if config.DeviceBinder != nil {
		config.hostDeviceBinder = newLoggingDeviceBinder(config.DeviceBinder)
	}

	if splitInterfaceMode {

		// Resolve and wire up the split-interface state. Bind sites read
		// the upstream and downstream binders via Config.deviceBinder and
		// Config.splitDeviceBinder. The upstream binder is applied
		// to all upstream-destined dials, including the broker
		// connection, the in-proxy proxy/server connection, and related
		// tunnel-core dials. The downstream binder is applied to ICE,
		// STUN, and WebRTC mux sockets, which must traverse the
		// non-upstream interface.
		//
		// Either interface name may be left unset, in which case the
		// counterpart is filled in by best-effort auto-detection against
		// the explicitly set interface. Both names must be resolved here,
		// before any sockets are created. If either ends up unresolved,
		// Commit fails: silently leaving a binder unset would cause the
		// affected call sites to either fall back to the wrong binder or
		// leave sockets unbound, both of which defeat the split-interface
		// configuration.

		upstreamInterfaceName := config.ProxySplitUpstreamInterfaceName
		downstreamInterfaceName := config.ProxySplitDownstreamInterfaceName
		if upstreamInterfaceName == "" {
			upstreamInterfaceName = common.FindInterfaceExcluding(downstreamInterfaceName)
		}
		if downstreamInterfaceName == "" {
			downstreamInterfaceName = common.FindInterfaceExcluding(upstreamInterfaceName)
		}
		if upstreamInterfaceName == "" {
			return errors.TraceNew(
				"unable to determine upstream interface; set ProxySplitUpstreamInterfaceName")
		}
		if downstreamInterfaceName == "" {
			return errors.TraceNew(
				"unable to determine downstream interface; set ProxySplitDownstreamInterfaceName")
		}

		config.splitInterface = &splitInterfaceState{
			upstreamDeviceBinder: newLoggingDeviceBinder(
				&interfaceDeviceBinder{interfaceName: upstreamInterfaceName}),
			downstreamDeviceBinder: newLoggingDeviceBinder(
				&interfaceDeviceBinder{interfaceName: downstreamInterfaceName}),
			upstreamInterfaceName:   upstreamInterfaceName,
			downstreamInterfaceName: downstreamInterfaceName,
		}
	}

	networkIDGetter := config.NetworkIDGetter

	if networkIDGetter == nil {
		if config.NetworkID != "" {
			// Limitation: unlike NetworkIDGetter and common/networkid, this method
			// of network identification is not dynamic and will not reflect network
			// changes that occur while running.
			networkIDGetter = newStaticNetworkIDGetter(config.NetworkID)
		} else if networkid.Enabled() {
			// Limitation: only this getter describes the split-interface
			// downstream network. NetworkIDGetter takes no interface name, so a
			// host application supplying one such as the Android and iOS libraries,
			// describes the default route instead. Adding split-interface
			// mode to a mobile host will require extending that interface and
			// its native implementations.
			networkIDGetter = newCommonNetworkIDGetter(
				config.splitInterfaceDownstreamInterfaceName())
		} else {
			networkIDGetter = newStaticNetworkIDGetter(unknownNetworkID)
		}
	}

	config.networkIDGetter = newCachingNetworkIDGetter(
		config,
		newLoggingNetworkIDGetter(networkIDGetter))

	// Initialize config.clientFeatures, which adds feature names on top of
	// those specified by the host application in config.ClientFeatures.

	config.clientFeatures = config.ClientFeatures

	feature := "VPN"
	if config.DeviceBinder != nil && !common.Contains(config.clientFeatures, feature) {
		config.clientFeatures = append(config.clientFeatures, feature)
	}

	disableForcedGarbageCollection.Store(config.DisableForcedGarbageCollection)

	config.committed = true

	return nil
}

func (config *Config) getProxyLimitsConfig() *common.ProxyLimitsConfig {
	limitsConfig := &common.ProxyLimitsConfig{
		MaxCommonClients:                 config.InproxyMaxCommonClients,
		CommonUpstreamBytesPerSecond:     config.InproxyLimitUpstreamBytesPerSecond,
		CommonDownstreamBytesPerSecond:   config.InproxyLimitDownstreamBytesPerSecond,
		MaxPersonalClients:               config.InproxyMaxPersonalClients,
		PersonalUpstreamBytesPerSecond:   config.InproxyLimitUpstreamBytesPerSecond,
		PersonalDownstreamBytesPerSecond: config.InproxyLimitDownstreamBytesPerSecond,
		ReducedStartTime:                 config.InproxyReducedStartTime,
		ReducedEndTime:                   config.InproxyReducedEndTime,
		ReducedMaxCommonClients:          config.InproxyReducedMaxCommonClients,
		ReducedUpstreamBytesPerSecond:    config.InproxyReducedLimitUpstreamBytesPerSecond,
		ReducedDownstreamBytesPerSecond:  config.InproxyReducedLimitDownstreamBytesPerSecond,
	}

	if config.ProxyMaxCommonClients != nil {
		limitsConfig.MaxCommonClients = *config.ProxyMaxCommonClients
	}
	if config.ProxyCommonUpstreamBytesPerSecond != nil {
		limitsConfig.CommonUpstreamBytesPerSecond =
			*config.ProxyCommonUpstreamBytesPerSecond
	}
	if config.ProxyCommonDownstreamBytesPerSecond != nil {
		limitsConfig.CommonDownstreamBytesPerSecond =
			*config.ProxyCommonDownstreamBytesPerSecond
	}
	if config.ProxyMaxPersonalClients != nil {
		limitsConfig.MaxPersonalClients = *config.ProxyMaxPersonalClients
	}
	if config.ProxyPersonalUpstreamBytesPerSecond != nil {
		limitsConfig.PersonalUpstreamBytesPerSecond =
			*config.ProxyPersonalUpstreamBytesPerSecond
	}
	if config.ProxyPersonalDownstreamBytesPerSecond != nil {
		limitsConfig.PersonalDownstreamBytesPerSecond =
			*config.ProxyPersonalDownstreamBytesPerSecond
	}

	if config.ProxyReducedStartTime != nil {
		limitsConfig.ReducedStartTime = *config.ProxyReducedStartTime
	}
	if config.ProxyReducedEndTime != nil {
		limitsConfig.ReducedEndTime = *config.ProxyReducedEndTime
	}
	if config.ProxyReducedMaxCommonClients != nil {
		limitsConfig.ReducedMaxCommonClients = *config.ProxyReducedMaxCommonClients
	}
	if config.ProxyReducedUpstreamBytesPerSecond != nil {
		limitsConfig.ReducedUpstreamBytesPerSecond =
			*config.ProxyReducedUpstreamBytesPerSecond
	}
	if config.ProxyReducedDownstreamBytesPerSecond != nil {
		limitsConfig.ReducedDownstreamBytesPerSecond =
			*config.ProxyReducedDownstreamBytesPerSecond
	}

	return limitsConfig
}

func (config *Config) validateRunningLightProxyConfig() error {
	if config.UpstreamProxyURL != "" {
		return errors.TraceNew(
			"EnableRunningLightProxy is incompatible with UpstreamProxyURL")
	}

	addresses, err := light.ValidateProxyConfigAddresses(
		config.LightProxyDialAddresses, config.LightProxyListenAddresses, false)
	if err != nil {
		return errors.Trace(err)
	}
	hasTLS := false
	for _, address := range addresses {
		switch address.Protocol {
		case light.LIGHT_PROTOCOL_TLS:
			hasTLS = true
		case light.LIGHT_PROTOCOL_QUIC:
			if !quic.Enabled() {
				return errors.TraceNew("build does not enable required QUIC functionality")
			}
		}
	}

	obfuscationKey, err := hex.DecodeString(config.LightProxyObfuscationKey)
	if err != nil || len(obfuscationKey) != 32 {
		return errors.TraceNew("invalid LightProxyObfuscationKey")
	}

	_, err = tls.X509KeyPair(
		[]byte(config.LightProxyTLSCertificate),
		[]byte(config.LightProxyTLSPrivateKey))
	if err != nil {
		return errors.Tracef(
			"invalid LightProxyTLSCertificate/LightProxyTLSPrivateKey: %v", err)
	}

	if hasTLS || config.LightProxyPassthroughAddress != "" {
		host, portString, err := net.SplitHostPort(
			config.LightProxyPassthroughAddress)
		if err != nil || host == "" {
			return errors.TraceNew("invalid LightProxyPassthroughAddress")
		}
		port, err := strconv.Atoi(portString)
		if err != nil || port <= 0 || port > 65535 {
			return errors.TraceNew("invalid LightProxyPassthroughAddress")
		}
	}

	_, err = config.getLightProxyDialAuthorizationPublicKey()
	if err != nil {
		return errors.Trace(err)
	}
	trustedProxyAuthorization, err :=
		config.getLightProxyTrustedProxyAuthorization()
	if err != nil {
		return errors.Trace(err)
	}
	if len(trustedProxyAuthorization) > 0 && config.ProxySessionPrivateKey == "" {
		return errors.TraceNew(
			"LightProxyTrustedProxyAuthorization requires ProxySessionPrivateKey")
	}

	return nil
}

func (config *Config) getLightProxyDialAuthorizationPublicKey() (
	ed25519.PublicKey, error) {

	publicKey, err := base64.StdEncoding.DecodeString(
		config.LightProxyDialAuthorizationPublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.TraceNew("invalid LightProxyDialAuthorizationPublicKey")
	}
	return ed25519.PublicKey(publicKey), nil
}

// The authorization is not validated against the proxy key or its validity
// period. An invalid or expired authorization is presented to the server,
// which fails the tunnel, and irregular tunnel events may be monitored for
// this case.
func (config *Config) getLightProxyTrustedProxyAuthorization() ([]byte, error) {
	if config.LightProxyTrustedProxyAuthorization == "" {
		return nil, nil
	}

	authorization, err := base64.StdEncoding.DecodeString(
		config.LightProxyTrustedProxyAuthorization)
	if err != nil || len(authorization) == 0 ||
		len(authorization) > light.TunnelTrustedProxyAuthorizationMaxSize {

		return nil, errors.TraceNew("invalid LightProxyTrustedProxyAuthorization")
	}
	return authorization, nil
}

// GetParameters returns the current parameters.Parameters.
func (config *Config) GetParameters() *parameters.Parameters {
	config.paramsMutex.Lock()
	defer config.paramsMutex.Unlock()

	return config.params
}

// SetParameters resets the parameters.Parameters to the default values,
// applies any config file values, and then applies the input parameters (from
// tactics, etc.)
//
// Set skipOnError to false when initially applying only config values, as
// this will validate the values and should fail. Set skipOnError to true when
// applying tactics to ignore invalid or unknown parameter values from tactics.
//
// In the case of applying tactics, do not call Config.parameters.Set
// directly as this will not first apply config values.
//
// If there is an error, the existing Config.parameters are left
// entirely unmodified.
func (config *Config) SetParameters(
	tag string, skipOnError bool, applyParameters map[string]interface{}) error {
	setParameters := []map[string]interface{}{config.makeConfigParameters()}
	if applyParameters != nil {
		setParameters = append(setParameters, applyParameters)
	}

	// Don't hold the lock on config.paramsMutex when signalling
	// GetTacticsAppliedReceivers, or else GetParameters will deadlock.
	// Releasing the lock early here also ensures we don't hold the lock when
	// posting notices.

	config.paramsMutex.Lock()
	tagUnchanged := tag != "" && tag == config.params.Get().Tag()
	validationFlags := 0
	if skipOnError {
		validationFlags |= parameters.ValidationSkipOnError
	}
	counts, err := config.params.Set(tag, validationFlags, setParameters...)
	if err != nil {
		config.paramsMutex.Unlock()
		return errors.Trace(err)
	}
	p := config.params.Get()
	config.paramsMutex.Unlock()

	// Skip emitting notices and invoking GetTacticsAppliedReceivers when the
	// tactics tag is unchanged. The notices are redundant, and the receivers
	// will unnecessarily reset components such as in-proxy broker clients.
	//
	// At this time, the GetTactics call in launchEstablishing can result in
	// redundant SetParameters calls with an unchanged tag.
	//
	// As a fail safe, and since there should not be any unwanted side
	// effects, the above params.Set is still executed even for unchanged tags.

	if tagUnchanged {
		return nil
	}

	NoticeInfo("applied %v parameters with tag '%s'", counts, tag)

	// Emit certain individual parameter values for quick reference in diagnostics.
	NoticeInfo(
		"NetworkLatencyMultiplier Min/Max/Lambda: %f/%f/%f",
		p.Float(parameters.NetworkLatencyMultiplierMin),
		p.Float(parameters.NetworkLatencyMultiplierMax),
		p.Float(parameters.NetworkLatencyMultiplierLambda))

	// Application Parameters are feature flags/config info, delivered as Client
	// Parameters via tactics/etc., to be communicated to the outer application.
	// Emit these now, as notices.
	//
	// Only emit when tactics are received (applyParameters != nil), to avoid
	// triggering the outer application with empty Application Parameters via
	// the SetParameters call from Commit.
	if applyParameters != nil {
		NoticeApplicationParameters(p.KeyValues(parameters.ApplicationParameters))
	}

	// Signal all registered TacticsAppliedReceivers that new tactics have
	// been applied. Each receiver is responsible for checking if its
	// individual tactics parameters have actually changed.
	for _, receiver := range config.GetTacticsAppliedReceivers() {
		err := receiver.TacticsApplied()
		if err != nil {
			NoticeError("TacticsApplied failed: %v", errors.Trace(err))
			// Log and continue running.
		}
	}

	return nil
}

// SetResolver sets the current resolver.
func (config *Config) SetResolver(resolver *resolver.Resolver) {
	config.resolverMutex.Lock()
	defer config.resolverMutex.Unlock()
	config.resolver = resolver
}

// GetResolver returns the current resolver. May return nil.
func (config *Config) GetResolver() *resolver.Resolver {
	config.resolverMutex.Lock()
	defer config.resolverMutex.Unlock()
	return config.resolver
}

// SetSplitResolver sets the current split-interface resolver, used in
// split-interface mode for downstream/ICE-facing DNS resolves.
func (config *Config) SetSplitResolver(resolver *resolver.Resolver) {
	config.resolverMutex.Lock()
	defer config.resolverMutex.Unlock()
	config.splitResolver = resolver
}

// GetSplitResolver returns the resolver bound to the split (downstream /
// ICE-facing) interface in split-interface mode. Outside split mode (or
// when no split resolver has been set) it falls back to GetResolver, so
// callers can use GetSplitResolver unconditionally for any
// split-side-relevant resolve.
func (config *Config) GetSplitResolver() *resolver.Resolver {
	config.resolverMutex.Lock()
	defer config.resolverMutex.Unlock()
	if config.splitResolver != nil {
		return config.splitResolver
	}
	return config.resolver
}

// SetTacticsAppliedReceivers registers the list of TacticsAppliedReceivers.
func (config *Config) SetTacticsAppliedReceivers(receivers []TacticsAppliedReceiver) {
	config.tacticsAppliedReceiversMutex.Lock()
	defer config.tacticsAppliedReceiversMutex.Unlock()
	config.tacticsAppliedReceivers = receivers
}

// GetTacticsAppliedReceivers gets the list of registered
// TacticsAppliedReceivers.
func (config *Config) GetTacticsAppliedReceivers() []TacticsAppliedReceiver {
	config.tacticsAppliedReceiversMutex.Lock()
	defer config.tacticsAppliedReceiversMutex.Unlock()
	return config.tacticsAppliedReceivers
}

// SetDynamicConfig sets the current client sponsor ID and authorizations.
// Invalid values for sponsor ID are ignored. The caller must not modify the
// input authorizations slice.
func (config *Config) SetDynamicConfig(sponsorID string, authorizations []string) {
	config.dynamicConfigMutex.Lock()
	defer config.dynamicConfigMutex.Unlock()
	if sponsorID != "" {
		config.sponsorID = sponsorID
	}
	config.authorizations = authorizations
}

// GetSponsorID returns the current client sponsor ID.
func (config *Config) GetSponsorID() string {
	config.dynamicConfigMutex.Lock()
	defer config.dynamicConfigMutex.Unlock()
	return config.sponsorID
}

// IsSplitTunnelEnabled indicates if split tunnel mode is enabled, either for
// the client's own country, a specified list of countries, or both.
func (config *Config) IsSplitTunnelEnabled() bool {
	return config.SplitTunnelOwnRegion || len(config.SplitTunnelRegions) > 0
}

// GetAuthorizations returns the current client authorizations.
// The caller must not modify the returned slice.
func (config *Config) GetAuthorizations() []string {
	config.dynamicConfigMutex.Lock()
	defer config.dynamicConfigMutex.Unlock()
	return config.authorizations
}

// GetPsiphonDataDirectory returns the directory under which all persistent
// files should be stored. This directory is created under
// config.DataRootDirectory. The motivation for an additional directory is that
// config.DataRootDirectory defaults to the current working directory, which may
// include non-tunnel-core files that should be excluded from directory-spanning
// operations (e.g. excluding all tunnel-core files from backup).
func (config *Config) GetPsiphonDataDirectory() string {
	return filepath.Join(config.DataRootDirectory, PsiphonDataDirectoryName)
}

// GetHomePageFilename the path where the homepage notices file will be created.
func (config *Config) GetHomePageFilename() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), HomepageFilename)
}

// GetNoticesFilename returns the path where the notices file will be created.
// When the file is rotated it will be moved to config.GetOldNoticesFilename().
func (config *Config) GetNoticesFilename() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), NoticesFilename)
}

// GetOldNoticesFilename returns the path where the rotated notices file will be
// created.
func (config *Config) GetOldNoticesFilename() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), OldNoticesFilename)
}

// GetDataStoreDirectory returns the directory in which the persistent database
// will be stored. Created in Config.Commit(). The persistent database contains
// information such as server entries.
func (config *Config) GetDataStoreDirectory() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), "datastore")
}

// GetObfuscatedServerListDownloadDirectory returns the directory in which
// obfuscated remote server list downloads will be stored. Created in
// Config.Commit().
func (config *Config) GetObfuscatedServerListDownloadDirectory() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), "osl")
}

// GetRemoteServerListDownloadFilename returns the filename where the remote
// server list download will be stored. Data is stored in co-located files
// (RemoteServerListDownloadFilename.part*) to allow for resumable downloading.
func (config *Config) GetRemoteServerListDownloadFilename() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), "remote_server_list")
}

// GetUpgradeDownloadFilename specifies the filename where upgrade downloads
// will be stored. This filename is valid when UpgradeDownloadURLs
// (or UpgradeDownloadUrl) is specified. Data is stored in co-located files
// (UpgradeDownloadFilename.part*) to allow for resumable downloading.
func (config *Config) GetUpgradeDownloadFilename() string {
	return filepath.Join(config.GetPsiphonDataDirectory(), UpgradeDownloadFilename)
}

// TunnelDialsUseUpstreamProxy indicates if tunnel establishment uses an
// upstream proxy.
func (config *Config) TunnelDialsUseUpstreamProxy() bool {
	return config.UpstreamProxyURL != ""
}

// GetNetworkID returns the current network ID. When NetworkIDGetter
// is set, this calls into the host application; otherwise, a default
// value is returned.
func (config *Config) GetNetworkID() string {
	return config.networkIDGetter.GetNetworkID()
}

func (config *Config) SetSignalComponentFailure(signalComponentFailure func()) {
	config.signalComponentFailure.Store(signalComponentFailure)
}

// IsInproxyClientPersonalPairingMode indicates that the client uses in-proxy
// personal pairing.
func (config *Config) IsInproxyClientPersonalPairingMode() bool {
	return len(config.InproxyClientPersonalCompartmentID) > 0
}

// IsPersonalPairingMode indicates that the client uses Light or in-proxy
// personal pairing.
func (config *Config) IsPersonalPairingMode() bool {
	return config.EnablePersonalLightProxyTunnels ||
		config.IsInproxyClientPersonalPairingMode()
}

// IsInproxyProxyPersonalPairingMode indicates that the proxy is in in-proxy
// personal pairing mode, where connections are made only with in-proxy
// clients with the corresponding personal compartment ID.
func (config *Config) IsInproxyProxyPersonalPairingMode() bool {
	return len(config.ProxyPersonalCompartmentID) > 0
}

// OnInproxyMustUpgrade handles a broker's MustUpgrade response. When either
// proxy type is enabled, or the client uses in-proxy personal pairing, it
// emits InproxyMustUpgrade once and initiates controller shutdown. Shutdown
// stops both hosted proxy types: this compatibility signal also applies to
// Light, regardless of which broker request received it.
//
// MustUpgrade is a fallback measure for apps that are too old to keep
// proxying. A Controller with either proxy type enabled shuts down entirely,
// including its own tunnels, and EnableRunningLightProxy alone causes
// shutdown whether or not the Light proxy has been started.
//
// Limitation: a Light-only host making no broker requests cannot receive
// MustUpgrade. Light has no broker exchange of its own.
//
// Other clients stop selecting in-proxy tunnel protocols without emitting
// InproxyMustUpgrade. An initial limit phase already in progress may still
// select in-proxy when no alternative remains for a candidate, bounded by
// its candidate count; see protocolSelectionConstraints.selectProtocol.
// A hard limit allowing only in-proxy instead causes shutdown without
// the notice.
func (config *Config) OnInproxyMustUpgrade() {
	first := atomic.CompareAndSwapInt32(&config.inproxyMustUpgrade, 0, 1)

	if config.InproxyEnableProxy ||
		config.EnableRunningLightProxy ||
		config.IsInproxyClientPersonalPairingMode() {
		if first {
			NoticeInproxyMustUpgrade()
		}
		config.signalComponentFailure.Load().(func())()
		return
	}

	if first {
		NoticeWarning("in-proxy must upgrade: in-proxy tunnel protocols disabled")
	}
}

// isInproxyMustUpgrade indicates whether an in-proxy broker has returned the
// MustUpgrade response.
func (config *Config) isInproxyMustUpgrade() bool {
	return atomic.LoadInt32(&config.inproxyMustUpgrade) == 1
}

func (config *Config) SetServerEntryIterationMetricsUpdater(
	updater func(movedToFront int)) {
	config.serverEntryIterationMetricsUpdater.Store(updater)
}

func (config *Config) GetServerEntryIterationMetricsUpdater() func(movedToFront int) {
	updater := config.serverEntryIterationMetricsUpdater.Load()
	if updater != nil {
		return updater.(func(int))
	}
	return nil
}

func (config *Config) SetLightFallbackProxyClient(
	client *light.Client,
	dialParams *lightFallbackDialParameters,
	tunnelInactiveThreshold time.Duration,
	dialTimeout time.Duration,
	limitDestinationAddresses *common.StringLookup) {

	config.lightFallbackProxyClient.Store(client)
	config.lightFallbackDialParams.Store(dialParams)
	config.lightFallbackTunnelInactiveThreshold.Store(int64(tunnelInactiveThreshold))
	config.lightFallbackDialTimeout.Store(int64(dialTimeout))
	// Caller must not pass nil or else atomic.Value.Store will panic.
	config.lightFallbackLimitDestinationAddresses.Store(limitDestinationAddresses)
}

func (config *Config) ClearLightFallbackProxyClient() {
	config.lightFallbackProxyClient.Store(nil)
	config.lightFallbackDialParams.Store(&lightFallbackDialParameters{})
	config.lightFallbackTunnelInactiveThreshold.Store(0)
	config.lightFallbackDialTimeout.Store(0)
	limitDestinationAddresses := common.NewStringLookup(nil)
	config.lightFallbackLimitDestinationAddresses.Store(&limitDestinationAddresses)
}

func (config *Config) GetLightFallbackProxyClient() *light.Client {
	return config.lightFallbackProxyClient.Load()
}

func (config *Config) GetLightFallbackDialParameters() *lightFallbackDialParameters {
	dialParams, _ := config.lightFallbackDialParams.Load().(*lightFallbackDialParameters)
	if dialParams == nil {
		return &lightFallbackDialParameters{}
	}
	return dialParams
}

func (config *Config) SetLightFallbackDialParameters(dialParams *lightFallbackDialParameters) {
	config.lightFallbackDialParams.Store(dialParams)
}

func (config *Config) GetLightFallbackTunnelInactiveThreshold() time.Duration {
	return time.Duration(config.lightFallbackTunnelInactiveThreshold.Load())
}

func (config *Config) GetLightFallbackDialTimeout() time.Duration {
	return time.Duration(config.lightFallbackDialTimeout.Load())
}

func (config *Config) GetLightFallbackLimitDestinationAddresses() *common.StringLookup {
	limitDestinationAddresses, _ :=
		config.lightFallbackLimitDestinationAddresses.Load().(*common.StringLookup)
	return limitDestinationAddresses
}

func (config *Config) makeConfigParameters() map[string]interface{} {
	// Build set of config values to apply to parameters.
	//
	// Note: names of some config fields such as
	// StaggerConnectionWorkersMilliseconds and LimitMeekBufferSizes have
	// changed in the parameters. The existing config fields are retained for
	// backwards compatibility.

	applyParameters := make(map[string]interface{})

	// To support platform clients that configure NetworkLatencyMultiplier, set
	// the NetworkLatencyMultiplierMin/NetworkLatencyMultiplierMax range to the
	// specified value. Also set the older NetworkLatencyMultiplier tactic, since
	// that will be used in the case of replaying with dial parameters persisted
	// by an older client version.
	if config.NetworkLatencyMultiplier > 0.0 {
		applyParameters[parameters.NetworkLatencyMultiplier] = config.NetworkLatencyMultiplier
		applyParameters[parameters.NetworkLatencyMultiplierMin] = config.NetworkLatencyMultiplier
		applyParameters[parameters.NetworkLatencyMultiplierMax] = config.NetworkLatencyMultiplier
	}

	if config.NetworkLatencyMultiplierMin > 0.0 {
		applyParameters[parameters.NetworkLatencyMultiplierMin] = config.NetworkLatencyMultiplierMin
	}

	if config.NetworkLatencyMultiplierMax > 0.0 {
		applyParameters[parameters.NetworkLatencyMultiplierMax] = config.NetworkLatencyMultiplierMax
	}

	if config.NetworkLatencyMultiplierLambda > 0.0 {
		applyParameters[parameters.NetworkLatencyMultiplierLambda] = config.NetworkLatencyMultiplierLambda
	}

	if len(config.LimitTunnelProtocols) > 0 {
		applyParameters[parameters.LimitTunnelProtocols] = protocol.TunnelProtocols(config.LimitTunnelProtocols)
	}

	if len(config.InitialLimitTunnelProtocols) > 0 && config.InitialLimitTunnelProtocolsCandidateCount > 0 {
		applyParameters[parameters.InitialLimitTunnelProtocols] = protocol.TunnelProtocols(config.InitialLimitTunnelProtocols)
		applyParameters[parameters.InitialLimitTunnelProtocolsCandidateCount] = config.InitialLimitTunnelProtocolsCandidateCount
	}

	if len(config.LimitTLSProfiles) > 0 {
		applyParameters[parameters.LimitTLSProfiles] = protocol.TLSProfiles(config.LimitTLSProfiles)
	}

	if len(config.LimitQUICVersions) > 0 {
		applyParameters[parameters.LimitQUICVersions] = protocol.QUICVersions(config.LimitQUICVersions)
	}

	if config.EstablishTunnelTimeoutSeconds != nil {
		applyParameters[parameters.EstablishTunnelTimeout] = fmt.Sprintf("%ds", *config.EstablishTunnelTimeoutSeconds)
	}

	if config.EstablishTunnelServerAffinityGracePeriodMilliseconds != nil {
		applyParameters[parameters.EstablishTunnelServerAffinityGracePeriod] = fmt.Sprintf("%dms", *config.EstablishTunnelServerAffinityGracePeriodMilliseconds)
	}

	if config.EstablishTunnelPausePeriodSeconds != nil {
		applyParameters[parameters.EstablishTunnelPausePeriod] = fmt.Sprintf("%ds", *config.EstablishTunnelPausePeriodSeconds)
	}

	if config.ConnectionWorkerPoolSize != 0 {
		applyParameters[parameters.ConnectionWorkerPoolSize] = config.ConnectionWorkerPoolSize
	}

	if config.PersonalPairingConnectionWorkerPoolSize != 0 {
		applyParameters[parameters.PersonalPairingConnectionWorkerPoolSize] = config.PersonalPairingConnectionWorkerPoolSize
	} else if config.InproxyPersonalPairingConnectionWorkerPoolSize != 0 {
		applyParameters[parameters.PersonalPairingConnectionWorkerPoolSize] = config.InproxyPersonalPairingConnectionWorkerPoolSize
	}

	if config.TunnelPoolSize != 0 {
		applyParameters[parameters.TunnelPoolSize] = config.TunnelPoolSize
	}

	if config.StaggerConnectionWorkersMilliseconds > 0 {
		applyParameters[parameters.StaggerConnectionWorkersPeriod] = fmt.Sprintf("%dms", config.StaggerConnectionWorkersMilliseconds)
	}

	if config.LimitIntensiveConnectionWorkers > 0 {
		applyParameters[parameters.LimitIntensiveConnectionWorkers] = config.LimitIntensiveConnectionWorkers
	}

	applyParameters[parameters.MeekLimitBufferSizes] = config.LimitMeekBufferSizes

	if config.EstablishTunnelTimeoutSeconds != nil {
		applyParameters[parameters.EstablishTunnelTimeout] = fmt.Sprintf("%ds", *config.EstablishTunnelTimeoutSeconds)
	}

	if config.FetchRemoteServerListRetryPeriodMilliseconds != nil {
		applyParameters[parameters.FetchRemoteServerListRetryPeriod] = fmt.Sprintf("%dms", *config.FetchRemoteServerListRetryPeriodMilliseconds)
	}

	if config.FetchUpgradeRetryPeriodMilliseconds != nil {
		applyParameters[parameters.FetchUpgradeRetryPeriod] = fmt.Sprintf("%dms", *config.FetchUpgradeRetryPeriodMilliseconds)
	}

	if !config.DisableRemoteServerListFetcher {

		if config.RemoteServerListURLs != nil {
			applyParameters[parameters.RemoteServerListSignaturePublicKey] = config.RemoteServerListSignaturePublicKey
			applyParameters[parameters.RemoteServerListURLs] = config.RemoteServerListURLs
		}

		if config.ObfuscatedServerListRootURLs != nil {
			applyParameters[parameters.RemoteServerListSignaturePublicKey] = config.RemoteServerListSignaturePublicKey
			applyParameters[parameters.ObfuscatedServerListRootURLs] = config.ObfuscatedServerListRootURLs
		}

	}

	if config.EnableUpgradeDownload {
		applyParameters[parameters.UpgradeDownloadURLs] = config.UpgradeDownloadURLs
		applyParameters[parameters.UpgradeDownloadClientVersionHeader] = config.UpgradeDownloadClientVersionHeader
	}

	if config.EnableFeedbackUpload {
		applyParameters[parameters.FeedbackUploadURLs] = config.FeedbackUploadURLs
		applyParameters[parameters.FeedbackEncryptionPublicKey] = config.FeedbackEncryptionPublicKey
	}

	if config.RateLimits != nil {
		applyParameters[parameters.TunnelRateLimits] = *config.RateLimits
	}

	if config.TransformHostNameProbability != nil {
		applyParameters[parameters.TransformHostNameProbability] = *config.TransformHostNameProbability
	}

	if config.PickUserAgentProbability != nil {
		applyParameters[parameters.PickUserAgentProbability] = *config.PickUserAgentProbability
	}

	if config.FragmentorProbability != nil {
		applyParameters[parameters.FragmentorProbability] = *config.FragmentorProbability
	}

	if len(config.FragmentorLimitProtocols) > 0 {
		applyParameters[parameters.FragmentorLimitProtocols] = protocol.TunnelProtocols(config.FragmentorLimitProtocols)
	}

	if config.FragmentorMinTotalBytes != nil {
		applyParameters[parameters.FragmentorMinTotalBytes] = *config.FragmentorMinTotalBytes
	}

	if config.FragmentorMaxTotalBytes != nil {
		applyParameters[parameters.FragmentorMaxTotalBytes] = *config.FragmentorMaxTotalBytes
	}

	if config.FragmentorMinWriteBytes != nil {
		applyParameters[parameters.FragmentorMinWriteBytes] = *config.FragmentorMinWriteBytes
	}

	if config.FragmentorMaxWriteBytes != nil {
		applyParameters[parameters.FragmentorMaxWriteBytes] = *config.FragmentorMaxWriteBytes
	}

	if config.FragmentorMinDelayMicroseconds != nil {
		applyParameters[parameters.FragmentorMinDelay] = fmt.Sprintf("%dus", *config.FragmentorMinDelayMicroseconds)
	}

	if config.FragmentorMaxDelayMicroseconds != nil {
		applyParameters[parameters.FragmentorMaxDelay] = fmt.Sprintf("%dus", *config.FragmentorMaxDelayMicroseconds)
	}

	if config.MeekTrafficShapingProbability != nil {
		applyParameters[parameters.MeekTrafficShapingProbability] = *config.MeekTrafficShapingProbability
	}

	if len(config.MeekTrafficShapingLimitProtocols) > 0 {
		applyParameters[parameters.MeekTrafficShapingLimitProtocols] = protocol.TunnelProtocols(config.MeekTrafficShapingLimitProtocols)
	}

	if config.MeekMinTLSPadding != nil {
		applyParameters[parameters.MeekMinTLSPadding] = *config.MeekMinTLSPadding
	}

	if config.MeekMaxTLSPadding != nil {
		applyParameters[parameters.MeekMaxTLSPadding] = *config.MeekMaxTLSPadding
	}

	if config.MeekMinLimitRequestPayloadLength != nil {
		applyParameters[parameters.MeekMinLimitRequestPayloadLength] = *config.MeekMinLimitRequestPayloadLength
	}

	if config.MeekMaxLimitRequestPayloadLength != nil {
		applyParameters[parameters.MeekMaxLimitRequestPayloadLength] = *config.MeekMaxLimitRequestPayloadLength
	}

	if config.MeekRedialTLSProbability != nil {
		applyParameters[parameters.MeekRedialTLSProbability] = *config.MeekRedialTLSProbability
	}

	if config.MeekAlternateCookieNameProbability != nil {
		applyParameters[parameters.MeekAlternateCookieNameProbability] = *config.MeekAlternateCookieNameProbability
	}

	if config.MeekAlternateContentTypeProbability != nil {
		applyParameters[parameters.MeekAlternateContentTypeProbability] = *config.MeekAlternateContentTypeProbability
	}

	if config.MeekPayloadPaddingProbability != nil {
		applyParameters[parameters.MeekPayloadPaddingProbability] = *config.MeekPayloadPaddingProbability
	}

	if config.MeekPayloadPaddingMinSize != nil {
		applyParameters[parameters.MeekPayloadPaddingClientMinSize] = *config.MeekPayloadPaddingMinSize
	}

	if config.MeekPayloadPaddingMaxSize != nil {
		applyParameters[parameters.MeekPayloadPaddingClientMaxSize] = *config.MeekPayloadPaddingMaxSize
	}

	if config.MeekPayloadPaddingOmitProbability != nil {
		applyParameters[parameters.MeekPayloadPaddingClientOmitProbability] = *config.MeekPayloadPaddingOmitProbability
	}

	if config.ObfuscatedSSHMinPadding != nil {
		applyParameters[parameters.ObfuscatedSSHMinPadding] = *config.ObfuscatedSSHMinPadding
	}

	if config.ObfuscatedSSHMaxPadding != nil {
		applyParameters[parameters.ObfuscatedSSHMaxPadding] = *config.ObfuscatedSSHMaxPadding
	}

	if len(config.InitialLivenessTest) > 0 {
		applyParameters[parameters.InitialLivenessTest] = config.InitialLivenessTest
	}

	if len(config.LivenessTest) > 0 {
		applyParameters[parameters.LivenessTest] = config.LivenessTest
	}

	if config.LivenessTestMinUpstreamBytes != nil {
		applyParameters[parameters.LivenessTestMinUpstreamBytes] = *config.LivenessTestMinUpstreamBytes
	}

	if config.LivenessTestMaxUpstreamBytes != nil {
		applyParameters[parameters.LivenessTestMaxUpstreamBytes] = *config.LivenessTestMaxUpstreamBytes
	}

	if config.LivenessTestMinDownstreamBytes != nil {
		applyParameters[parameters.LivenessTestMinDownstreamBytes] = *config.LivenessTestMinDownstreamBytes
	}

	if config.LivenessTestMaxDownstreamBytes != nil {
		applyParameters[parameters.LivenessTestMaxDownstreamBytes] = *config.LivenessTestMaxDownstreamBytes
	}

	if config.SSHKeepAliveSpeedTestSampleProbability != nil {
		applyParameters[parameters.SSHKeepAliveSpeedTestSampleProbability] = *config.SSHKeepAliveSpeedTestSampleProbability
	}

	if config.SSHKeepAlivePaddingMinBytes != nil {
		applyParameters[parameters.SSHKeepAlivePaddingMinBytes] = *config.SSHKeepAlivePaddingMinBytes
	}

	if config.SSHKeepAlivePaddingMaxBytes != nil {
		applyParameters[parameters.SSHKeepAlivePaddingMaxBytes] = *config.SSHKeepAlivePaddingMaxBytes
	}

	if config.SSHKeepAlivePeriodMinMilliseconds != nil {
		applyParameters[parameters.SSHKeepAlivePeriodMin] = fmt.Sprintf("%dms", *config.SSHKeepAlivePeriodMinMilliseconds)
	}

	if config.SSHKeepAlivePeriodMaxMilliseconds != nil {
		applyParameters[parameters.SSHKeepAlivePeriodMax] = fmt.Sprintf("%dms", *config.SSHKeepAlivePeriodMaxMilliseconds)
	}

	if config.SSHKeepAlivePeriodicTimeoutMilliseconds != nil {
		applyParameters[parameters.SSHKeepAlivePeriodicTimeout] = fmt.Sprintf("%dms", *config.SSHKeepAlivePeriodicTimeoutMilliseconds)
	}

	if config.SSHKeepAlivePeriodicInactivePeriodMilliseconds != nil {
		applyParameters[parameters.SSHKeepAlivePeriodicInactivePeriod] = fmt.Sprintf("%dms", *config.SSHKeepAlivePeriodicInactivePeriodMilliseconds)
	}

	if config.SSHKeepAliveProbeTimeoutMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveProbeTimeout] = fmt.Sprintf("%dms", *config.SSHKeepAliveProbeTimeoutMilliseconds)
	}

	if config.SSHKeepAliveProbeInactivePeriodMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveProbeInactivePeriod] = fmt.Sprintf("%dms", *config.SSHKeepAliveProbeInactivePeriodMilliseconds)
	}

	if config.SSHKeepAliveNetworkConnectivityPollingPeriodMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveNetworkConnectivityPollingPeriod] = fmt.Sprintf("%dms", *config.SSHKeepAliveNetworkConnectivityPollingPeriodMilliseconds)
	}

	if config.SSHKeepAliveResetOnFailureProbability != nil {
		applyParameters[parameters.SSHKeepAliveResetOnFailureProbability] = *config.SSHKeepAliveResetOnFailureProbability
	}

	if config.SSHKeepAliveResumeProbeTimeoutMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveResumeProbeTimeout] = fmt.Sprintf("%dms", *config.SSHKeepAliveResumeProbeTimeoutMilliseconds)
	}

	if config.SSHKeepAliveResumeProbeInactivePeriodMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveResumeProbeInactivePeriod] = fmt.Sprintf("%dms", *config.SSHKeepAliveResumeProbeInactivePeriodMilliseconds)
	}

	if config.SSHKeepAliveResumeReconnectInactivePeriodMilliseconds != nil {
		applyParameters[parameters.SSHKeepAliveResumeReconnectInactivePeriod] = fmt.Sprintf("%dms", *config.SSHKeepAliveResumeReconnectInactivePeriodMilliseconds)
	}

	if config.ReplayCandidateCount != nil {
		applyParameters[parameters.ReplayCandidateCount] = *config.ReplayCandidateCount
	}

	if config.ReplayDialParametersTTLSeconds != nil {
		applyParameters[parameters.ReplayDialParametersTTL] = fmt.Sprintf("%ds", *config.ReplayDialParametersTTLSeconds)
	}

	if config.ReplayTargetUpstreamBytes != nil {
		applyParameters[parameters.ReplayTargetUpstreamBytes] = *config.ReplayTargetUpstreamBytes
	}

	if config.ReplayTargetDownstreamBytes != nil {
		applyParameters[parameters.ReplayTargetDownstreamBytes] = *config.ReplayTargetDownstreamBytes
	}

	if config.ReplayTargetTunnelDurationSeconds != nil {
		applyParameters[parameters.ReplayTargetTunnelDuration] = fmt.Sprintf("%ds", *config.ReplayTargetTunnelDurationSeconds)
	}

	if config.ReplayLaterRoundMoveToFrontProbability != nil {
		applyParameters[parameters.ReplayLaterRoundMoveToFrontProbability] = *config.ReplayLaterRoundMoveToFrontProbability
	}

	if config.ReplayRetainFailedProbability != nil {
		applyParameters[parameters.ReplayRetainFailedProbability] = *config.ReplayRetainFailedProbability
	}

	if config.ReplayIgnoreChangedConfigStateProbability != nil {
		applyParameters[parameters.ReplayIgnoreChangedConfigStateProbability] = *config.ReplayIgnoreChangedConfigStateProbability
	}

	if config.UseOnlyCustomTLSProfiles != nil {
		applyParameters[parameters.UseOnlyCustomTLSProfiles] = *config.UseOnlyCustomTLSProfiles
	}

	if len(config.CustomTLSProfiles) > 0 {
		applyParameters[parameters.CustomTLSProfiles] = config.CustomTLSProfiles
	}

	if config.SelectRandomizedTLSProfileProbability != nil {
		applyParameters[parameters.SelectRandomizedTLSProfileProbability] = *config.SelectRandomizedTLSProfileProbability
	}

	if config.NoDefaultTLSSessionIDProbability != nil {
		applyParameters[parameters.NoDefaultTLSSessionIDProbability] = *config.NoDefaultTLSSessionIDProbability
	}

	if len(config.DisableFrontingProviderTLSProfiles) > 0 {
		applyParameters[parameters.DisableFrontingProviderTLSProfiles] = config.DisableFrontingProviderTLSProfiles
	}

	if config.ClientBurstUpstreamTargetBytes != nil {
		applyParameters[parameters.ClientBurstUpstreamTargetBytes] = *config.ClientBurstUpstreamTargetBytes
	}

	if config.ClientBurstUpstreamDeadlineMilliseconds != nil {
		applyParameters[parameters.ClientBurstUpstreamDeadline] = fmt.Sprintf("%dms", *config.ClientBurstUpstreamDeadlineMilliseconds)
	}

	if config.ClientBurstDownstreamTargetBytes != nil {
		applyParameters[parameters.ClientBurstDownstreamTargetBytes] = *config.ClientBurstDownstreamTargetBytes
	}

	if config.ClientBurstDownstreamDeadlineMilliseconds != nil {
		applyParameters[parameters.ClientBurstDownstreamDeadline] = fmt.Sprintf("%dms", *config.ClientBurstDownstreamDeadlineMilliseconds)
	}

	if config.CustomHostNameRegexes != nil {
		applyParameters[parameters.CustomHostNameRegexes] = parameters.RegexStrings(config.CustomHostNameRegexes)
	}

	if config.CustomHostNameProbability != nil {
		applyParameters[parameters.CustomHostNameProbability] = *config.CustomHostNameProbability
	}

	if config.CustomHostNameLimitProtocols != nil {
		applyParameters[parameters.CustomHostNameLimitProtocols] = protocol.TunnelProtocols(config.CustomHostNameLimitProtocols)
	}

	if config.ConjureCachedRegistrationTTLSeconds != nil {
		applyParameters[parameters.ConjureCachedRegistrationTTL] = fmt.Sprintf("%ds", *config.ConjureCachedRegistrationTTLSeconds)
	}

	if config.ConjureAPIRegistrarBidirectionalURL != "" {
		applyParameters[parameters.ConjureAPIRegistrarBidirectionalURL] = config.ConjureAPIRegistrarBidirectionalURL
	}

	if len(config.ConjureAPIRegistrarFrontingSpecs) > 0 {
		applyParameters[parameters.ConjureAPIRegistrarFrontingSpecs] = config.ConjureAPIRegistrarFrontingSpecs
	}

	if config.ConjureAPIRegistrarMinDelayMilliseconds != nil {
		applyParameters[parameters.ConjureAPIRegistrarMinDelay] = fmt.Sprintf("%dms", *config.ConjureAPIRegistrarMinDelayMilliseconds)
	}

	if config.ConjureAPIRegistrarMaxDelayMilliseconds != nil {
		applyParameters[parameters.ConjureAPIRegistrarMaxDelay] = fmt.Sprintf("%dms", *config.ConjureAPIRegistrarMaxDelayMilliseconds)
	}

	if config.ConjureDecoyRegistrarProbability != nil {
		applyParameters[parameters.ConjureDecoyRegistrarProbability] = *config.ConjureDecoyRegistrarProbability
	}

	if config.ConjureDecoyRegistrarWidth != nil {
		applyParameters[parameters.ConjureDecoyRegistrarWidth] = *config.ConjureDecoyRegistrarWidth
	}

	if config.ConjureDecoyRegistrarMinDelayMilliseconds != nil {
		applyParameters[parameters.ConjureDecoyRegistrarMinDelay] = fmt.Sprintf("%dms", *config.ConjureDecoyRegistrarMinDelayMilliseconds)
	}

	if config.ConjureDecoyRegistrarMaxDelayMilliseconds != nil {
		applyParameters[parameters.ConjureDecoyRegistrarMaxDelay] = fmt.Sprintf("%dms", *config.ConjureDecoyRegistrarMaxDelayMilliseconds)
	}

	if config.ConjureEnableIPv6Dials != nil {
		applyParameters[parameters.ConjureEnableIPv6Dials] = *config.ConjureEnableIPv6Dials
	}

	if config.ConjureEnablePortRandomization != nil {
		applyParameters[parameters.ConjureEnablePortRandomization] = *config.ConjureEnablePortRandomization
	}

	if config.ConjureEnableRegistrationOverrides != nil {
		applyParameters[parameters.ConjureEnableRegistrationOverrides] = *config.ConjureEnableRegistrationOverrides
	}

	if config.ConjureLimitTransports != nil {
		applyParameters[parameters.ConjureLimitTransports] = config.ConjureLimitTransports
	}

	if config.ConjureSTUNServerAddresses != nil {
		applyParameters[parameters.ConjureSTUNServerAddresses] = config.ConjureSTUNServerAddresses
	}

	if config.ConjureDTLSEmptyInitialPacketProbability != nil {
		applyParameters[parameters.ConjureDTLSEmptyInitialPacketProbability] = *config.ConjureDTLSEmptyInitialPacketProbability
	}

	if config.HoldOffTunnelProtocolMinDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffTunnelProtocolMinDuration] = fmt.Sprintf("%dms", *config.HoldOffTunnelProtocolMinDurationMilliseconds)
	}

	if config.HoldOffTunnelProtocolMaxDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffTunnelProtocolMaxDuration] = fmt.Sprintf("%dms", *config.HoldOffTunnelProtocolMaxDurationMilliseconds)
	}

	if len(config.HoldOffTunnelProtocolNames) > 0 {
		applyParameters[parameters.HoldOffTunnelProtocolNames] = protocol.TunnelProtocols(config.HoldOffTunnelProtocolNames)
	}

	if config.HoldOffTunnelProtocolProbability != nil {
		applyParameters[parameters.HoldOffTunnelProtocolProbability] = *config.HoldOffTunnelProtocolProbability
	}

	if config.HoldOffFrontingTunnelMinDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffFrontingTunnelMinDuration] = fmt.Sprintf("%dms", *config.HoldOffFrontingTunnelMinDurationMilliseconds)
	}

	if config.HoldOffFrontingTunnelMaxDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffFrontingTunnelMaxDuration] = fmt.Sprintf("%dms", *config.HoldOffFrontingTunnelMaxDurationMilliseconds)
	}

	if len(config.HoldOffFrontingTunnelProviderIDs) > 0 {
		applyParameters[parameters.HoldOffFrontingTunnelProviderIDs] = config.HoldOffFrontingTunnelProviderIDs
	}

	if config.HoldOffFrontingTunnelProbability != nil {
		applyParameters[parameters.HoldOffFrontingTunnelProbability] = *config.HoldOffFrontingTunnelProbability
	}

	if config.HoldOffDirectTunnelMinDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffDirectTunnelMinDuration] = fmt.Sprintf("%dms", *config.HoldOffDirectTunnelMinDurationMilliseconds)
	}

	if config.HoldOffDirectTunnelMaxDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffDirectTunnelMaxDuration] = fmt.Sprintf("%dms", *config.HoldOffDirectTunnelMaxDurationMilliseconds)
	}

	if len(config.HoldOffDirectTunnelProviderRegions) > 0 {
		applyParameters[parameters.HoldOffDirectTunnelProviderRegions] = parameters.KeyStrings(config.HoldOffDirectTunnelProviderRegions)
	}

	if config.HoldOffDirectTunnelProbability != nil {
		applyParameters[parameters.HoldOffDirectTunnelProbability] = *config.HoldOffDirectTunnelProbability
	}

	if len(config.RestrictDirectProviderRegions) > 0 {
		applyParameters[parameters.RestrictDirectProviderRegions] = parameters.KeyStrings(config.RestrictDirectProviderRegions)
	}

	if config.RestrictDirectProviderIDsClientProbability != nil {
		applyParameters[parameters.RestrictDirectProviderIDsClientProbability] = *config.RestrictDirectProviderIDsClientProbability
	}

	if len(config.RestrictFrontingProviderIDs) > 0 {
		applyParameters[parameters.RestrictFrontingProviderIDs] = config.RestrictFrontingProviderIDs
	}

	if config.RestrictFrontingProviderIDsClientProbability != nil {
		applyParameters[parameters.RestrictFrontingProviderIDsClientProbability] = *config.RestrictFrontingProviderIDsClientProbability
	}

	if config.HoldOffInproxyTunnelMinDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffInproxyTunnelMinDuration] = fmt.Sprintf("%dms", *config.HoldOffInproxyTunnelMinDurationMilliseconds)
	}

	if config.HoldOffInproxyTunnelMaxDurationMilliseconds != nil {
		applyParameters[parameters.HoldOffInproxyTunnelMaxDuration] = fmt.Sprintf("%dms", *config.HoldOffInproxyTunnelMaxDurationMilliseconds)
	}

	if len(config.HoldOffInproxyTunnelProviderRegions) > 0 {
		applyParameters[parameters.HoldOffInproxyTunnelProviderRegions] = parameters.KeyStrings(config.HoldOffInproxyTunnelProviderRegions)
	}

	if config.HoldOffInproxyTunnelProbability != nil {
		applyParameters[parameters.HoldOffInproxyTunnelProbability] = *config.HoldOffInproxyTunnelProbability
	}

	if config.UpstreamProxyAllowAllServerEntrySources != nil {
		applyParameters[parameters.UpstreamProxyAllowAllServerEntrySources] = *config.UpstreamProxyAllowAllServerEntrySources
	}

	if len(config.LimitTunnelDialPortNumbers) > 0 {
		applyParameters[parameters.LimitTunnelDialPortNumbers] = config.LimitTunnelDialPortNumbers
	}

	if config.QUICDialEarlyProbability != nil {
		applyParameters[parameters.QUICDialEarlyProbability] = *config.QUICDialEarlyProbability
	}

	if config.QUICObfuscatedPSKProbability != nil {
		applyParameters[parameters.QUICObfuscatedPSKProbability] = *config.QUICObfuscatedPSKProbability
	}

	if config.QUICDisablePathMTUDiscoveryProbability != nil {
		applyParameters[parameters.QUICDisableClientPathMTUDiscoveryProbability] = *config.QUICDisablePathMTUDiscoveryProbability
	}

	if config.DNSResolverAttemptsPerServer != nil {
		applyParameters[parameters.DNSResolverAttemptsPerServer] = *config.DNSResolverAttemptsPerServer
	}

	if config.DNSResolverAttemptsPerPreferredServer != nil {
		applyParameters[parameters.DNSResolverAttemptsPerPreferredServer] = *config.DNSResolverAttemptsPerPreferredServer
	}

	if config.DNSResolverRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.DNSResolverRequestTimeout] = fmt.Sprintf("%dms", *config.DNSResolverRequestTimeoutMilliseconds)
	}

	if config.DNSResolverAwaitTimeoutMilliseconds != nil {
		applyParameters[parameters.DNSResolverAwaitTimeout] = fmt.Sprintf("%dms", *config.DNSResolverAwaitTimeoutMilliseconds)
	}

	if config.DNSResolverPreresolvedIPAddressProbability != nil {
		applyParameters[parameters.DNSResolverPreresolvedIPAddressProbability] = *config.DNSResolverPreresolvedIPAddressProbability
	}

	if config.DNSResolverPreresolvedIPAddressCIDRs != nil {
		applyParameters[parameters.DNSResolverPreresolvedIPAddressCIDRs] = config.DNSResolverPreresolvedIPAddressCIDRs
	}

	if config.DNSResolverAlternateServers != nil {
		applyParameters[parameters.DNSResolverAlternateServers] = config.DNSResolverAlternateServers
	}

	if config.DNSResolverPreferredAlternateServers != nil {
		applyParameters[parameters.DNSResolverPreferredAlternateServers] = config.DNSResolverPreferredAlternateServers
	}

	if config.DNSResolverPreferAlternateServerProbability != nil {
		applyParameters[parameters.DNSResolverPreferAlternateServerProbability] = *config.DNSResolverPreferAlternateServerProbability
	}

	if config.DNSResolverProtocolTransformSpecs != nil {
		applyParameters[parameters.DNSResolverProtocolTransformSpecs] = config.DNSResolverProtocolTransformSpecs
	}

	if config.DNSResolverProtocolTransformScopedSpecNames != nil {
		applyParameters[parameters.DNSResolverProtocolTransformScopedSpecNames] = config.DNSResolverProtocolTransformScopedSpecNames
	}

	if config.DNSResolverProtocolTransformProbability != nil {
		applyParameters[parameters.DNSResolverProtocolTransformProbability] = *config.DNSResolverProtocolTransformProbability
	}

	if config.DNSResolverQNameRandomizeCasingProbability != nil {
		applyParameters[parameters.DNSResolverQNameRandomizeCasingProbability] = *config.DNSResolverQNameRandomizeCasingProbability
	}

	if config.DNSResolverQNameMustMatchProbability != nil {
		applyParameters[parameters.DNSResolverQNameMustMatchProbability] = *config.DNSResolverQNameMustMatchProbability
	}

	if config.DNSResolverIncludeEDNS0Probability != nil {
		applyParameters[parameters.DNSResolverIncludeEDNS0Probability] = *config.DNSResolverIncludeEDNS0Probability
	}

	if config.DNSResolverCacheExtensionInitialTTLMilliseconds != nil {
		applyParameters[parameters.DNSResolverCacheExtensionInitialTTL] = fmt.Sprintf("%dms", *config.DNSResolverCacheExtensionInitialTTLMilliseconds)
	}

	if config.DNSResolverCacheExtensionVerifiedTTLMilliseconds != nil {
		applyParameters[parameters.DNSResolverCacheExtensionVerifiedTTL] = fmt.Sprintf("%dms", *config.DNSResolverCacheExtensionVerifiedTTLMilliseconds)
	}

	if config.DirectHTTPProtocolTransformSpecs != nil {
		applyParameters[parameters.DirectHTTPProtocolTransformSpecs] = config.DirectHTTPProtocolTransformSpecs
	}

	if config.DirectHTTPProtocolTransformScopedSpecNames != nil {
		applyParameters[parameters.DirectHTTPProtocolTransformScopedSpecNames] = config.DirectHTTPProtocolTransformScopedSpecNames
	}

	if config.DirectHTTPProtocolTransformProbability != nil {
		applyParameters[parameters.DirectHTTPProtocolTransformProbability] = *config.DirectHTTPProtocolTransformProbability
	}

	if config.FrontedHTTPProtocolTransformSpecs != nil {
		applyParameters[parameters.FrontedHTTPProtocolTransformSpecs] = config.FrontedHTTPProtocolTransformSpecs
	}

	if config.FrontedHTTPProtocolTransformScopedSpecNames != nil {
		applyParameters[parameters.FrontedHTTPProtocolTransformScopedSpecNames] = config.FrontedHTTPProtocolTransformScopedSpecNames
	}

	if config.FrontedHTTPProtocolTransformProbability != nil {
		applyParameters[parameters.FrontedHTTPProtocolTransformProbability] = *config.FrontedHTTPProtocolTransformProbability
	}

	if config.OSSHObfuscatorSeedTransformSpecs != nil {
		applyParameters[parameters.OSSHObfuscatorSeedTransformSpecs] = config.OSSHObfuscatorSeedTransformSpecs
	}

	if config.OSSHObfuscatorSeedTransformScopedSpecNames != nil {
		applyParameters[parameters.OSSHObfuscatorSeedTransformScopedSpecNames] = config.OSSHObfuscatorSeedTransformScopedSpecNames
	}

	if config.OSSHObfuscatorSeedTransformProbability != nil {
		applyParameters[parameters.OSSHObfuscatorSeedTransformProbability] = *config.OSSHObfuscatorSeedTransformProbability
	}

	if config.ObfuscatedQUICNonceTransformSpecs != nil {
		applyParameters[parameters.ObfuscatedQUICNonceTransformSpecs] = config.ObfuscatedQUICNonceTransformSpecs
	}

	if config.ObfuscatedQUICNonceTransformScopedSpecNames != nil {
		applyParameters[parameters.ObfuscatedQUICNonceTransformScopedSpecNames] = config.ObfuscatedQUICNonceTransformScopedSpecNames
	}

	if config.ObfuscatedQUICNonceTransformProbability != nil {
		applyParameters[parameters.ObfuscatedQUICNonceTransformProbability] = *config.ObfuscatedQUICNonceTransformProbability
	}

	if config.OSSHPrefixSpecs != nil {
		applyParameters[parameters.OSSHPrefixSpecs] = config.OSSHPrefixSpecs
	}

	if config.OSSHPrefixScopedSpecNames != nil {
		applyParameters[parameters.OSSHPrefixScopedSpecNames] = config.OSSHPrefixScopedSpecNames
	}

	if config.OSSHPrefixProbability != nil {
		applyParameters[parameters.OSSHPrefixProbability] = *config.OSSHPrefixProbability
	}

	if config.OSSHPrefixSplitMinDelayMilliseconds != nil {
		applyParameters[parameters.OSSHPrefixSplitMinDelay] = fmt.Sprintf("%dms", *config.OSSHPrefixSplitMinDelayMilliseconds)
	}

	if config.OSSHPrefixSplitMaxDelayMilliseconds != nil {
		applyParameters[parameters.OSSHPrefixSplitMaxDelay] = fmt.Sprintf("%dms", *config.OSSHPrefixSplitMaxDelayMilliseconds)
	}

	if config.OSSHPrefixEnableFragmentor != nil {
		applyParameters[parameters.OSSHPrefixEnableFragmentor] = *config.OSSHPrefixEnableFragmentor
	}

	if config.ShadowsocksPrefixSpecs != nil {
		applyParameters[parameters.ShadowsocksPrefixSpecs] = config.ShadowsocksPrefixSpecs
	}

	if config.ShadowsocksPrefixScopedSpecNames != nil {
		applyParameters[parameters.ShadowsocksPrefixScopedSpecNames] = config.ShadowsocksPrefixScopedSpecNames
	}

	if config.ShadowsocksPrefixProbability != nil {
		applyParameters[parameters.ShadowsocksPrefixProbability] = *config.ShadowsocksPrefixProbability
	}

	if config.TLSTunnelObfuscatedPSKProbability != nil {
		applyParameters[parameters.TLSTunnelObfuscatedPSKProbability] = *config.TLSTunnelObfuscatedPSKProbability
	}

	if config.TLSTunnelTrafficShapingProbability != nil {
		applyParameters[parameters.TLSTunnelTrafficShapingProbability] = *config.TLSTunnelTrafficShapingProbability
	}

	if config.TLSTunnelMinTLSPadding != nil {
		applyParameters[parameters.TLSTunnelMinTLSPadding] = *config.TLSTunnelMinTLSPadding
	}

	if config.TLSTunnelMaxTLSPadding != nil {
		applyParameters[parameters.TLSTunnelMaxTLSPadding] = *config.TLSTunnelMaxTLSPadding
	}

	if config.TLSFragmentClientHelloProbability != nil {
		applyParameters[parameters.TLSFragmentClientHelloProbability] = *config.TLSFragmentClientHelloProbability
	}

	if len(config.TLSFragmentClientHelloLimitProtocols) > 0 {
		applyParameters[parameters.TLSFragmentClientHelloLimitProtocols] = protocol.TunnelProtocols(config.TLSFragmentClientHelloLimitProtocols)
	}

	if config.SteeringIPCacheTTLSeconds != nil {
		applyParameters[parameters.SteeringIPCacheTTL] = fmt.Sprintf("%ds", *config.SteeringIPCacheTTLSeconds)
	}

	if config.SteeringIPCacheMaxEntries != nil {
		applyParameters[parameters.SteeringIPCacheMaxEntries] = *config.SteeringIPCacheMaxEntries
	}

	if config.SteeringIPProbability != nil {
		applyParameters[parameters.SteeringIPProbability] = *config.SteeringIPProbability
	}

	if config.FrontedHTTPClientReplayDialParametersTTLSeconds != nil {
		applyParameters[parameters.FrontedHTTPClientReplayDialParametersTTL] = fmt.Sprintf("%ds", *config.FrontedHTTPClientReplayDialParametersTTLSeconds)
	}

	if config.FrontedHTTPClientReplayUpdateFrequencySeconds != nil {
		applyParameters[parameters.FrontedHTTPClientReplayUpdateFrequency] = fmt.Sprintf("%ds", *config.FrontedHTTPClientReplayUpdateFrequencySeconds)
	}

	if config.FrontedHTTPClientReplayDialParametersProbability != nil {
		applyParameters[parameters.FrontedHTTPClientReplayDialParametersProbability] = *config.FrontedHTTPClientReplayDialParametersProbability
	}

	if config.FrontedHTTPClientReplayRetainFailedProbability != nil {
		applyParameters[parameters.FrontedHTTPClientReplayRetainFailedProbability] = *config.FrontedHTTPClientReplayRetainFailedProbability
	}

	if config.InproxyAllowProxy != nil {
		applyParameters[parameters.InproxyAllowProxy] = *config.InproxyAllowProxy
	}

	if config.InproxyAllowClient != nil {
		applyParameters[parameters.InproxyAllowClient] = *config.InproxyAllowClient
	}

	if config.InproxyTunnelProtocolSelectionProbability != nil {
		applyParameters[parameters.InproxyTunnelProtocolSelectionProbability] = *config.InproxyTunnelProtocolSelectionProbability
	}

	if len(config.InproxyBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyBrokerSpecs] = config.InproxyBrokerSpecs
	}

	if len(config.InproxyPersonalPairingBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyPersonalPairingBrokerSpecs] = config.InproxyPersonalPairingBrokerSpecs
	}

	if len(config.InproxyProxyBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyProxyBrokerSpecs] = config.InproxyProxyBrokerSpecs
	}

	if len(config.InproxyProxyPersonalPairingBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyProxyPersonalPairingBrokerSpecs] = config.InproxyProxyPersonalPairingBrokerSpecs
	}

	if config.InproxyPersonalPairingMaxBrokerSpecCount != nil {
		applyParameters[parameters.InproxyPersonalPairingMaxBrokerSpecCount] = *config.InproxyPersonalPairingMaxBrokerSpecCount
	}

	if len(config.InproxyClientBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyClientBrokerSpecs] = config.InproxyClientBrokerSpecs
	}

	if len(config.InproxyClientPersonalPairingBrokerSpecs) > 0 {
		applyParameters[parameters.InproxyClientPersonalPairingBrokerSpecs] = config.InproxyClientPersonalPairingBrokerSpecs
	}

	if config.InproxyReplayBrokerDialParametersTTLSeconds != nil {
		applyParameters[parameters.InproxyReplayBrokerDialParametersTTL] = fmt.Sprintf("%ds", *config.InproxyReplayBrokerDialParametersTTLSeconds)
	}

	if config.InproxyReplayBrokerUpdateFrequencySeconds != nil {
		applyParameters[parameters.InproxyReplayBrokerUpdateFrequency] = fmt.Sprintf("%ds", *config.InproxyReplayBrokerUpdateFrequencySeconds)
	}

	if config.InproxyReplayBrokerDialParametersProbability != nil {
		applyParameters[parameters.InproxyReplayBrokerDialParametersProbability] = *config.InproxyReplayBrokerDialParametersProbability
	}

	if config.InproxyReplayBrokerRetainFailedProbability != nil {
		applyParameters[parameters.InproxyReplayBrokerRetainFailedProbability] = *config.InproxyReplayBrokerRetainFailedProbability
	}

	if len(config.InproxyCommonCompartmentIDs) > 0 {
		applyParameters[parameters.InproxyCommonCompartmentIDs] = config.InproxyCommonCompartmentIDs
	}

	if config.InproxyMaxCompartmentIDListLength != nil {
		applyParameters[parameters.InproxyMaxCompartmentIDListLength] = *config.InproxyMaxCompartmentIDListLength
	}

	if config.InproxyProxyAnnounceRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyProxyAnnounceRequestTimeout] = fmt.Sprintf("%dms", *config.InproxyProxyAnnounceRequestTimeoutMilliseconds)
	}

	if config.InproxyProxyAnnounceDelayMilliseconds != nil {
		applyParameters[parameters.InproxyProxyAnnounceDelay] = fmt.Sprintf("%dms", *config.InproxyProxyAnnounceDelayMilliseconds)
	}

	if config.InproxyProxyAnnounceMaxBackoffDelayMilliseconds != nil {
		applyParameters[parameters.InproxyProxyAnnounceMaxBackoffDelay] = fmt.Sprintf("%dms", *config.InproxyProxyAnnounceMaxBackoffDelayMilliseconds)
	}

	if config.InproxyProxyAnnounceDelayJitter != nil {
		applyParameters[parameters.InproxyProxyAnnounceDelayJitter] = *config.InproxyProxyAnnounceDelayJitter
	}

	if config.InproxyProxyAnnounceCommonOverride != nil {
		applyParameters[parameters.InproxyProxyAnnounceCommonOverride] = *config.InproxyProxyAnnounceCommonOverride
	}

	if config.InproxyProxyAnnouncePersonalOverride != nil {
		applyParameters[parameters.InproxyProxyAnnouncePersonalOverride] = *config.InproxyProxyAnnouncePersonalOverride
	}

	if config.InproxyProxyAnswerRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyProxyAnswerRequestTimeout] = fmt.Sprintf("%dms", *config.InproxyProxyAnswerRequestTimeoutMilliseconds)
	}

	if config.InproxyClientOfferRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyClientOfferRequestTimeout] = fmt.Sprintf("%dms", *config.InproxyClientOfferRequestTimeoutMilliseconds)
	}

	if config.InproxyClientOfferRequestPersonalTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyClientOfferRequestPersonalTimeout] = fmt.Sprintf("%dms", *config.InproxyClientOfferRequestPersonalTimeoutMilliseconds)
	}

	if config.InproxyClientRelayedPacketRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyClientRelayedPacketRequestTimeout] = fmt.Sprintf("%dms", *config.InproxyClientRelayedPacketRequestTimeoutMilliseconds)
	}

	if config.InproxyDTLSRandomizationProbability != nil {
		applyParameters[parameters.InproxyDTLSRandomizationProbability] = *config.InproxyDTLSRandomizationProbability
	}

	if config.InproxyWebRTCMediaStreamsProbability != nil {
		applyParameters[parameters.InproxyWebRTCMediaStreamsProbability] = *config.InproxyWebRTCMediaStreamsProbability
	}

	if config.InproxyWebRTCDataChannelTrafficShapingProbability != nil {
		applyParameters[parameters.InproxyWebRTCDataChannelTrafficShapingProbability] = *config.InproxyWebRTCDataChannelTrafficShapingProbability
	}

	if config.InproxyWebRTCDataChannelTrafficShapingParameters != nil {
		applyParameters[parameters.InproxyWebRTCDataChannelTrafficShapingParameters] = *config.InproxyWebRTCDataChannelTrafficShapingParameters
	}

	if config.InproxyWebRTCMediaStreamsTrafficShapingProbability != nil {
		applyParameters[parameters.InproxyWebRTCMediaStreamsTrafficShapingProbability] = *config.InproxyWebRTCMediaStreamsTrafficShapingProbability
	}

	if config.InproxyWebRTCMediaStreamsTrafficShapingParameters != nil {
		applyParameters[parameters.InproxyWebRTCMediaStreamsTrafficShapingParameters] = *config.InproxyWebRTCMediaStreamsTrafficShapingParameters
	}

	if len(config.InproxySTUNServerAddresses) > 0 {
		applyParameters[parameters.InproxySTUNServerAddresses] = config.InproxySTUNServerAddresses
	}

	if len(config.InproxySTUNServerAddressesRFC5780) > 0 {
		applyParameters[parameters.InproxySTUNServerAddressesRFC5780] = config.InproxySTUNServerAddressesRFC5780
	}

	if len(config.InproxyProxySTUNServerAddresses) > 0 {
		applyParameters[parameters.InproxyProxySTUNServerAddresses] = config.InproxyProxySTUNServerAddresses
	}

	if len(config.InproxyProxySTUNServerAddressesRFC5780) > 0 {
		applyParameters[parameters.InproxyProxySTUNServerAddressesRFC5780] = config.InproxyProxySTUNServerAddressesRFC5780
	}

	if len(config.InproxyClientSTUNServerAddresses) > 0 {
		applyParameters[parameters.InproxyClientSTUNServerAddresses] = config.InproxyClientSTUNServerAddresses
	}

	if len(config.InproxyClientSTUNServerAddressesRFC5780) > 0 {
		applyParameters[parameters.InproxyClientSTUNServerAddressesRFC5780] = config.InproxyClientSTUNServerAddressesRFC5780
	}

	if config.InproxyClientDiscoverNATProbability != nil {
		applyParameters[parameters.InproxyClientDiscoverNATProbability] = *config.InproxyClientDiscoverNATProbability
	}

	if config.InproxyDisableSTUN != nil {
		applyParameters[parameters.InproxyDisableSTUN] = *config.InproxyDisableSTUN
	}

	if config.InproxyDisableSTUNCandidateGathering != nil {
		applyParameters[parameters.InproxyDisableSTUNCandidateGathering] = *config.InproxyDisableSTUNCandidateGathering
	}

	if config.InproxyDisablePortMapping != nil {
		applyParameters[parameters.InproxyDisablePortMapping] = *config.InproxyDisablePortMapping
	}

	if config.InproxyDisableInboundForMobileNetworks != nil {
		applyParameters[parameters.InproxyDisableInboundForMobileNetworks] = *config.InproxyDisableInboundForMobileNetworks
	}

	if config.InproxyDisableIPv6ICECandidates != nil {
		applyParameters[parameters.InproxyDisableIPv6ICECandidates] = *config.InproxyDisableIPv6ICECandidates
	}

	if config.InproxyProxyDisableSTUN != nil {
		applyParameters[parameters.InproxyProxyDisableSTUN] = *config.InproxyProxyDisableSTUN
	}

	if config.InproxyProxyDisableSTUNCandidateGathering != nil {
		applyParameters[parameters.InproxyProxyDisableSTUNCandidateGathering] = *config.InproxyProxyDisableSTUNCandidateGathering
	}

	if config.InproxyProxyDisablePortMapping != nil {
		applyParameters[parameters.InproxyProxyDisablePortMapping] = *config.InproxyProxyDisablePortMapping
	}

	if config.InproxyProxyDisableInboundForMobileNetworks != nil {
		applyParameters[parameters.InproxyProxyDisableInboundForMobileNetworks] = *config.InproxyProxyDisableInboundForMobileNetworks
	}

	if config.InproxyProxyDisableIPv6ICECandidates != nil {
		applyParameters[parameters.InproxyProxyDisableIPv6ICECandidates] = *config.InproxyProxyDisableIPv6ICECandidates
	}

	if config.InproxyClientDisableSTUN != nil {
		applyParameters[parameters.InproxyClientDisableSTUN] = *config.InproxyClientDisableSTUN
	}

	if config.InproxyClientDisableSTUNCandidateGathering != nil {
		applyParameters[parameters.InproxyClientDisableSTUNCandidateGathering] = *config.InproxyClientDisableSTUNCandidateGathering
	}

	if config.InproxyClientDisablePortMapping != nil {
		applyParameters[parameters.InproxyClientDisablePortMapping] = *config.InproxyClientDisablePortMapping
	}

	if config.InproxyClientDisableInboundForMobileNetworks != nil {
		applyParameters[parameters.InproxyClientDisableInboundForMobileNetworks] = *config.InproxyClientDisableInboundForMobileNetworks
	}

	if config.InproxyClientDisableIPv6ICECandidates != nil {
		applyParameters[parameters.InproxyClientDisableIPv6ICECandidates] = *config.InproxyClientDisableIPv6ICECandidates
	}

	if config.InproxyProxyDiscoverNATTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyProxyDiscoverNATTimeout] = fmt.Sprintf("%dms", *config.InproxyProxyDiscoverNATTimeoutMilliseconds)
	}

	if config.InproxyClientDiscoverNATTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyClientDiscoverNATTimeout] = fmt.Sprintf("%dms", *config.InproxyClientDiscoverNATTimeoutMilliseconds)
	}

	if config.InproxyWebRTCAnswerTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyWebRTCAnswerTimeout] = fmt.Sprintf("%dms", *config.InproxyWebRTCAnswerTimeoutMilliseconds)
	}

	if config.InproxyProxyWebRTCAwaitReadyToProxyTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyProxyWebRTCAwaitReadyToProxyTimeout] = fmt.Sprintf("%dms", *config.InproxyProxyWebRTCAwaitReadyToProxyTimeoutMilliseconds)
	}

	if config.InproxyClientWebRTCAwaitReadyToProxyTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyClientWebRTCAwaitReadyToProxyTimeout] = fmt.Sprintf("%dms", *config.InproxyClientWebRTCAwaitReadyToProxyTimeoutMilliseconds)
	}

	if config.InproxyProxyDestinationDialTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyProxyDestinationDialTimeout] = fmt.Sprintf("%dms", *config.InproxyProxyDestinationDialTimeoutMilliseconds)
	}

	if config.InproxyPsiphonAPIRequestTimeoutMilliseconds != nil {
		applyParameters[parameters.InproxyPsiphonAPIRequestTimeout] = fmt.Sprintf("%dms", *config.InproxyPsiphonAPIRequestTimeoutMilliseconds)
	}

	if config.InproxyProxyTotalActivityNoticePeriodMilliseconds != nil {
		applyParameters[parameters.InproxyProxyTotalActivityNoticePeriod] = fmt.Sprintf("%dms", *config.InproxyProxyTotalActivityNoticePeriodMilliseconds)
	}

	if config.InproxyClientDialRateLimitQuantity != nil {
		applyParameters[parameters.InproxyClientDialRateLimitQuantity] = *config.InproxyClientDialRateLimitQuantity
	}

	if config.InproxyClientDialRateLimitIntervalMilliseconds != nil {
		applyParameters[parameters.InproxyClientDialRateLimitInterval] = fmt.Sprintf("%dms", *config.InproxyClientDialRateLimitIntervalMilliseconds)
	}

	if config.InproxyClientNoMatchFailoverProbability != nil {
		applyParameters[parameters.InproxyClientNoMatchFailoverProbability] = *config.InproxyClientNoMatchFailoverProbability
	}

	if config.InproxyClientNoMatchFailoverPersonalProbability != nil {
		applyParameters[parameters.InproxyClientNoMatchFailoverPersonalProbability] = *config.InproxyClientNoMatchFailoverPersonalProbability
	}

	if config.InproxyFrontingProviderClientMaxRequestTimeouts != nil {
		applyParameters[parameters.InproxyFrontingProviderClientMaxRequestTimeouts] = config.InproxyFrontingProviderClientMaxRequestTimeouts
	}

	if config.InproxyProxyOnBrokerClientFailedRetryPeriodMilliseconds != nil {
		applyParameters[parameters.InproxyProxyOnBrokerClientFailedRetryPeriod] = fmt.Sprintf("%dms", *config.InproxyProxyOnBrokerClientFailedRetryPeriodMilliseconds)
	}

	if config.InproxyClientMaxBrokerClients != nil {
		applyParameters[parameters.InproxyClientMaxBrokerClients] = *config.InproxyClientMaxBrokerClients
	}

	if config.InproxyProxyMaxBrokerClients != nil {
		applyParameters[parameters.InproxyProxyMaxBrokerClients] = *config.InproxyProxyMaxBrokerClients
	}

	if config.InproxyClientBrokerClientIdleTimeoutSeconds != nil {
		applyParameters[parameters.InproxyClientBrokerClientIdleTimeout] = fmt.Sprintf("%ds", *config.InproxyClientBrokerClientIdleTimeoutSeconds)
	}

	if config.InproxyClientShareBrokerClientTransportProbability != nil {
		applyParameters[parameters.InproxyClientShareBrokerClientTransportProbability] = *config.InproxyClientShareBrokerClientTransportProbability
	}

	if config.InproxyProxyShareBrokerClientTransportProbability != nil {
		applyParameters[parameters.InproxyProxyShareBrokerClientTransportProbability] = *config.InproxyProxyShareBrokerClientTransportProbability
	}

	if config.InproxyProxyPersonalReturnHomePeriodSeconds != nil {
		applyParameters[parameters.InproxyProxyPersonalReturnHomePeriod] = fmt.Sprintf("%ds", *config.InproxyProxyPersonalReturnHomePeriodSeconds)
	}

	if config.InproxyProxyPersonalReturnHomeJitter != nil {
		applyParameters[parameters.InproxyProxyPersonalReturnHomeJitter] = *config.InproxyProxyPersonalReturnHomeJitter
	}

	if len(config.InproxyProxyIncompatibleNetworkTypes) > 0 {
		applyParameters[parameters.InproxyProxyIncompatibleNetworkTypes] = config.InproxyProxyIncompatibleNetworkTypes
	}

	if len(config.InproxyClientIncompatibleNetworkTypes) > 0 {
		applyParameters[parameters.InproxyClientIncompatibleNetworkTypes] = config.InproxyClientIncompatibleNetworkTypes
	}

	if config.InproxyReplayRetainFailedProbability != nil {
		applyParameters[parameters.InproxyReplayRetainFailedProbability] = *config.InproxyReplayRetainFailedProbability
	}

	if config.InproxyProxyDisableWaitToShareSession != nil {
		applyParameters[parameters.InproxyProxyDisableWaitToShareSession] = *config.InproxyProxyDisableWaitToShareSession
	}

	if config.InproxyClientDisableWaitToShareSession != nil {
		applyParameters[parameters.InproxyClientDisableWaitToShareSession] = *config.InproxyClientDisableWaitToShareSession
	}

	if config.InproxyTunnelProtocolPreferProbability != nil {
		applyParameters[parameters.InproxyTunnelProtocolPreferProbability] = *config.InproxyTunnelProtocolPreferProbability
	}

	if config.InproxyTunnelProtocolForceSelectionCount != nil {
		applyParameters[parameters.InproxyTunnelProtocolForceSelectionCount] = *config.InproxyTunnelProtocolForceSelectionCount
	}

	if config.NetworkIDCacheTTLMilliseconds != nil {
		applyParameters[parameters.NetworkIDCacheTTL] = fmt.Sprintf("%dms", *config.NetworkIDCacheTTLMilliseconds)
	}

	if config.CompressTactics != nil {
		applyParameters[parameters.CompressTactics] = *config.CompressTactics
	}

	if config.EnableDSLFetcher != nil {
		applyParameters[parameters.EnableDSLFetcher] = *config.EnableDSLFetcher
	}

	if config.DSLPrioritizeDialNewServerEntryProbability != nil {
		applyParameters[parameters.DSLPrioritizeDialNewServerEntryProbability] = *config.DSLPrioritizeDialNewServerEntryProbability
	}

	if config.DSLPrioritizeDialExistingServerEntryProbability != nil {
		applyParameters[parameters.DSLPrioritizeDialExistingServerEntryProbability] = *config.DSLPrioritizeDialExistingServerEntryProbability
	}

	if config.DSLPrioritizeDialRetainFailedProbability != nil {
		applyParameters[parameters.DSLPrioritizeDialRetainFailedProbability] = *config.DSLPrioritizeDialRetainFailedProbability
	}

	if config.DSLPrioritizeDialPlaceholderTTLSeconds != nil {
		applyParameters[parameters.DSLPrioritizeDialPlaceholderTTL] = fmt.Sprintf("%ds", *config.DSLPrioritizeDialPlaceholderTTLSeconds)
	}

	if config.ServerEntryIteratorMaxMoveToFront != nil {
		applyParameters[parameters.ServerEntryIteratorMaxMoveToFront] = *config.ServerEntryIteratorMaxMoveToFront
	}

	if config.ServerEntryIteratorResetProbability != nil {
		applyParameters[parameters.ServerEntryIteratorResetProbability] = *config.ServerEntryIteratorResetProbability
	}

	if config.EnableDSLFetcher != nil {
		applyParameters[parameters.EnableDSLFetcher] = *config.EnableDSLFetcher
	}

	if config.TunnelConnectTimeoutSeconds != nil {
		applyParameters[parameters.TunnelConnectTimeout] = fmt.Sprintf("%ds", *config.TunnelConnectTimeoutSeconds)
	}

	if config.TacticsWaitPeriodMilliseconds != nil {
		applyParameters[parameters.TacticsWaitPeriod] = fmt.Sprintf("%dms", *config.TacticsWaitPeriodMilliseconds)
	}

	if config.TacticsRetryPeriodMilliseconds != nil {
		applyParameters[parameters.TacticsRetryPeriod] = fmt.Sprintf("%dms", *config.TacticsRetryPeriodMilliseconds)
	}

	if config.TacticsRetryPeriodMaxMilliseconds != nil {
		applyParameters[parameters.TacticsRetryPeriodMax] = fmt.Sprintf("%dms", *config.TacticsRetryPeriodMaxMilliseconds)
	}

	if config.TacticsRetryPeriodJitter != nil {
		applyParameters[parameters.TacticsRetryPeriodJitter] = *config.TacticsRetryPeriodJitter
	}

	if config.TacticsTimeoutMilliseconds != nil {
		applyParameters[parameters.TacticsTimeout] = fmt.Sprintf("%dms", *config.TacticsTimeoutMilliseconds)
	}

	if config.SSHChannelWindowSize != nil {
		applyParameters[parameters.SSHChannelWindowSize] = *config.SSHChannelWindowSize
	}

	if config.SSHPacketTunnelChannelWindowSize != nil {
		applyParameters[parameters.SSHPacketTunnelChannelWindowSize] = *config.SSHPacketTunnelChannelWindowSize
	}

	if config.DisableServerEntriesReporter != nil {
		applyParameters[parameters.DisableServerEntriesReporter] = *config.DisableServerEntriesReporter
	}

	if config.LightProxyCustomHostNameRegexes != nil {
		applyParameters[parameters.LightProxyCustomHostNameRegexes] =
			parameters.RegexStrings(config.LightProxyCustomHostNameRegexes)
	}

	if config.LightProxyCustomHostNameProbability != nil {
		applyParameters[parameters.LightProxyCustomHostNameProbability] =
			*config.LightProxyCustomHostNameProbability
	}

	if config.LightProxyUseRecommendedSNIProbability != nil {
		applyParameters[parameters.LightProxyUseRecommendedSNIProbability] = *config.LightProxyUseRecommendedSNIProbability
	}

	if config.LightProxyLimitDestinationAddresses != nil {
		applyParameters[parameters.LightProxyLimitDestinationAddresses] =
			config.LightProxyLimitDestinationAddresses
	}

	if config.LightProxyTunnelInactiveThresholdMilliseconds != nil {
		applyParameters[parameters.LightProxyTunnelInactiveThreshold] = fmt.Sprintf("%dms", *config.LightProxyTunnelInactiveThresholdMilliseconds)
	}

	if config.LightProxyDialTimeoutMilliseconds != nil {
		applyParameters[parameters.LightProxyDialTimeout] = fmt.Sprintf("%dms", *config.LightProxyDialTimeoutMilliseconds)
	}

	if config.LightProxyInactivityTimeoutMilliseconds != nil {
		applyParameters[parameters.LightProxyInactivityTimeout] = fmt.Sprintf("%dms", *config.LightProxyInactivityTimeoutMilliseconds)
	}

	if config.LightTunnelProxyPreHeaderDeadlineMinMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyPreHeaderDeadlineMin] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyPreHeaderDeadlineMinMilliseconds)
	}

	if config.LightTunnelProxyPreHeaderDeadlineMaxMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyPreHeaderDeadlineMax] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyPreHeaderDeadlineMaxMilliseconds)
	}

	if config.LightTunnelProxyUpstreamDialTimeoutMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyUpstreamDialTimeout] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyUpstreamDialTimeoutMilliseconds)
	}

	if config.LightTunnelProxyRelayInactivityTimeoutMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyRelayInactivityTimeout] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyRelayInactivityTimeoutMilliseconds)
	}

	if config.LightTunnelProxyPerIPRateLimitQuantity != nil {
		applyParameters[parameters.LightTunnelProxyPerIPRateLimitQuantity] =
			*config.LightTunnelProxyPerIPRateLimitQuantity
	}

	if config.LightTunnelProxyPerIPRateLimitIntervalMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyPerIPRateLimitInterval] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyPerIPRateLimitIntervalMilliseconds)
	}

	if config.LightTunnelProxyPerIPMaxConcurrent != nil {
		applyParameters[parameters.LightTunnelProxyPerIPMaxConcurrent] =
			*config.LightTunnelProxyPerIPMaxConcurrent
	}

	if config.LightTunnelProxyTotalActivityNoticePeriodMilliseconds != nil {
		applyParameters[parameters.LightTunnelProxyTotalActivityNoticePeriod] =
			fmt.Sprintf("%dms", *config.LightTunnelProxyTotalActivityNoticePeriodMilliseconds)
	}

	if config.LightTunnelProxyReportPaddingMinBytes != nil {
		applyParameters[parameters.LightTunnelProxyReportPaddingMinBytes] =
			*config.LightTunnelProxyReportPaddingMinBytes
	}

	if config.LightTunnelProxyReportPaddingMaxBytes != nil {
		applyParameters[parameters.LightTunnelProxyReportPaddingMaxBytes] =
			*config.LightTunnelProxyReportPaddingMaxBytes
	}

	if config.LightTunnelPersonalPairingDialRateLimitQuantity != nil {
		applyParameters[parameters.LightTunnelPersonalPairingDialRateLimitQuantity] =
			*config.LightTunnelPersonalPairingDialRateLimitQuantity
	}

	if config.LightTunnelPersonalPairingDialRateLimitIntervalMilliseconds != nil {
		applyParameters[parameters.LightTunnelPersonalPairingDialRateLimitInterval] =
			fmt.Sprintf("%dms", *config.LightTunnelPersonalPairingDialRateLimitIntervalMilliseconds)
	}

	if config.LightTunnelIngressLimitTLSProfiles != nil {
		applyParameters[parameters.LightTunnelIngressLimitTLSProfiles] =
			protocol.TLSProfiles(config.LightTunnelIngressLimitTLSProfiles)
	}

	if config.LightTunnelIngressLimitTLSProfilesProbability != nil {
		applyParameters[parameters.LightTunnelIngressLimitTLSProfilesProbability] =
			*config.LightTunnelIngressLimitTLSProfilesProbability
	}

	if config.LightTunnelIngressSelectRandomizedTLSProfileProbability != nil {
		applyParameters[parameters.LightTunnelIngressSelectRandomizedTLSProfileProbability] =
			*config.LightTunnelIngressSelectRandomizedTLSProfileProbability
	}

	if config.LightTunnelIngressLimitQUICVersions != nil {
		applyParameters[parameters.LightTunnelIngressLimitQUICVersions] =
			protocol.QUICVersions(config.LightTunnelIngressLimitQUICVersions)
	}

	if config.LightTunnelIngressLimitQUICVersionsProbability != nil {
		applyParameters[parameters.LightTunnelIngressLimitQUICVersionsProbability] =
			*config.LightTunnelIngressLimitQUICVersionsProbability
	}

	if config.LightTunnelIngressCustomHostNameRegexes != nil {
		applyParameters[parameters.LightTunnelIngressCustomHostNameRegexes] =
			parameters.RegexStrings(config.LightTunnelIngressCustomHostNameRegexes)
	}

	if config.LightTunnelIngressCustomHostNameProbability != nil {
		applyParameters[parameters.LightTunnelIngressCustomHostNameProbability] =
			*config.LightTunnelIngressCustomHostNameProbability
	}

	if config.LightTunnelTLSFragmentClientHelloProbability != nil {
		applyParameters[parameters.LightTunnelTLSFragmentClientHelloProbability] =
			*config.LightTunnelTLSFragmentClientHelloProbability
	}

	if config.LightTunnelTLSPaddingProbability != nil {
		applyParameters[parameters.LightTunnelTLSPaddingProbability] =
			*config.LightTunnelTLSPaddingProbability
	}

	if config.LightTunnelMinTLSPadding != nil {
		applyParameters[parameters.LightTunnelMinTLSPadding] = *config.LightTunnelMinTLSPadding
	}

	if config.LightTunnelMaxTLSPadding != nil {
		applyParameters[parameters.LightTunnelMaxTLSPadding] = *config.LightTunnelMaxTLSPadding
	}

	if config.LightTunnelEgressLimitTLSProfiles != nil {
		applyParameters[parameters.LightTunnelEgressLimitTLSProfiles] =
			protocol.TLSProfiles(config.LightTunnelEgressLimitTLSProfiles)
	}

	if config.LightTunnelEgressSelectRandomizedTLSProfileProbability != nil {
		applyParameters[parameters.LightTunnelEgressSelectRandomizedTLSProfileProbability] =
			*config.LightTunnelEgressSelectRandomizedTLSProfileProbability
	}

	if config.LightTunnelEgressLimitQUICVersions != nil {
		applyParameters[parameters.LightTunnelEgressLimitQUICVersions] =
			protocol.QUICVersions(config.LightTunnelEgressLimitQUICVersions)
	}

	if config.LightTunnelEgressCustomHostNameRegexes != nil {
		applyParameters[parameters.LightTunnelEgressCustomHostNameRegexes] =
			parameters.RegexStrings(config.LightTunnelEgressCustomHostNameRegexes)
	}

	if config.LightTunnelEgressCustomHostNameProbability != nil {
		applyParameters[parameters.LightTunnelEgressCustomHostNameProbability] =
			*config.LightTunnelEgressCustomHostNameProbability
	}

	// When adding new config dial parameters that may override tactics, also
	// update setDialParametersHash.

	return applyParameters
}

func (config *Config) setDialParametersHash() error {

	// Calculate and store a hash of the config values that may impact
	// dial parameters. This hash is used as part of the dial parameters
	// replay mechanism to detect when persisted dial parameters should
	// be discarded due to conflicting config changes.
	//
	// With a couple of minor exceptions, configuring dial parameters via the
	// config is intended for testing only, and so these parameters are expected
	// to be present in test runs only. It remains an important case to discard
	// replay dial parameters when test config parameters are varied.
	//
	// Hashing the parameter names detects some ambiguous hash cases, such as two
	// consecutive int64 parameters, one omitted and one not, that are flipped.
	// The serialization is not completely unambiguous, and the format is
	// currently limited by legacy cases (not invalidating replay dial parameters
	// for production clients is more important than invalidating for test runs).
	// We cannot hash the entire config JSON as it contains non-dial parameter
	// fields which may frequently change across runs.
	//
	// MD5 hash is used solely as a data checksum and not for any security
	// purpose.

	hash := md5.New()

	if len(config.LimitTunnelProtocols) > 0 {
		hash.Write([]byte("LimitTunnelProtocols"))
		for _, protocol := range config.LimitTunnelProtocols {
			hash.Write([]byte(protocol))
		}
	}

	if len(config.InitialLimitTunnelProtocols) > 0 && config.InitialLimitTunnelProtocolsCandidateCount > 0 {
		hash.Write([]byte("InitialLimitTunnelProtocols"))
		for _, protocol := range config.InitialLimitTunnelProtocols {
			hash.Write([]byte(protocol))
		}
		binary.Write(hash, binary.LittleEndian, int64(config.InitialLimitTunnelProtocolsCandidateCount))
	}

	if len(config.LimitTLSProfiles) > 0 {
		hash.Write([]byte("LimitTLSProfiles"))
		for _, profile := range config.LimitTLSProfiles {
			hash.Write([]byte(profile))
		}
	}

	if len(config.LimitQUICVersions) > 0 {
		hash.Write([]byte("LimitQUICVersions"))
		for _, version := range config.LimitQUICVersions {
			hash.Write([]byte(version))
		}
	}

	// Whether a custom User-Agent is specified is a binary flag: when not set,
	// the replay dial parameters value applies. When set, external
	// considerations apply.
	if _, ok := config.CustomHeaders["User-Agent"]; ok {
		hash.Write([]byte("CustomHeaders User-Agent"))
		hash.Write([]byte{1})
	}

	if config.UpstreamProxyURL != "" {
		hash.Write([]byte("UpstreamProxyURL"))
		hash.Write([]byte(config.UpstreamProxyURL))
	}

	if config.TransformHostNameProbability != nil {
		hash.Write([]byte("TransformHostNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.TransformHostNameProbability)
	}

	if config.PickUserAgentProbability != nil {
		hash.Write([]byte("PickUserAgentProbability"))
		binary.Write(hash, binary.LittleEndian, *config.PickUserAgentProbability)
	}

	if config.FragmentorProbability != nil {
		hash.Write([]byte("FragmentorProbability"))
		binary.Write(hash, binary.LittleEndian, *config.FragmentorProbability)
	}

	if len(config.FragmentorLimitProtocols) > 0 {
		hash.Write([]byte("FragmentorLimitProtocols"))
		for _, protocol := range config.FragmentorLimitProtocols {
			hash.Write([]byte(protocol))
		}
	}

	if config.FragmentorMinTotalBytes != nil {
		hash.Write([]byte("FragmentorMinTotalBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMinTotalBytes))
	}

	if config.FragmentorMaxTotalBytes != nil {
		hash.Write([]byte("FragmentorMaxTotalBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMaxTotalBytes))
	}

	if config.FragmentorMinWriteBytes != nil {
		hash.Write([]byte("FragmentorMinWriteBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMinWriteBytes))
	}

	if config.FragmentorMaxWriteBytes != nil {
		hash.Write([]byte("FragmentorMaxWriteBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMaxWriteBytes))
	}

	if config.FragmentorMinDelayMicroseconds != nil {
		hash.Write([]byte("FragmentorMinDelayMicroseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMinDelayMicroseconds))
	}

	if config.FragmentorMaxDelayMicroseconds != nil {
		hash.Write([]byte("FragmentorMaxDelayMicroseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.FragmentorMaxDelayMicroseconds))
	}

	if config.MeekTrafficShapingProbability != nil {
		hash.Write([]byte("MeekTrafficShapingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekTrafficShapingProbability)
	}

	if len(config.MeekTrafficShapingLimitProtocols) > 0 {
		hash.Write([]byte("MeekTrafficShapingLimitProtocols"))
		for _, protocol := range config.MeekTrafficShapingLimitProtocols {
			hash.Write([]byte(protocol))
		}
	}

	if config.MeekMinLimitRequestPayloadLength != nil {
		hash.Write([]byte("MeekMinLimitRequestPayloadLength"))
		binary.Write(hash, binary.LittleEndian, int64(*config.MeekMinLimitRequestPayloadLength))
	}

	if config.MeekMaxLimitRequestPayloadLength != nil {
		hash.Write([]byte("MeekMaxLimitRequestPayloadLength"))
		binary.Write(hash, binary.LittleEndian, int64(*config.MeekMaxLimitRequestPayloadLength))
	}

	if config.MeekRedialTLSProbability != nil {
		hash.Write([]byte("MeekRedialTLSProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekRedialTLSProbability)
	}

	if config.MeekAlternateCookieNameProbability != nil {
		hash.Write([]byte("MeekAlternateCookieNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekAlternateCookieNameProbability)
	}

	if config.MeekAlternateContentTypeProbability != nil {
		hash.Write([]byte("MeekAlternateContentTypeProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekAlternateContentTypeProbability)
	}

	if config.MeekPayloadPaddingProbability != nil {
		hash.Write([]byte("MeekPayloadPaddingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekPayloadPaddingProbability)
	}

	if config.MeekPayloadPaddingMinSize != nil {
		hash.Write([]byte("MeekPayloadPaddingMinSize"))
		binary.Write(hash, binary.LittleEndian, int64(*config.MeekPayloadPaddingMinSize))
	}

	if config.MeekPayloadPaddingMaxSize != nil {
		hash.Write([]byte("MeekPayloadPaddingMaxSize"))
		binary.Write(hash, binary.LittleEndian, int64(*config.MeekPayloadPaddingMaxSize))
	}

	if config.MeekPayloadPaddingOmitProbability != nil {
		hash.Write([]byte("MeekPayloadPaddingOmitProbability"))
		binary.Write(hash, binary.LittleEndian, *config.MeekPayloadPaddingOmitProbability)
	}

	if config.ObfuscatedSSHMinPadding != nil {
		hash.Write([]byte("ObfuscatedSSHMinPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ObfuscatedSSHMinPadding))
	}

	if config.ObfuscatedSSHMaxPadding != nil {
		hash.Write([]byte("ObfuscatedSSHMaxPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ObfuscatedSSHMaxPadding))
	}

	if config.LivenessTestMinUpstreamBytes != nil {
		hash.Write([]byte("LivenessTestMinUpstreamBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LivenessTestMinUpstreamBytes))
	}

	if config.LivenessTestMaxUpstreamBytes != nil {
		hash.Write([]byte("LivenessTestMaxUpstreamBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LivenessTestMaxUpstreamBytes))
	}

	if config.LivenessTestMinDownstreamBytes != nil {
		hash.Write([]byte("LivenessTestMinDownstreamBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LivenessTestMinDownstreamBytes))
	}

	if config.LivenessTestMaxDownstreamBytes != nil {
		hash.Write([]byte("LivenessTestMaxDownstreamBytes"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LivenessTestMaxDownstreamBytes))
	}

	// Legacy case: these parameters are included in the hash unconditionally,
	// and so will impact almost all production clients. These parameter names
	// are not hashed since that would invalidate all replay dial parameters for
	// existing clients whose hashes predate the inclusion of parameter names.
	binary.Write(hash, binary.LittleEndian, config.NetworkLatencyMultiplierMin)
	binary.Write(hash, binary.LittleEndian, config.NetworkLatencyMultiplierMax)
	binary.Write(hash, binary.LittleEndian, config.NetworkLatencyMultiplierLambda)

	if config.UseOnlyCustomTLSProfiles != nil {
		hash.Write([]byte("UseOnlyCustomTLSProfiles"))
		binary.Write(hash, binary.LittleEndian, *config.UseOnlyCustomTLSProfiles)
	}

	if len(config.CustomTLSProfiles) > 0 {
		hash.Write([]byte("CustomTLSProfiles"))
		for _, customTLSProfile := range config.CustomTLSProfiles {
			encodedCustomTLSProofile, _ := json.Marshal(customTLSProfile)
			hash.Write(encodedCustomTLSProofile)
		}
	}

	if config.SelectRandomizedTLSProfileProbability != nil {
		hash.Write([]byte("SelectRandomizedTLSProfileProbability"))
		binary.Write(hash, binary.LittleEndian, *config.SelectRandomizedTLSProfileProbability)
	}

	if config.NoDefaultTLSSessionIDProbability != nil {
		hash.Write([]byte("NoDefaultTLSSessionIDProbability"))
		binary.Write(hash, binary.LittleEndian, *config.NoDefaultTLSSessionIDProbability)
	}

	if len(config.DisableFrontingProviderTLSProfiles) > 0 {
		hash.Write([]byte("DisableFrontingProviderTLSProfiles"))
		encodedDisableFrontingProviderTLSProfiles, _ :=
			json.Marshal(config.DisableFrontingProviderTLSProfiles)
		hash.Write(encodedDisableFrontingProviderTLSProfiles)
	}

	if len(config.CustomHostNameRegexes) > 0 {
		hash.Write([]byte("CustomHostNameRegexes"))
		for _, customHostNameRegex := range config.CustomHostNameRegexes {
			hash.Write([]byte(customHostNameRegex))
		}
	}

	if config.CustomHostNameProbability != nil {
		hash.Write([]byte("CustomHostNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.CustomHostNameProbability)
	}

	if len(config.CustomHostNameLimitProtocols) > 0 {
		hash.Write([]byte("CustomHostNameLimitProtocols"))
		for _, protocol := range config.CustomHostNameLimitProtocols {
			hash.Write([]byte(protocol))
		}
	}

	if len(config.LightProxyCustomHostNameRegexes) > 0 {
		hash.Write([]byte("LightProxyCustomHostNameRegexes"))
		for _, regex := range config.LightProxyCustomHostNameRegexes {
			hash.Write([]byte(regex))
		}
	}

	if config.LightProxyCustomHostNameProbability != nil {
		hash.Write([]byte("LightProxyCustomHostNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightProxyCustomHostNameProbability)
	}

	if config.ConjureCachedRegistrationTTLSeconds != nil {
		hash.Write([]byte("ConjureCachedRegistrationTTLSeconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureCachedRegistrationTTLSeconds))
	}

	if config.ConjureAPIRegistrarBidirectionalURL != "" {
		hash.Write([]byte("ConjureAPIRegistrarBidirectionalURL"))
		hash.Write([]byte(config.ConjureAPIRegistrarBidirectionalURL))
	}

	if len(config.ConjureAPIRegistrarFrontingSpecs) > 0 {
		hash.Write([]byte("ConjureAPIRegistrarFrontingSpecs"))
		for _, frontingSpec := range config.ConjureAPIRegistrarFrontingSpecs {
			encodedFrontSpec, _ := json.Marshal(frontingSpec)
			hash.Write(encodedFrontSpec)
		}
	}

	if config.ConjureAPIRegistrarMinDelayMilliseconds != nil {
		hash.Write([]byte("ConjureAPIRegistrarMinDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureAPIRegistrarMinDelayMilliseconds))
	}

	if config.ConjureAPIRegistrarMaxDelayMilliseconds != nil {
		hash.Write([]byte("ConjureAPIRegistrarMaxDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureAPIRegistrarMaxDelayMilliseconds))
	}

	if config.ConjureDecoyRegistrarWidth != nil {
		hash.Write([]byte("ConjureDecoyRegistrarWidth"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureDecoyRegistrarWidth))
	}

	if config.ConjureDecoyRegistrarMinDelayMilliseconds != nil {
		hash.Write([]byte("ConjureDecoyRegistrarMinDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureDecoyRegistrarMinDelayMilliseconds))
	}

	if config.ConjureDecoyRegistrarMaxDelayMilliseconds != nil {
		hash.Write([]byte("ConjureDecoyRegistrarMaxDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.ConjureDecoyRegistrarMaxDelayMilliseconds))
	}

	if config.ConjureLimitTransports != nil {
		hash.Write([]byte("ConjureLimitTransports"))
		for _, transport := range config.ConjureLimitTransports {
			hash.Write([]byte(transport))
		}
	}

	if config.ConjureSTUNServerAddresses != nil {
		hash.Write([]byte("ConjureSTUNServerAddresses"))
		for _, address := range config.ConjureSTUNServerAddresses {
			hash.Write([]byte(address))
		}
	}

	if config.HoldOffTunnelProtocolMinDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffTunnelProtocolMinDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffTunnelProtocolMinDurationMilliseconds))
	}

	if config.HoldOffTunnelProtocolMaxDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffTunnelProtocolMaxDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffTunnelProtocolMaxDurationMilliseconds))
	}

	if len(config.HoldOffTunnelProtocolNames) > 0 {
		hash.Write([]byte("HoldOffTunnelProtocolNames"))
		for _, protocol := range config.HoldOffTunnelProtocolNames {
			hash.Write([]byte(protocol))
		}
	}

	if config.HoldOffTunnelProtocolProbability != nil {
		hash.Write([]byte("HoldOffTunnelProtocolProbability"))
		binary.Write(hash, binary.LittleEndian, *config.HoldOffTunnelProtocolProbability)
	}

	if config.HoldOffFrontingTunnelMinDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffFrontingTunnelMinDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffFrontingTunnelMinDurationMilliseconds))
	}

	if config.HoldOffFrontingTunnelMaxDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffFrontingTunnelMaxDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffFrontingTunnelMaxDurationMilliseconds))
	}

	if len(config.HoldOffFrontingTunnelProviderIDs) > 0 {
		hash.Write([]byte("HoldOffFrontingTunnelProviderIDs"))
		for _, providerID := range config.HoldOffFrontingTunnelProviderIDs {
			hash.Write([]byte(providerID))
		}
	}

	if config.HoldOffFrontingTunnelProbability != nil {
		hash.Write([]byte("HoldOffFrontingTunnelProbability"))
		binary.Write(hash, binary.LittleEndian, *config.HoldOffFrontingTunnelProbability)
	}

	if config.HoldOffDirectTunnelProbability != nil {
		hash.Write([]byte("HoldOffDirectTunnelProbability"))
		binary.Write(hash, binary.LittleEndian, *config.HoldOffDirectTunnelProbability)
	}

	if config.HoldOffDirectTunnelMinDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffDirectTunnelMinDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffDirectTunnelMinDurationMilliseconds))
	}

	if config.HoldOffDirectTunnelMaxDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffDirectTunnelMaxDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffDirectTunnelMaxDurationMilliseconds))
	}

	if len(config.HoldOffDirectTunnelProviderRegions) > 0 {
		hash.Write([]byte("HoldOffDirectTunnelProviderRegions"))
		for providerID, regions := range config.HoldOffDirectTunnelProviderRegions {
			hash.Write([]byte(providerID))
			for _, region := range regions {
				hash.Write([]byte(region))
			}
		}
	}

	if len(config.RestrictDirectProviderRegions) > 0 {
		hash.Write([]byte("RestrictDirectProviderRegions"))
		for providerID, regions := range config.RestrictDirectProviderRegions {
			hash.Write([]byte(providerID))
			for _, region := range regions {
				hash.Write([]byte(region))
			}
		}
	}

	if config.RestrictDirectProviderIDsClientProbability != nil {
		hash.Write([]byte("RestrictDirectProviderIDsClientProbability"))
		binary.Write(hash, binary.LittleEndian, *config.RestrictDirectProviderIDsClientProbability)
	}

	if len(config.RestrictFrontingProviderIDs) > 0 {
		hash.Write([]byte("RestrictFrontingProviderIDs"))
		for _, providerID := range config.RestrictFrontingProviderIDs {
			hash.Write([]byte(providerID))
		}
	}

	if config.RestrictFrontingProviderIDsClientProbability != nil {
		hash.Write([]byte("RestrictFrontingProviderIDsClientProbability"))
		binary.Write(hash, binary.LittleEndian, *config.RestrictFrontingProviderIDsClientProbability)
	}

	if config.HoldOffInproxyTunnelProbability != nil {
		hash.Write([]byte("HoldOffInproxyTunnelProbability"))
		binary.Write(hash, binary.LittleEndian, *config.HoldOffInproxyTunnelProbability)
	}

	if config.HoldOffInproxyTunnelMinDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffInproxyTunnelMinDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffInproxyTunnelMinDurationMilliseconds))
	}

	if config.HoldOffInproxyTunnelMaxDurationMilliseconds != nil {
		hash.Write([]byte("HoldOffInproxyTunnelMaxDurationMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.HoldOffInproxyTunnelMaxDurationMilliseconds))
	}

	if len(config.HoldOffInproxyTunnelProviderRegions) > 0 {
		hash.Write([]byte("HoldOffInproxyTunnelProviderRegions"))
		for providerID, regions := range config.HoldOffInproxyTunnelProviderRegions {
			hash.Write([]byte(providerID))
			for _, region := range regions {
				hash.Write([]byte(region))
			}
		}
	}

	if len(config.RestrictInproxyProviderRegions) > 0 {
		hash.Write([]byte("RestrictInproxyProviderRegions"))
		for providerID, regions := range config.RestrictInproxyProviderRegions {
			hash.Write([]byte(providerID))
			for _, region := range regions {
				hash.Write([]byte(region))
			}
		}
	}

	if config.RestrictInproxyProviderIDsClientProbability != nil {
		hash.Write([]byte("RestrictInproxyProviderIDsClientProbability"))
		binary.Write(hash, binary.LittleEndian, *config.RestrictInproxyProviderIDsClientProbability)
	}

	if config.UpstreamProxyAllowAllServerEntrySources != nil {
		hash.Write([]byte("UpstreamProxyAllowAllServerEntrySources"))
		binary.Write(hash, binary.LittleEndian, *config.UpstreamProxyAllowAllServerEntrySources)
	}

	if len(config.LimitTunnelDialPortNumbers) > 0 {
		hash.Write([]byte("LimitTunnelDialPortNumbers"))
		encodedLimitTunnelDialPortNumbers, _ :=
			json.Marshal(config.LimitTunnelDialPortNumbers)
		hash.Write(encodedLimitTunnelDialPortNumbers)
	}

	if config.QUICDialEarlyProbability != nil {
		hash.Write([]byte("QUICDialEarlyProbability"))
		binary.Write(hash, binary.LittleEndian, *config.QUICDialEarlyProbability)
	}

	if config.QUICObfuscatedPSKProbability != nil {
		hash.Write([]byte("QUICObfuscatedPSKProbability"))
		binary.Write(hash, binary.LittleEndian, *config.QUICObfuscatedPSKProbability)
	}

	if config.QUICDisablePathMTUDiscoveryProbability != nil {
		hash.Write([]byte("QUICDisablePathMTUDiscoveryProbability"))
		binary.Write(hash, binary.LittleEndian, *config.QUICDisablePathMTUDiscoveryProbability)
	}

	if config.DNSResolverAttemptsPerServer != nil {
		hash.Write([]byte("DNSResolverAttemptsPerServer"))
		binary.Write(hash, binary.LittleEndian, int64(*config.DNSResolverAttemptsPerServer))
	}

	if config.DNSResolverRequestTimeoutMilliseconds != nil {
		hash.Write([]byte("DNSResolverRequestTimeoutMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.DNSResolverRequestTimeoutMilliseconds))
	}

	if config.DNSResolverAwaitTimeoutMilliseconds != nil {
		hash.Write([]byte("DNSResolverAwaitTimeoutMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.DNSResolverAwaitTimeoutMilliseconds))
	}

	if config.DNSResolverPreresolvedIPAddressCIDRs != nil {
		hash.Write([]byte("DNSResolverPreresolvedIPAddressCIDRs"))
		encodedDNSResolverPreresolvedIPAddressCIDRs, _ :=
			json.Marshal(config.DNSResolverPreresolvedIPAddressCIDRs)
		hash.Write(encodedDNSResolverPreresolvedIPAddressCIDRs)
	}

	if config.DNSResolverPreresolvedIPAddressProbability != nil {
		hash.Write([]byte("DNSResolverPreresolvedIPAddressProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverPreresolvedIPAddressProbability)
	}

	if config.DNSResolverAlternateServers != nil {
		hash.Write([]byte("DNSResolverAlternateServers"))
		for _, server := range config.DNSResolverAlternateServers {
			hash.Write([]byte(server))
		}
	}

	if config.DNSResolverPreferAlternateServerProbability != nil {
		hash.Write([]byte("DNSResolverPreferAlternateServerProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverPreferAlternateServerProbability)
	}

	if config.DNSResolverProtocolTransformSpecs != nil {
		hash.Write([]byte("DNSResolverProtocolTransformSpecs"))
		encodedDNSResolverProtocolTransformSpecs, _ :=
			json.Marshal(config.DNSResolverProtocolTransformSpecs)
		hash.Write(encodedDNSResolverProtocolTransformSpecs)
	}

	if config.DNSResolverProtocolTransformScopedSpecNames != nil {
		hash.Write([]byte("DNSResolverProtocolTransformScopedSpecNames"))
		encodedDNSResolverProtocolTransformScopedSpecNames, _ :=
			json.Marshal(config.DNSResolverProtocolTransformScopedSpecNames)
		hash.Write(encodedDNSResolverProtocolTransformScopedSpecNames)
	}

	if config.DNSResolverProtocolTransformProbability != nil {
		hash.Write([]byte("DNSResolverProtocolTransformProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverProtocolTransformProbability)
	}

	if config.DNSResolverQNameRandomizeCasingProbability != nil {
		hash.Write([]byte("DNSResolverQNameRandomizeCasingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverQNameRandomizeCasingProbability)
	}

	if config.DNSResolverQNameMustMatchProbability != nil {
		hash.Write([]byte("DNSResolverQNameMustMatchProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverQNameMustMatchProbability)
	}

	if config.DNSResolverIncludeEDNS0Probability != nil {
		hash.Write([]byte("DNSResolverIncludeEDNS0Probability"))
		binary.Write(hash, binary.LittleEndian, *config.DNSResolverIncludeEDNS0Probability)
	}

	if config.DNSResolverCacheExtensionInitialTTLMilliseconds != nil {
		hash.Write([]byte("DNSResolverCacheExtensionInitialTTLMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.DNSResolverCacheExtensionInitialTTLMilliseconds))
	}

	if config.DNSResolverCacheExtensionVerifiedTTLMilliseconds != nil {
		hash.Write([]byte("DNSResolverCacheExtensionVerifiedTTLMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.DNSResolverCacheExtensionVerifiedTTLMilliseconds))
	}

	if config.DirectHTTPProtocolTransformSpecs != nil {
		hash.Write([]byte("DirectHTTPProtocolTransformSpecs"))
		encodedDirectHTTPProtocolTransformSpecs, _ :=
			json.Marshal(config.DirectHTTPProtocolTransformSpecs)
		hash.Write(encodedDirectHTTPProtocolTransformSpecs)
	}

	if config.DirectHTTPProtocolTransformScopedSpecNames != nil {
		hash.Write([]byte("DirectHTTPProtocolTransformScopedSpecNames"))
		encodedDirectHTTPProtocolTransformScopedSpecNames, _ :=
			json.Marshal(config.DirectHTTPProtocolTransformScopedSpecNames)
		hash.Write(encodedDirectHTTPProtocolTransformScopedSpecNames)
	}

	if config.DirectHTTPProtocolTransformProbability != nil {
		hash.Write([]byte("DirectHTTPProtocolTransformProbability"))
		binary.Write(hash, binary.LittleEndian, *config.DirectHTTPProtocolTransformProbability)
	}

	if config.FrontedHTTPProtocolTransformSpecs != nil {
		hash.Write([]byte("FrontedHTTPProtocolTransformSpecs"))
		encodedFrontedHTTPProtocolTransformSpecs, _ :=
			json.Marshal(config.FrontedHTTPProtocolTransformSpecs)
		hash.Write(encodedFrontedHTTPProtocolTransformSpecs)
	}

	if config.FrontedHTTPProtocolTransformScopedSpecNames != nil {
		hash.Write([]byte("FrontedHTTPProtocolTransformScopedSpecNames"))
		encodedFrontedHTTPProtocolTransformScopedSpecNames, _ :=
			json.Marshal(config.FrontedHTTPProtocolTransformScopedSpecNames)
		hash.Write(encodedFrontedHTTPProtocolTransformScopedSpecNames)
	}

	if config.FrontedHTTPProtocolTransformProbability != nil {
		hash.Write([]byte("FrontedHTTPProtocolTransformProbability"))
		binary.Write(hash, binary.LittleEndian, *config.FrontedHTTPProtocolTransformProbability)
	}

	if config.OSSHObfuscatorSeedTransformSpecs != nil {
		hash.Write([]byte("OSSHObfuscatorSeedTransformSpecs"))
		encodedOSSHObfuscatorSeedTransformSpecs, _ :=
			json.Marshal(config.OSSHObfuscatorSeedTransformSpecs)
		hash.Write(encodedOSSHObfuscatorSeedTransformSpecs)
	}

	if config.OSSHObfuscatorSeedTransformScopedSpecNames != nil {
		hash.Write([]byte("OSSHObfuscatorSeedTransformScopedSpecNames"))
		encodedOSSHObfuscatorSeedTransformScopedSpecNames, _ :=
			json.Marshal(config.OSSHObfuscatorSeedTransformScopedSpecNames)
		hash.Write(encodedOSSHObfuscatorSeedTransformScopedSpecNames)
	}

	if config.OSSHObfuscatorSeedTransformProbability != nil {
		hash.Write([]byte("OSSHObfuscatorSeedTransformProbability"))
		binary.Write(hash, binary.LittleEndian, *config.OSSHObfuscatorSeedTransformProbability)
	}

	if config.ObfuscatedQUICNonceTransformSpecs != nil {
		hash.Write([]byte("ObfuscatedQUICNonceTransformSpecs"))
		encodedObfuscatedQUICNonceTransformSpecs, _ :=
			json.Marshal(config.ObfuscatedQUICNonceTransformSpecs)
		hash.Write(encodedObfuscatedQUICNonceTransformSpecs)
	}

	if config.ObfuscatedQUICNonceTransformScopedSpecNames != nil {
		hash.Write([]byte("ObfuscatedQUICNonceTransformScopedSpecNames"))
		encodedObfuscatedQUICNonceTransformScopedSpecNames, _ :=
			json.Marshal(config.ObfuscatedQUICNonceTransformScopedSpecNames)
		hash.Write(encodedObfuscatedQUICNonceTransformScopedSpecNames)
	}

	if config.ObfuscatedQUICNonceTransformProbability != nil {
		hash.Write([]byte("ObfuscatedQUICNonceTransformProbability"))
		binary.Write(hash, binary.LittleEndian, *config.ObfuscatedQUICNonceTransformProbability)
	}

	if config.OSSHPrefixSpecs != nil {
		hash.Write([]byte("OSSHPrefixSpecs"))
		encodedOSSHPrefixSpecs, _ := json.Marshal(config.OSSHPrefixSpecs)
		hash.Write(encodedOSSHPrefixSpecs)
	}

	if config.OSSHPrefixScopedSpecNames != nil {
		hash.Write([]byte("OSSHPrefixScopedSpecNames"))
		encodedOSSHPrefixScopedSpecNames, _ := json.Marshal(config.OSSHPrefixScopedSpecNames)
		hash.Write(encodedOSSHPrefixScopedSpecNames)
	}

	if config.OSSHPrefixProbability != nil {
		hash.Write([]byte("OSSHPrefixProbability"))
		binary.Write(hash, binary.LittleEndian, *config.OSSHPrefixProbability)
	}

	if config.OSSHPrefixSplitMinDelayMilliseconds != nil {
		hash.Write([]byte("OSSHPrefixSplitMinDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.OSSHPrefixSplitMinDelayMilliseconds))
	}

	if config.OSSHPrefixSplitMaxDelayMilliseconds != nil {
		hash.Write([]byte("OSSHPrefixSplitMaxDelayMilliseconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.OSSHPrefixSplitMaxDelayMilliseconds))
	}

	if config.OSSHPrefixEnableFragmentor != nil {
		hash.Write([]byte("OSSHPrefixEnableFragmentor"))
		binary.Write(hash, binary.LittleEndian, *config.OSSHPrefixEnableFragmentor)
	}

	if config.ShadowsocksPrefixSpecs != nil {
		hash.Write([]byte("ShadowsocksPrefixSpecs"))
		encodedShadowsocksPrefixSpecs, _ := json.Marshal(config.ShadowsocksPrefixSpecs)
		hash.Write(encodedShadowsocksPrefixSpecs)
	}

	if config.ShadowsocksPrefixScopedSpecNames != nil {
		hash.Write([]byte("ShadowsocksPrefixScopedSpecNames"))
		encodedShadowsocksPrefixScopedSpecNames, _ := json.Marshal(config.ShadowsocksPrefixScopedSpecNames)
		hash.Write(encodedShadowsocksPrefixScopedSpecNames)
	}

	if config.ShadowsocksPrefixProbability != nil {
		hash.Write([]byte("ShadowsocksPrefixProbability"))
		binary.Write(hash, binary.LittleEndian, *config.ShadowsocksPrefixProbability)
	}

	if config.TLSTunnelObfuscatedPSKProbability != nil {
		hash.Write([]byte("TLSTunnelObfuscatedPSKProbability"))
		binary.Write(hash, binary.LittleEndian, *config.TLSTunnelObfuscatedPSKProbability)
	}

	if config.TLSTunnelTrafficShapingProbability != nil {
		hash.Write([]byte("TLSTunnelTrafficShapingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.TLSTunnelTrafficShapingProbability)
	}

	if config.TLSTunnelMinTLSPadding != nil {
		hash.Write([]byte("TLSTunnelMinTLSPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.TLSTunnelMinTLSPadding))
	}

	if config.TLSTunnelMaxTLSPadding != nil {
		hash.Write([]byte("TLSTunnelMaxTLSPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.TLSTunnelMaxTLSPadding))
	}

	if config.TLSFragmentClientHelloProbability != nil {
		hash.Write([]byte("TLSFragmentClientHelloProbability"))
		binary.Write(hash, binary.LittleEndian, *config.TLSFragmentClientHelloProbability)
	}

	if len(config.TLSFragmentClientHelloLimitProtocols) > 0 {
		hash.Write([]byte("TLSFragmentClientHelloLimitProtocols"))
		for _, protocol := range config.TLSFragmentClientHelloLimitProtocols {
			hash.Write([]byte(protocol))
		}
	}

	// Steering IPs are ephemeral and not replayed, so steering IP parameters
	// are excluded here.

	if config.InproxyTunnelProtocolSelectionProbability != nil {
		hash.Write([]byte("InproxyTunnelProtocolSelectionProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyTunnelProtocolSelectionProbability)
	}

	for _, entry := range []struct {
		name        string
		brokerSpecs parameters.InproxyBrokerSpecsValue
	}{
		{"InproxyBrokerSpecs", config.InproxyBrokerSpecs},
		{"InproxyPersonalPairingBrokerSpecs", config.InproxyPersonalPairingBrokerSpecs},
		{"InproxyProxyBrokerSpecs", config.InproxyProxyBrokerSpecs},
		{"InproxyProxyPersonalPairingBrokerSpecs", config.InproxyProxyPersonalPairingBrokerSpecs},
		{"InproxyClientBrokerSpecs", config.InproxyClientBrokerSpecs},
		{"InproxyClientPersonalPairingBrokerSpecs", config.InproxyClientPersonalPairingBrokerSpecs}} {
		if len(entry.brokerSpecs) == 0 {
			continue
		}
		hash.Write([]byte(entry.name))
		for _, brokerSpec := range entry.brokerSpecs {
			brokerSpecHash, err := brokerSpec.Hash()
			if err != nil {
				return errors.Trace(err)
			}
			hash.Write(brokerSpecHash)
		}
	}
	if config.InproxyPersonalPairingMaxBrokerSpecCount != nil {
		hash.Write([]byte("InproxyPersonalPairingMaxBrokerSpecCount"))
		binary.Write(hash, binary.LittleEndian, int64(*config.InproxyPersonalPairingMaxBrokerSpecCount))
	}
	if config.InproxyReplayBrokerDialParametersTTLSeconds != nil {
		hash.Write([]byte("InproxyReplayBrokerDialParametersTTLSeconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.InproxyReplayBrokerDialParametersTTLSeconds))
	}
	if config.InproxyReplayBrokerUpdateFrequencySeconds != nil {
		hash.Write([]byte("InproxyReplayBrokerUpdateFrequencySeconds"))
		binary.Write(hash, binary.LittleEndian, int64(*config.InproxyReplayBrokerUpdateFrequencySeconds))
	}
	if config.InproxyReplayBrokerDialParametersProbability != nil {
		hash.Write([]byte("InproxyReplayBrokerDialParametersProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyReplayBrokerDialParametersProbability)
	}
	if config.InproxyReplayBrokerRetainFailedProbability != nil {
		hash.Write([]byte("InproxyReplayBrokerRetainFailedProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyReplayBrokerRetainFailedProbability)
	}
	if len(config.InproxyCommonCompartmentIDs) > 0 {
		hash.Write([]byte("InproxyCommonCompartmentIDs"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyCommonCompartmentIDs)))
	}
	if config.InproxyMaxCompartmentIDListLength != nil {
		hash.Write([]byte("InproxyMaxCompartmentIDListLength"))
		binary.Write(hash, binary.LittleEndian, int64(*config.InproxyMaxCompartmentIDListLength))
	}
	if config.InproxyDTLSRandomizationProbability != nil {
		hash.Write([]byte("InproxyDTLSRandomizationProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDTLSRandomizationProbability)
	}
	if config.InproxyWebRTCMediaStreamsProbability != nil {
		hash.Write([]byte("InproxyWebRTCMediaStreamsProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyWebRTCMediaStreamsProbability)
	}
	if config.InproxyWebRTCDataChannelTrafficShapingProbability != nil {
		hash.Write([]byte("InproxyWebRTCDataChannelTrafficShapingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyWebRTCDataChannelTrafficShapingProbability)
	}
	if config.InproxyWebRTCDataChannelTrafficShapingParameters != nil {
		hash.Write([]byte("InproxyWebRTCDataChannelTrafficShapingParameters"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyWebRTCDataChannelTrafficShapingParameters)))
	}
	if config.InproxyWebRTCMediaStreamsTrafficShapingProbability != nil {
		hash.Write([]byte("InproxyWebRTCMediaStreamsTrafficShapingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyWebRTCMediaStreamsTrafficShapingProbability)
	}
	if config.InproxyWebRTCMediaStreamsTrafficShapingParameters != nil {
		hash.Write([]byte("InproxyWebRTCMediaStreamsTrafficShapingParameters"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyWebRTCMediaStreamsTrafficShapingParameters)))
	}
	if config.InproxySTUNServerAddresses != nil {
		hash.Write([]byte("InproxySTUNServerAddresses"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxySTUNServerAddresses)))
	}
	if config.InproxySTUNServerAddressesRFC5780 != nil {
		hash.Write([]byte("InproxySTUNServerAddressesRFC5780"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxySTUNServerAddressesRFC5780)))
	}
	if config.InproxyProxySTUNServerAddresses != nil {
		hash.Write([]byte("InproxyProxySTUNServerAddresses"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyProxySTUNServerAddresses)))
	}
	if config.InproxyProxySTUNServerAddressesRFC5780 != nil {
		hash.Write([]byte("InproxyProxySTUNServerAddressesRFC5780"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyProxySTUNServerAddressesRFC5780)))
	}
	if config.InproxyClientSTUNServerAddresses != nil {
		hash.Write([]byte("InproxyClientSTUNServerAddresses"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyClientSTUNServerAddresses)))
	}
	if config.InproxyClientSTUNServerAddressesRFC5780 != nil {
		hash.Write([]byte("InproxyClientSTUNServerAddressesRFC5780"))
		hash.Write([]byte(fmt.Sprintf("%+v", config.InproxyClientSTUNServerAddressesRFC5780)))
	}
	if config.InproxyClientDiscoverNATProbability != nil {
		hash.Write([]byte("InproxyClientDiscoverNATProbability"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDiscoverNATProbability)
	}
	if config.InproxyDisableSTUN != nil {
		hash.Write([]byte("InproxyDisableSTUN"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDisableSTUN)
	}
	if config.InproxyDisableSTUNCandidateGathering != nil {
		hash.Write([]byte("InproxyDisableSTUNCandidateGathering"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDisableSTUNCandidateGathering)
	}
	if config.InproxyDisablePortMapping != nil {
		hash.Write([]byte("InproxyDisablePortMapping"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDisablePortMapping)
	}
	if config.InproxyDisableInboundForMobileNetworks != nil {
		hash.Write([]byte("InproxyDisableInboundForMobileNetworks"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDisableInboundForMobileNetworks)
	}
	if config.InproxyDisableIPv6ICECandidates != nil {
		hash.Write([]byte("InproxyDisableIPv6ICECandidates"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyDisableIPv6ICECandidates)
	}
	if config.InproxyProxyDisableSTUN != nil {
		hash.Write([]byte("InproxyProxyDisableSTUN"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyProxyDisableSTUN)
	}
	if config.InproxyProxyDisableSTUNCandidateGathering != nil {
		hash.Write([]byte("InproxyProxyDisableSTUNCandidateGathering"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyProxyDisableSTUNCandidateGathering)
	}
	if config.InproxyProxyDisablePortMapping != nil {
		hash.Write([]byte("InproxyProxyDisablePortMapping"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyProxyDisablePortMapping)
	}
	if config.InproxyProxyDisableInboundForMobileNetworks != nil {
		hash.Write([]byte("InproxyProxyDisableInboundForMobileNetworks"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyProxyDisableInboundForMobileNetworks)
	}
	if config.InproxyProxyDisableIPv6ICECandidates != nil {
		hash.Write([]byte("InproxyProxyDisableIPv6ICECandidates"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyProxyDisableIPv6ICECandidates)
	}
	if config.InproxyClientDisableSTUN != nil {
		hash.Write([]byte("InproxyClientDisableSTUN"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDisableSTUN)
	}
	if config.InproxyClientDisableSTUNCandidateGathering != nil {
		hash.Write([]byte("InproxyClientDisableSTUNCandidateGathering"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDisableSTUNCandidateGathering)
	}
	if config.InproxyClientDisablePortMapping != nil {
		hash.Write([]byte("InproxyClientDisablePortMapping"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDisablePortMapping)
	}
	if config.InproxyClientDisableInboundForMobileNetworks != nil {
		hash.Write([]byte("InproxyClientDisableInboundForMobileNetworks"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDisableInboundForMobileNetworks)
	}
	if config.InproxyClientDisableIPv6ICECandidates != nil {
		hash.Write([]byte("InproxyClientDisableIPv6ICECandidates"))
		binary.Write(hash, binary.LittleEndian, *config.InproxyClientDisableIPv6ICECandidates)
	}

	if len(config.LightTunnelIngressLimitTLSProfiles) > 0 {
		hash.Write([]byte("LightTunnelIngressLimitTLSProfiles"))
		for _, profile := range config.LightTunnelIngressLimitTLSProfiles {
			hash.Write([]byte(profile))
		}
	}

	if config.LightTunnelIngressLimitTLSProfilesProbability != nil {
		hash.Write([]byte("LightTunnelIngressLimitTLSProfilesProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelIngressLimitTLSProfilesProbability)
	}

	if config.LightTunnelIngressSelectRandomizedTLSProfileProbability != nil {
		hash.Write([]byte("LightTunnelIngressSelectRandomizedTLSProfileProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelIngressSelectRandomizedTLSProfileProbability)
	}

	if len(config.LightTunnelIngressLimitQUICVersions) > 0 {
		hash.Write([]byte("LightTunnelIngressLimitQUICVersions"))
		for _, version := range config.LightTunnelIngressLimitQUICVersions {
			hash.Write([]byte(version))
		}
	}

	if config.LightTunnelIngressLimitQUICVersionsProbability != nil {
		hash.Write([]byte("LightTunnelIngressLimitQUICVersionsProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelIngressLimitQUICVersionsProbability)
	}

	if len(config.LightTunnelIngressCustomHostNameRegexes) > 0 {
		hash.Write([]byte("LightTunnelIngressCustomHostNameRegexes"))
		for _, regex := range config.LightTunnelIngressCustomHostNameRegexes {
			hash.Write([]byte(regex))
		}
	}

	if config.LightTunnelIngressCustomHostNameProbability != nil {
		hash.Write([]byte("LightTunnelIngressCustomHostNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelIngressCustomHostNameProbability)
	}

	if config.LightTunnelTLSFragmentClientHelloProbability != nil {
		hash.Write([]byte("LightTunnelTLSFragmentClientHelloProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelTLSFragmentClientHelloProbability)
	}

	if config.LightTunnelTLSPaddingProbability != nil {
		hash.Write([]byte("LightTunnelTLSPaddingProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelTLSPaddingProbability)
	}

	if config.LightTunnelMinTLSPadding != nil {
		hash.Write([]byte("LightTunnelMinTLSPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LightTunnelMinTLSPadding))
	}

	if config.LightTunnelMaxTLSPadding != nil {
		hash.Write([]byte("LightTunnelMaxTLSPadding"))
		binary.Write(hash, binary.LittleEndian, int64(*config.LightTunnelMaxTLSPadding))
	}

	if len(config.LightTunnelEgressLimitTLSProfiles) > 0 {
		hash.Write([]byte("LightTunnelEgressLimitTLSProfiles"))
		for _, profile := range config.LightTunnelEgressLimitTLSProfiles {
			hash.Write([]byte(profile))
		}
	}

	if config.LightTunnelEgressSelectRandomizedTLSProfileProbability != nil {
		hash.Write([]byte("LightTunnelEgressSelectRandomizedTLSProfileProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelEgressSelectRandomizedTLSProfileProbability)
	}

	if len(config.LightTunnelEgressLimitQUICVersions) > 0 {
		hash.Write([]byte("LightTunnelEgressLimitQUICVersions"))
		for _, version := range config.LightTunnelEgressLimitQUICVersions {
			hash.Write([]byte(version))
		}
	}

	if len(config.LightTunnelEgressCustomHostNameRegexes) > 0 {
		hash.Write([]byte("LightTunnelEgressCustomHostNameRegexes"))
		for _, regex := range config.LightTunnelEgressCustomHostNameRegexes {
			hash.Write([]byte(regex))
		}
	}

	if config.LightTunnelEgressCustomHostNameProbability != nil {
		hash.Write([]byte("LightTunnelEgressCustomHostNameProbability"))
		binary.Write(hash, binary.LittleEndian, *config.LightTunnelEgressCustomHostNameProbability)
	}

	config.dialParametersHash = hash.Sum(nil)
	return nil
}

// applyAdditionalParameters decodes and applies any additional parameters
// stored in config.AdditionalParameter to the Config and returns an array
// of notices which should be logged at the info level. If there is no error,
// then config.AdditionalParameter is set to "" to conserve memory and further
// calls will do nothing. This function should only be called once.
//
// If there is an error, the existing Config is left entirely unmodified.
func (config *Config) applyAdditionalParameters() ([]string, error) {

	if config.AdditionalParameters == "" {
		return nil, nil
	}

	b, err := base64.StdEncoding.DecodeString(config.AdditionalParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}

	if len(b) < 32 {
		return nil, errors.Tracef("invalid length, len(b) == %d", len(b))
	}

	var key [32]byte
	copy(key[:], b[:32])

	decrypted, ok := secretbox.Open(nil, b[32:], &[24]byte{}, &key)
	if !ok {
		return nil, errors.TraceNew("secretbox.Open failed")
	}

	var additionalParameters Config
	err = json.Unmarshal(decrypted, &additionalParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}

	src := reflect.ValueOf(&additionalParameters).Elem()
	dest := reflect.ValueOf(config).Elem()

	var infoNotices []string

	for i := 0; i < src.NumField(); i++ {
		if !src.Field(i).IsZero() {
			dest.Field(i).Set(src.Field(i))
			infoNotice := fmt.Sprintf("%s overridden by AdditionalParameters", dest.Type().Field(i).Name)
			infoNotices = append(infoNotices, infoNotice)
		}
	}

	// Reset field to conserve memory since this is a one-time operation.
	config.AdditionalParameters = ""

	return infoNotices, nil
}

func promoteLegacyTransferURL(URL string) parameters.TransferURLs {
	transferURLs := make(parameters.TransferURLs, 1)
	transferURLs[0] = &parameters.TransferURL{
		URL:               base64.StdEncoding.EncodeToString([]byte(URL)),
		SkipVerify:        false,
		OnlyAfterAttempts: 0,
	}
	return transferURLs
}

type loggingDeviceBinder struct {
	d DeviceBinder
}

func newLoggingDeviceBinder(d DeviceBinder) *loggingDeviceBinder {
	return &loggingDeviceBinder{d: d}
}

func (d *loggingDeviceBinder) BindToDevice(fileDescriptor int) (string, error) {
	deviceInfo, err := d.d.BindToDevice(fileDescriptor)
	if err == nil && deviceInfo != "" {
		NoticeBindToDevice(deviceInfo)
	}
	return deviceInfo, err
}

// splitInterfaceState holds the resolved split-interface proxy
// configuration. It is nil unless split-interface mode is active. See
// ProxySplitUpstreamInterfaceName and ProxySplitDownstreamInterfaceName.
//
// The upstream and downstream binders are logging-wrapped, ready to use at
// bind sites. upstreamInterfaceName is the resolved name, exposed for call
// sites that need it as a string (e.g., ICE gathering exclusion).
type splitInterfaceState struct {
	upstreamDeviceBinder    DeviceBinder
	downstreamDeviceBinder  DeviceBinder
	upstreamInterfaceName   string
	downstreamInterfaceName string
}

// deviceBinder returns the default DeviceBinder for dials. In
// split-interface mode it is the binder for the upstream interface;
// otherwise it is the host-app-provided DeviceBinder (which may be nil).
// The returned binder, when non-nil, is logging-wrapped.
func (config *Config) deviceBinder() DeviceBinder {
	if config.splitInterface != nil {
		return config.splitInterface.upstreamDeviceBinder
	}
	return config.hostDeviceBinder
}

// splitDeviceBinder returns the DeviceBinder for the split (downstream /
// ICE-facing) side of a split-interface configuration. Outside split mode
// it falls back to deviceBinder, so callers can use splitDeviceBinder
// unconditionally to mean "the split-specific binder if relevant, the
// regular one otherwise". The returned binder, when non-nil, is
// logging-wrapped.
func (config *Config) splitDeviceBinder() DeviceBinder {
	if config.splitInterface != nil {
		return config.splitInterface.downstreamDeviceBinder
	}
	return config.deviceBinder()
}

// splitInterfaceUpstreamInterfaceName returns the resolved upstream
// interface name in split-interface mode, or "" otherwise. It is used by
// call sites that need the upstream interface name as a string, such as
// ICE gathering exclusion.
func (config *Config) splitInterfaceUpstreamInterfaceName() string {
	if config.splitInterface != nil {
		return config.splitInterface.upstreamInterfaceName
	}
	return ""
}

// splitInterfaceDownstreamInterfaceName returns the resolved downstream
// (ICE-facing) interface name in split-interface mode, or "" otherwise. It
// is the interface that splitDeviceBinder binds port mapping and other
// downstream sockets to, and is used to target port mapping gateway
// discovery at that interface rather than the system default route.
func (config *Config) splitInterfaceDownstreamInterfaceName() string {
	if config.splitInterface != nil {
		return config.splitInterface.downstreamInterfaceName
	}
	return ""
}

// interfaceDeviceBinder implements DeviceBinder by binding sockets to a
// named network interface via tun.BindToDevice. It is used to wire up the
// upstream and downstream interfaces in a split-interface proxy
// configuration; see ProxySplitUpstreamInterfaceName and
// ProxySplitDownstreamInterfaceName.
type interfaceDeviceBinder struct {
	interfaceName string
}

func (b *interfaceDeviceBinder) BindToDevice(fileDescriptor int) (string, error) {
	err := tun.BindToDevice(fileDescriptor, b.interfaceName)
	if err != nil {
		return "", errors.Trace(err)
	}
	return b.interfaceName, nil
}

const unknownNetworkID = "UNKNOWN"

type staticNetworkIDGetter struct {
	networkID string
}

func newStaticNetworkIDGetter(networkID string) *staticNetworkIDGetter {
	return &staticNetworkIDGetter{networkID: networkID}
}

func (n *staticNetworkIDGetter) GetNetworkID() string {
	return n.networkID
}

// commonNetworkIDGetter describes the network reached through interfaceName,
// or, when that is empty, the default route. In split-interface mode it is the
// downstream interface: the side that establishes in-proxy WebRTC connections,
// whose network type is used in broker matching based on NAT assumptions. The
// upstream network is deliberately not described, as nothing consumes it yet.
type commonNetworkIDGetter struct {
	interfaceName string
}

func newCommonNetworkIDGetter(interfaceName string) *commonNetworkIDGetter {
	return &commonNetworkIDGetter{interfaceName: interfaceName}
}

func (n *commonNetworkIDGetter) GetNetworkID() string {

	networkID, err := networkid.Get(n.interfaceName)
	if err != nil {
		NoticeError("networkid.Get failed: %v", errors.Trace(err))
		return unknownNetworkID
	}
	return networkID
}

type loggingNetworkIDGetter struct {
	n NetworkIDGetter
}

func newLoggingNetworkIDGetter(n NetworkIDGetter) *loggingNetworkIDGetter {
	return &loggingNetworkIDGetter{n: n}
}

func (n *loggingNetworkIDGetter) GetNetworkID() string {
	networkID := n.n.GetNetworkID()

	// All PII must appear after the initial "-"
	// See: https://godoc.org/github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon#NetworkIDGetter
	logNetworkID := networkID
	index := strings.Index(logNetworkID, "-")
	if index != -1 {
		logNetworkID = logNetworkID[:index]
	}
	if len(logNetworkID)+1 < len(networkID) {
		// Indicate when additional network info was present after the first "-".
		logNetworkID += "+[redacted]"
	}
	NoticeNetworkID(logNetworkID)

	return networkID
}

// cachingNetworkIDGetter caches the GetNetworkID result from the underlying
// network ID getter. The current GetNetworkID implementations take in the
// range of 1-7ms (Android); 2-3ms (iOS); ~3.5ms (Windows); ~0.25ms (macOS);
// ~0.15ms (Linux) to execute, on modern devices. To minimize delaying dials
// and other operations that start with fetching the current network ID, the
// return values are cached for a short time. On platforms that invoke
// NetworkChanged, the cache is flushed immediately upon a network change.
//
// The unknown network ID is not cached when there is a
// NetworkConnectivityChecker; see GetNetworkID.
type cachingNetworkIDGetter struct {
	config *Config
	n      NetworkIDGetter

	mutex           sync.Mutex
	cachedNetworkID string
	cacheExpiry     time.Time
}

func newCachingNetworkIDGetter(
	config *Config, n NetworkIDGetter) *cachingNetworkIDGetter {

	return &cachingNetworkIDGetter{
		config: config,
		n:      n,
	}
}

func (n *cachingNetworkIDGetter) GetNetworkID() string {
	n.mutex.Lock()
	defer n.mutex.Unlock()

	if n.cachedNetworkID != "" && n.cacheExpiry.After(time.Now()) {
		return n.cachedNetworkID
	}

	networkID := n.n.GetNetworkID()

	// Don't cache the unknown network ID on hosts that report when there is
	// no network. On these hosts, the network ID changes from unknown when
	// network connectivity is restored, and the host may not call
	// NetworkChanged, which flushes the cache.
	//
	// NetworkConnectivityChecker is checked only to identify these hosts. It
	// is not called, as HasNetworkConnectivity may also notify the host app
	// that tunnel-core is waiting for network connectivity.
	//
	// Limitations:
	//
	// - Any other cached network ID may still be returned, until the cache
	//   expires, after the network changes without a NetworkChanged call.
	//   This is not expected in practice, as hosts that report network
	//   changes call NetworkChanged and the cache TTL is short.
	//
	// - Hosts with a NetworkConnectivityChecker that always report the
	//   unknown network ID do not benefit from the cache.
	//
	// TODO: hosts that always report the unknown network ID now call the
	// host for every GetNetworkID. Should the unknown network ID be cached
	// for these hosts, and the cache flushed when network connectivity is
	// restored?
	if networkID == unknownNetworkID &&
		n.config.NetworkConnectivityChecker != nil {
		return networkID
	}

	p := n.config.GetParameters().Get()
	ttl := p.Duration(parameters.NetworkIDCacheTTL)

	if ttl > 0 {
		n.cachedNetworkID = networkID
		n.cacheExpiry = time.Now().Add(ttl)
	}

	return networkID
}

func (n *cachingNetworkIDGetter) FlushCache() {
	n.mutex.Lock()
	defer n.mutex.Unlock()

	n.cachedNetworkID = ""
	n.cacheExpiry = time.Time{}
}
