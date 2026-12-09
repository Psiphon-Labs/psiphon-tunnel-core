//go:build !PSIPHON_DISABLE_INPROXY

/*
 * Copyright (c) 2023, Psiphon Inc.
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
	"bytes"
	"context"
	"encoding/binary"
	std_errors "errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Psiphon-Labs/covert-dtls/pkg/fingerprints"
	"github.com/Psiphon-Labs/covert-dtls/pkg/mimicry"
	"github.com/Psiphon-Labs/covert-dtls/pkg/randomize"
	ice "github.com/Psiphon-Labs/pion-ice/v4"
	webrtc "github.com/Psiphon-Labs/pion-webrtc/v4"
	tls "github.com/Psiphon-Labs/psiphon-tls"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/quic"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/stacktrace"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/values"
	quic_go "github.com/Psiphon-Labs/quic-go"
	"github.com/pion/datachannel"
	"github.com/pion/interceptor"
	pion_logging "github.com/pion/logging"
	"github.com/pion/rtp"
	"github.com/pion/sdp/v3"
	stun "github.com/pion/stun/v3"
	transport "github.com/pion/transport/v4"
	"github.com/wlynxg/anet"
)

const (
	portMappingAwaitTimeout = 2 * time.Second

	iceGatheringAwaitTimeout = 1 * time.Second

	readyToProxyAwaitTimeout = 20 * time.Second

	dataChannelBufferedAmountLowThreshold uint64 = 512 * 1024
	dataChannelMaxBufferedAmount          uint64 = 1024 * 1024
	dataChannelMaxMessageSize                    = 65536
	dataChannelMaxLabelLength                    = 256

	mediaTrackMaxUDPPayloadLength = 1200
	mediaTrackRTPPacketOverhead   = 12 + 16 + 1 // RTP header, SRTP encryption, and Psiphon padding header
	mediaTrackMaxRTPPayloadLength = mediaTrackMaxUDPPayloadLength - mediaTrackRTPPacketOverhead
	mediaTrackMaxIDLength         = 256
)

// webRTCConn is a WebRTC connection between two peers, with a data channel
// used to relay streams or packets between them. WebRTCConn implements the
// net.Conn interface.
type webRTCConn struct {
	config  *webRTCConfig
	isOffer bool

	mutex                         sync.Mutex
	udpConn                       net.PacketConn
	portMapper                    *portMapper
	isClosed                      int32
	closedSignal                  chan struct{}
	readyToProxySignal            chan struct{}
	readyToProxyOnce              sync.Once
	peerConnection                *webrtc.PeerConnection
	dataChannel                   *webrtc.DataChannel
	dataChannelConn               datachannel.ReadWriteCloser
	dataChannelWriteBufferSignal  chan struct{}
	sendMediaTrack                *webrtc.TrackLocalStaticRTP
	sendMediaTrackRTP             *webrtc.RTPTransceiver
	receiveMediaTrack             *webrtc.TrackRemote
	receiveMediaTrackOpenedSignal chan struct{}
	mediaTrackReliabilityLayer    *reliableConn
	iceCandidatePairMetrics       common.LogFields

	readMutex               sync.Mutex
	readBuffer              []byte
	readOffset              int
	readLength              int
	readError               error
	peerPaddingDone         bool
	receiveMediaTrackPacket *rtp.Packet

	writeMutex                       sync.Mutex
	trafficShapingPRNG               *prng.PRNG
	trafficShapingBuffer             *bytes.Buffer
	paddedMessageCount               int
	decoyMessageCount                int
	trafficShapingDone               bool
	sendMediaTrackPacket             *rtp.Packet
	sendMediaTrackSequencer          rtp.Sequencer
	sendMediaTrackTimestampTick      int
	sendMediaTrackFrameSizeRange     [2]int
	sendMediaTrackRemainingFrameSize int

	decoyDone atomic.Bool

	paddedMessagesSent     int32
	paddedMessagesReceived int32
	decoyMessagesSent      int32
	decoyMessagesReceived  int32
}

// webRTCConfig specifies the configuration for a WebRTC dial.
type webRTCConfig struct {

	// Logger is used to log events.
	Logger common.Logger

	// EnableDebugLogging indicates whether to log pion/webrtc debug and trace
	// events. When enabled, these events will be logged to the specified
	// Logger at a Debug log level.
	EnableDebugLogging bool

	// ExcludeInterfaceName specifies the interface name to omit from ICE
	// interface enumeration.
	ExcludeInterfaceName string

	// WebRTCDialCoordinator specifies specific WebRTC dial strategies and
	// settings; WebRTCDialCoordinator also facilities dial replay by
	// receiving callbacks when individual dial steps succeed or fail.
	WebRTCDialCoordinator WebRTCDialCoordinator

	// ClientRootObfuscationSecret is generated (or replayed) by the client
	// and sent to the proxy and used to drive obfuscation operations.
	ClientRootObfuscationSecret ObfuscationSecret

	// DTLSFingerprint is the selected DTLS fingerprint name. New clients
	// always select a fingerprint.
	DTLSFingerprint string

	// UseMediaStreams indicates whether to use WebRTC media streams to tunnel
	// traffic. When false, a WebRTC data channel is used to tunnel traffic.
	UseMediaStreams bool

	// TrafficShapingParameters indicates whether and how to perform data
	// channel or media track traffic shaping.
	TrafficShapingParameters *TrafficShapingParameters

	// ReliableTransport indicates whether to configure the WebRTC data
	// channel to use reliable transport. Set ReliableTransport when proxying
	// a TCP stream, and unset it when proxying a UDP packets flow with its
	// own reliability later, such as QUIC.
	ReliableTransport bool
}

// newWebRTCConnWithOffer initiates a new WebRTC connection. An offer SDP is
// returned, to be sent to the peer. After the offer SDP is forwarded and an
// answer SDP received in response, call SetRemoteSDP with the answer SDP and
// then call AwaitInitialDataChannel to await the eventual WebRTC connection
// establishment.
func newWebRTCConnForOffer(
	ctx context.Context,
	config *webRTCConfig,
	hasPersonalCompartmentIDs bool) (
	*webRTCConn, WebRTCSessionDescription, *webRTCSDPMetrics, error) {

	conn, SDP, metrics, err := newWebRTCConn(
		ctx, config, nil, hasPersonalCompartmentIDs)
	if err != nil {
		return nil, WebRTCSessionDescription{}, nil, errors.Trace(err)
	}
	return conn, *SDP, metrics, nil
}

// newWebRTCConnWithAnswer creates a new WebRTC connection initiated by a peer
// that provided an offer SDP. An answer SDP is returned to be sent to the
// peer. After the answer SDP is forwarded, call AwaitInitialDataChannel to
// await the eventual WebRTC connection establishment.
func newWebRTCConnForAnswer(
	ctx context.Context,
	config *webRTCConfig,
	peerSDP WebRTCSessionDescription,
	hasPersonalCompartmentIDs bool) (
	*webRTCConn, WebRTCSessionDescription, *webRTCSDPMetrics, error) {

	conn, SDP, metrics, err := newWebRTCConn(
		ctx, config, &peerSDP, hasPersonalCompartmentIDs)
	if err != nil {
		return nil, WebRTCSessionDescription{}, nil, errors.Trace(err)
	}
	return conn, *SDP, metrics, nil
}

func newWebRTCConn(
	ctx context.Context,
	config *webRTCConfig,
	peerSDP *WebRTCSessionDescription,
	hasPersonalCompartmentIDs bool) (
	retconn *webRTCConn,
	retSDP *WebRTCSessionDescription,
	retMetrics *webRTCSDPMetrics,
	retErr error) {

	isOffer := peerSDP == nil

	keepaliveBaseInterval, keepaliveJitter, err := makeICEKeepaliveSchedule(
		config.DTLSFingerprint, config.ClientRootObfuscationSecret, isOffer)
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	udpConn, err := config.WebRTCDialCoordinator.UDPListen(ctx)
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	// Initialize WebRTC

	// There is no explicit anti-probing measures for the proxy side of the
	// WebRTC connection, since each proxy "listener" is ephemeral, and since
	// the WebRTC data channel protocol authenticates peers with
	// certificates, so even if a probe were to find an ephemeral proxy
	// listener, the listener can respond the same as a normal WebRTC end
	// point would respond to a peer that doesn't have the correct credentials.
	//
	// pion's Mux API is used, as it enables providing a pre-created UDP
	// socket which is configured with necessary BindToDevice settings. We do
	// not actually multiplex multiple client connections on a single proxy
	// connection. As a proxy creates a new UDP socket and Mux for each
	// client, this currently open issue should not impact our
	// implementation: "Listener doesn't process parallel handshakes",
	// https://github.com/pion/dtls/issues/279.
	//
	// We detach data channels in order to use the standard Read/Write APIs.
	// As detaching avoids using the pion DataChannel read loop, this
	// currently open issue should not impact our
	// implementation: "DataChannel.readLoop goroutine leak",
	// https://github.com/pion/webrtc/issues/2098.

	// UDPMux Limitations:
	//
	// For Psiphon, WebRTCDialCoordinator.UDPListen will call
	// https://pkg.go.dev/net#ListenUDP with an unspecified IP address, in
	// order to listen on all available interfaces, both IPv4 and IPv6.
	// However, using webrtc.NewICEUDPMux and a UDP conn with an unspecified
	// IP address results in this log warning: "UDPMuxDefault should not
	// listening on unspecified address, use NewMultiUDPMuxFromPort instead".
	//
	// With NewICEUDPMux and an unspecified IP address, pion currently
	// enumerates local, active interfaces and derives a list of listening
	// addresses, combining each interface's IP addresses with the assigned
	// port:
	// https://github.com/pion/ice/blob/8c5b0991ef3bb070e47afda96faf090e8bf94be6/net.go#L35.
	// While this works ok in many cases, this PR,
	// https://github.com/pion/ice/pull/475, indicates the nature of the
	// issue with UDPMuxDefault:
	//
	// > When we have multiple host candidates and been mux to a single port,
	// > if these candidates share a same conn (either tcp or udp), they
	// > might read other's [messages causing failure].
	//
	// This PR, https://github.com/pion/ice/pull/473, also describes the issue:
	//
	// > When using UDPMux and UniversalUDPMux, it is possible that a
	// > registerConnForAddress() could be called twice or more for the same
	// > remote candidate (endpoint) by different candidates. E.g., when
	// > different HOST candidates ping the same remote candidate, the
	// > udpMuxedConn gets stored once. The second candidate will never
	// > receive a response. This is also the case when a single socket is
	// > used for gathering SRFLX and HOST candidates.
	//
	// PR 475 introduced MultiUDPMuxDefault to address the issue. However, at
	// this time, https://github.com/pion/ice/releases/tag/v2.3.6, there's an
	// open bug with MultiUDPMuxDefault
	// https://github.com/pion/ice/issues/507: "Multi UDP Mux can't works
	// when remote also enables Multi UDP Mux". Running the test program
	// attached to the bug confirms that no data channel is established;
	// while switching the test code to use NewICEUDPMux results in a
	// successful data channel connection. Since we need to use a Mux API on
	// both clients and proxies, we can't yet use MultiUDPMux.
	//
	// We patch pion/webrtc to add the SetICEUDPMuxSrflx functionality from
	// the currently unmerged https://github.com/pion/webrtc/pull/2298.
	// Without SetICEUDPMuxSrflx, STUN operations don't use the mux.
	//
	// We patch pion/ice gatherCandidatesSrflxUDPMux vendor patch to include
	// only the correct network type (IPv4 or IPv6) address candidates.
	// Without this patch, we observed up to 2x duplicate/redundant STUN
	// candidates.
	//
	// TODO: implement and try using transport.Net UDP dial functions in place
	// of NewICEUDPMux and pre-dialed UDP conn; track all dialed UDP
	// connections to close on WebRTCConn.Close; this approach would require
	// an alternative approach to injecting port mapping candidates, which
	// currently depends on the mux UDP socket being available outside of pion.

	// Another limitation and issue with NewICEUDPMux is that its enumeration
	// of all local interfaces and IPs includes many IPv6 addresses for
	// certain interfaces. For example, on macOS,
	// https://apple.stackexchange.com/a/371661, there are "secured" IPv6
	// addresses and many "temporary" IPv6 addresses, with all but one
	// temporary address being "deprecated". Instead of a full enumeration,
	// we should select only the non-deprecated temporary IPv6 address --
	// both for performance (avoid excess STUN requests) and privacy.
	//
	// Go has a proposal to expose the necessary IPv6 address information:
	// https://github.com/golang/go/issues/42694. However, as of Android SDK
	// 30, Go's net.InterfaceAddrs doesn't work at all:
	// https://github.com/pion/transport/issues/228,
	// https://github.com/golang/go/issues/40569.
	//
	// Note that it's not currently possible to
	// webrtc.SettingEngine.SetIPFilter to limit IPv6 selection to a single
	// candidate; that IP filter is not passed through to localInterfaces in
	// the NewUDPMuxDefault case. And even if it were, there's no guarantee
	// that the the first IPv6 address passed to the filter would be the
	// non-deprecated temporary address.
	//
	// To workaround net.Interface issues, we use SettingEngine.SetNet to plug
	// in an alternative implementation of net.Interface which selects only
	// one IPv4 and one IPv6 active interface and IP address and uses the
	// anet package for Android. See pionNetwork for more details.

	deadline, _ := ctx.Deadline()
	TTL := time.Until(deadline)

	pionLoggerFactory := newPionLoggerFactory(
		config.Logger,
		func() bool { return ctx.Err() != nil },
		config.EnableDebugLogging)

	pionNetwork := newPionNetwork(
		ctx,
		pionLoggerFactory.NewLogger("net"),
		config.WebRTCDialCoordinator,
		config.ExcludeInterfaceName)

	udpMux := webrtc.NewICEUniversalUDPMux(
		pionLoggerFactory.NewLogger("mux"), udpConn, TTL, pionNetwork)

	settingEngine := webrtc.SettingEngine{
		LoggerFactory: pionLoggerFactory,
	}
	settingEngine.SetNet(pionNetwork)
	settingEngine.DetachDataChannels()
	settingEngine.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	settingEngine.SetICEUDPMux(udpMux)
	settingEngine.SetICEUDPMuxSrflx(udpMux)

	// Set this behavior to look like common web browser WebRTC stacks.
	settingEngine.SetDTLSInsecureSkipHelloVerify(true)

	settingEngine.EnableSCTPZeroChecksum(true)

	// Timeout, retry, and delay adjustments
	//
	// - Add some jitter to timed operations to avoid a trivial pion timing
	//   fingerprint.
	//
	// - Reduce the wait time for STUN and peer reflexive candidates from the
	//   default 500ms and 1s.
	//
	// - Match periodic ICE timing to the DTLS fingerprint.
	//
	// TODO:
	//
	// - Configuration via tactics.
	//
	// - Some traffic-related timeouts are not yet exposed via settingEngine,
	//   including ice.defaultSTUNGatherTimeout, ice.maxBindingRequestTimeout.

	settingEngine.SetDTLSRetransmissionInterval(prng.JitterDuration(100*time.Millisecond, 0.1))
	settingEngine.SetHostAcceptanceMinWait(0)
	settingEngine.SetSrflxAcceptanceMinWait(prng.JitterDuration(100*time.Millisecond, 0.1))
	settingEngine.SetPrflxAcceptanceMinWait(prng.JitterDuration(200*time.Millisecond, 0.1))
	if err := settingEngine.SetICETimeoutsWithJitter(
		45*time.Second, 0, keepaliveBaseInterval, keepaliveJitter); err != nil {
		_ = udpMux.Close()
		return nil, nil, nil, errors.Trace(err)
	}
	settingEngine.SetICEMaxBindingRequests(10)

	// Initialize data channel or media streams obfuscation

	config.Logger.WithTraceFields(common.LogFields{
		"dtls_fingerprint":             config.DTLSFingerprint,
		"ice_keepalive_base_ms":        keepaliveBaseInterval.Milliseconds(),
		"ice_keepalive_jitter":         keepaliveJitter,
		"data_channel_traffic_shaping": config.TrafficShapingParameters != nil,
		"use_media_streams":            config.UseMediaStreams,
	}).Info("webrtc_obfuscation")

	// Facilitate DTLS Client/ServerHello randomization. The client generates
	// ClientRootObfuscationSecret, which the proxy receives via the broker,
	// so the client can orchestrate replay on both ends of the connection by
	// reusing an obfuscation secret. Derive a secret specific to DTLS.
	//
	// Each side selects its DTLS fingerprint profile deterministically from
	// ClientRootObfuscationSecret using distinct offer and answer salts. This
	// produces a circumvention-friendly mix of profiles across the two peers,
	// while determinism and replay are preserved by seeding both sides' PRNGs
	// from the shared obfuscation secret.

	if config.DTLSFingerprint != "" {

		// Derive distinct sub-seeds for client hello and server hello,
		// and for the offer vs answer side so each peer's randomization
		// is distinct.

		dtlsClientHelloContext := "in-proxy-DTLS-randomization-client-hello-offer"
		dtlsServerHelloContext := "in-proxy-DTLS-randomization-server-hello-offer"
		if !isOffer {
			dtlsClientHelloContext = "in-proxy-DTLS-randomization-client-hello-answer"
			dtlsServerHelloContext = "in-proxy-DTLS-randomization-server-hello-answer"
		}

		dtlsClientHelloObfuscationSecret, err := deriveObfuscationSecret(
			config.ClientRootObfuscationSecret, dtlsClientHelloContext)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}
		clientHelloSeed := prng.Seed(dtlsClientHelloObfuscationSecret)

		dtlsServerHelloObfuscationSecret, err := deriveObfuscationSecret(
			config.ClientRootObfuscationSecret, dtlsServerHelloContext)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}
		serverHelloSeed := prng.Seed(dtlsServerHelloObfuscationSecret)

		setDTLSHooks(
			&settingEngine,
			config.DTLSFingerprint,
			&clientHelloSeed,
			&serverHelloSeed)
	}

	// Configure traffic shaping, which adds random padding and decoy messages
	// to data channel message or media track packet flows.

	var trafficShapingPRNG *prng.PRNG
	trafficShapingBuffer := new(bytes.Buffer)
	paddedMessageCount := 0
	decoyMessageCount := 0

	if config.TrafficShapingParameters != nil {

		// TODO: also use pion/dtls.Config.PaddingLengthGenerator?

		trafficShapingContext := "in-proxy-traffic-shaping-offer"
		if !isOffer {
			trafficShapingContext = "in-proxy-traffic-shaping-answer"
		}

		trafficShapingObfuscationSecret, err := deriveObfuscationSecret(
			config.ClientRootObfuscationSecret, trafficShapingContext)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		seed := prng.Seed(trafficShapingObfuscationSecret)
		trafficShapingPRNG = prng.NewPRNGWithSeed(&seed)

		paddedMessageCount = trafficShapingPRNG.Range(
			config.TrafficShapingParameters.MinPaddedMessages,
			config.TrafficShapingParameters.MaxPaddedMessages)

		decoyMessageCount = trafficShapingPRNG.Range(
			config.TrafficShapingParameters.MinDecoyMessages,
			config.TrafficShapingParameters.MaxDecoyMessages)
	}

	// NAT traversal setup

	// When DisableInboundForMobileNetworks is set, skip both STUN and port
	// mapping for mobile networks. Most mobile networks use CGNAT and
	// neither STUN nor port mapping will be effective. It's faster to not
	// wait for something that ultimately won't work.

	disableInbound := config.WebRTCDialCoordinator.DisableInboundForMobileNetworks() &&
		config.WebRTCDialCoordinator.NetworkType() == NetworkTypeMobile

	// Try to establish a port mapping (UPnP-IGD, PCP, or NAT-PMP), using port
	// mapping services previously found and recorded in PortMappingProbe.
	// Note that portMapper may perform additional probes. portMapper.start
	// launches the process of creating a new port mapping and does not
	// block. Port mappings are not part of the WebRTC standard, or supported
	// by pion/webrtc. Instead, if a port mapping is established, it's edited
	// into the SDP as a new host-type ICE candidate.

	portMappingProbe := config.WebRTCDialCoordinator.PortMappingProbe()

	doPortMapping := !disableInbound &&
		!config.WebRTCDialCoordinator.DisablePortMapping() &&
		portMappingProbe != nil

	var portMapper *portMapper
	if doPortMapping {
		localPort := udpConn.LocalAddr().(*net.UDPAddr).Port
		portMapper, err = newPortMapper(config.Logger, portMappingProbe, localPort)
		if err != nil {
			config.Logger.WithTraceFields(common.LogFields{
				"error": err,
			}).Warning("newPortMapper failed")
			// Continue without port mapper
		} else {
			portMapper.start()
			// On early return, portMapper will be closed by the following
			// deferred conn.Close.
		}
	}

	// Select a STUN server for ICE hole punching. The STUN server to be used
	// needs only support bind and not full RFC5780 NAT discovery.
	//
	// Each dial trys only one STUN server; in Psiphon tunnel establishment,
	// other, concurrent in-proxy dials may select alternative STUN servers
	// via WebRTCDialCoordinator. When the STUN server operation is successful,
	// WebRTCDialCoordinator will be signaled so that it may configure the STUN
	// server selection for replay.
	//
	// The STUN server will observe proxy IP addresses. Enumeration is
	// mitigated by using various public STUN servers, including Psiphon STUN
	// servers for proxies in non-censored regions. Proxies are also more
	// ephemeral than Psiphon servers.

	RFC5780 := false
	stunServerAddress := config.WebRTCDialCoordinator.STUNServerAddress(RFC5780)

	// Proceed even when stunServerAddress is "" and !DisableSTUN, as ICE may
	// find other host candidates.

	doSTUN := stunServerAddress != "" && !disableInbound &&
		!config.WebRTCDialCoordinator.DisableSTUN() &&
		!config.WebRTCDialCoordinator.DisableSTUNCandidateGathering()

	var ICEServers []webrtc.ICEServer

	if doSTUN {
		// stunServerAddress domain names are resolved with the Psiphon custom
		// resolver via pionNetwork.ResolveUDPAddr
		ICEServers = []webrtc.ICEServer{{URLs: []string{"stun:" + stunServerAddress}}}
	}

	conn := &webRTCConn{
		config:  config,
		isOffer: isOffer,

		udpConn:                      udpConn,
		portMapper:                   portMapper,
		closedSignal:                 make(chan struct{}),
		readyToProxySignal:           make(chan struct{}),
		dataChannelWriteBufferSignal: make(chan struct{}, 1),

		// A data channel uses SCTP and is message oriented. The maximum
		// message size supported by pion/webrtc is 65536:
		// https://github.com/pion/webrtc/blob/dce970438344727af9c9965f88d958c55d32e64d/datachannel.go#L19.
		// This read buffer must be as large as the maximum message size or
		// else a read may fail with io.ErrShortBuffer.
		//
		// For media streams, the largest media track RTP packet payload is
		// no more than mediaTrackMaxRTPPayloadLength.
		readBuffer: make([]byte, max(dataChannelMaxMessageSize, mediaTrackMaxRTPPayloadLength)),

		trafficShapingPRNG:   trafficShapingPRNG,
		trafficShapingBuffer: trafficShapingBuffer,
		paddedMessageCount:   paddedMessageCount,
		decoyMessageCount:    decoyMessageCount,
	}
	defer func() {
		if retErr != nil {
			// Cleanup on early return
			conn.Close()

			// Notify the WebRTCDialCoordinator that the operation failed so
			// that it can clear replay for that STUN server selection.
			//
			// Limitation: the error here may be due to failures unrelated to
			// the STUN server.

			if ctx.Err() == nil && doSTUN {
				config.WebRTCDialCoordinator.STUNServerAddressFailed(RFC5780, stunServerAddress)
			}
		}
	}()

	settingEngine.SetICEBindingRequestHandler(conn.onICEBindingRequest)

	// All settingEngine configuration must be done before calling NewAPI.

	var webRTCAPI *webrtc.API

	if !config.UseMediaStreams {

		webRTCAPI = webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine))

	} else {

		// Additional webRTCAPI setup for media streams support.

		mediaEngine := &webrtc.MediaEngine{}
		err := mediaEngine.RegisterDefaultCodecs()
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		// pion/webrtc interceptors monitor RTP and send additional traffic
		// including NACKs and RTCP. Enable interceptors for the potential
		// obfuscation benefit from exhibiting this additional traffic.
		// webrtc.RegisterDefaultInterceptors calls ConfigureNack,
		// ConfigureRTCPReports, ConfigureTWCCSender. At this time we skip
		// ConfigureNack as this appears to generate excess "duplicated
		// packet" logs and connection instability. From a connection
		// reliability stand point, the underlying QUIC layer provides any
		// necessary resends.
		interceptors := &interceptor.Registry{}
		err = webrtc.ConfigureRTCPReports(interceptors)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}
		err = webrtc.ConfigureTWCCSender(mediaEngine, interceptors)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		webRTCAPI = webrtc.NewAPI(
			webrtc.WithSettingEngine(settingEngine),
			webrtc.WithMediaEngine(mediaEngine),
			webrtc.WithInterceptorRegistry(interceptors))
	}

	conn.peerConnection, err = webRTCAPI.NewPeerConnection(
		webrtc.Configuration{
			ICEServers: ICEServers,
		})
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	conn.peerConnection.OnConnectionStateChange(conn.onConnectionStateChange)
	conn.peerConnection.OnICECandidate(conn.onICECandidate)
	conn.peerConnection.OnICEConnectionStateChange(conn.onICEConnectionStateChange)
	conn.peerConnection.OnICEGatheringStateChange(conn.onICEGatheringStateChange)
	conn.peerConnection.OnNegotiationNeeded(conn.onNegotiationNeeded)
	conn.peerConnection.OnSignalingStateChange(conn.onSignalingStateChange)
	conn.peerConnection.OnDataChannel(conn.onDataChannel)

	if !config.UseMediaStreams && isOffer {

		// Use a data channel to proxy traffic. The client offer sets the data
		// channel configuration.

		dataChannelInit := &webrtc.DataChannelInit{}
		if !config.ReliableTransport {
			ordered := false
			dataChannelInit.Ordered = &ordered
			maxRetransmits := uint16(0)
			dataChannelInit.MaxRetransmits = &maxRetransmits
		}

		// Generate a random length label, to vary the DATA_CHANNEL_OPEN
		// message length. This length/value is not replayed.
		dataChannelLabel := prng.HexString(prng.Range(1, dataChannelMaxLabelLength))

		dataChannel, err := conn.peerConnection.CreateDataChannel(
			dataChannelLabel, dataChannelInit)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		conn.setDataChannel(dataChannel)
	}

	if config.UseMediaStreams {

		// Use media streams to proxy traffic. Each peer configures one
		// unidirectional media stream track to send its proxied traffic. In
		// WebRTC, a media stream consists of a set of tracks. Configure and
		// use a single video track.
		//
		// This implementation is intended to circumvent the WebRTC data
		// channel blocking described in "Differential Degradation
		// Vulnerabilities in Censorship Circumvention Systems",
		// https://arxiv.org/html/2409.06247v1, section 5.2.

		// Select the media track attributes, which are observable, in
		// plaintext, in the RTP header. Attributes include the payload
		// type/codec and codec timestamp inputs. Attempt to mimic common
		// WebRTC media stream traffic by selecting common codecs and video
		// frame sizes and timestamp ticks. Each peer's track has its own
		// attributes, which is not unusual. This is a basic effort to avoid
		// trivial, stateless or minimal state DPI blocking, unlike more
		// advanced schemes which replace bytes in actual video streams. The
		// client drives attribute selection and replay by specifying
		// ClientRootObfuscationSecret.

		propertiesContext := "in-proxy-media-track-properties-offer"
		if !isOffer {
			propertiesContext = "in-proxy-media-track-properties-answer"
		}

		propertiesObfuscationSecret, err := deriveObfuscationSecret(
			config.ClientRootObfuscationSecret, propertiesContext)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		seed := prng.Seed(propertiesObfuscationSecret)
		propertiesPRNG := prng.NewPRNGWithSeed(&seed)

		// Omit webrtc.MimeTypeH265, which results in the error:
		// "SetRemoteSDP: unable to start track, codec is not supported by remote".
		mimeTypes := []string{webrtc.MimeTypeH264, webrtc.MimeTypeVP8, webrtc.MimeTypeVP9, webrtc.MimeTypeAV1}
		clockRate := 90000              // Standard 90kHz
		frameRates := []int{25, 30, 60} // Common frame rates

		// Select frame sizes from common video modes. Each frame size is
		// selected at random from the given range, and the codec timestamp
		// is advanced when the resulting "frame size" number of proxied
		// bytes is sent.
		//
		// - Low-resolution video (e.g., QCIF): 1–10 KB per frame.
		// - Standard-definition video (480p): 50–200 KB per frame.
		// - High-definition video (720p): 100–500 KB per frame.
		// - Full HD video (1080p): 300 KB – 1 MB per frame.
		// - 4K video: 1–4 MB per frame.
		KB := 1024
		MB := 1024 * 1024
		frameSizeRanges := [][2]int{
			{1 * KB, 10 * KB},
			{50 * KB, 200 * KB},
			{100 * KB, 500 * KB},
			{300 * KB, 1 * MB},
			{1 * MB, 4 * MB}}

		mimeType := mimeTypes[propertiesPRNG.Intn(len(mimeTypes))]
		frameRate := frameRates[propertiesPRNG.Intn(len(frameRates))]
		frameSizeRange := frameSizeRanges[propertiesPRNG.Intn(len(frameSizeRanges))]

		conn.sendMediaTrackTimestampTick = clockRate / frameRate
		conn.sendMediaTrackFrameSizeRange = frameSizeRange

		// Initialize the first frame size. The random frame sizes are not
		// replayed.
		conn.sendMediaTrackRemainingFrameSize = prng.Range(
			conn.sendMediaTrackFrameSizeRange[0], conn.sendMediaTrackFrameSizeRange[1])

		// Generate random IDs, to vary the resulting SDP entry size message
		// length. These lengths/values are not replayed.
		trackID := prng.HexString(prng.Range(1, mediaTrackMaxIDLength))
		trackStreamID := prng.HexString(prng.Range(1, mediaTrackMaxIDLength))

		// Initialize a reusable rtp.Packet struct to avoid an allocation per
		// write. In SRTP, the packet payload is encrypted while the RTP
		// header remains plaintext.
		//
		// Plaintext RTP header fields:
		//
		// - Version is always 2.
		//
		// - Timestamp is initialized here to a random value, as is common,
		//   and incremented, after writes, for the next video "frame".
		//   Limitation: in states of low tunnel traffic, the video frame and
		//   timestamp progression won't look realistic.
		//
		// - Marker is set on the final packet of each video frame.
		//
		// - PayloadType is the codec and is auto-populated by pion.
		//
		// - SequenceNumber is a packet sequence number and populated by
		//   pion's rtp.NewRandomSequencer, which uses the same logic as
		//   Chrome's WebRTC implementation.
		//
		// - SSRC a random stream identifier, distinct from the track/stream
		//   ID, and is auto-populated by pion.

		conn.sendMediaTrackPacket = &rtp.Packet{
			Header: rtp.Header{
				Version:   2,
				Timestamp: uint32(prng.Int63n(int64(1) << 32)),
			}}
		conn.sendMediaTrackSequencer = rtp.NewRandomSequencer()

		// Add the outbound media track to the SDP that is sent to the peer.

		conn.sendMediaTrack, err = webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{
				MimeType:  mimeType,
				ClockRate: uint32(clockRate),
			},
			trackID,
			trackStreamID)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		conn.sendMediaTrackRTP, err = conn.peerConnection.AddTransceiverFromTrack(
			conn.sendMediaTrack,
			webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionSendrecv})
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}
		for _, rtpSender := range conn.peerConnection.GetSenders() {

			// Read incoming packets for this outbound RTP stream. Streams are
			// unidirectional for media payload, but there will be incoming
			// packets, from the peer, for RTCP, NACK, and other control
			// mechanisms. Interceptors are implicitly invoked and the
			// packets are then discarded.
			go func(rtpSender *webrtc.RTPSender) {
				var buffer [1500]byte
				for {
					_, _, err := conn.sendMediaTrackRTP.Sender().Read(buffer[:])
					if err != nil {
						// TODO: log error?
						select {
						case <-conn.closedSignal:
							return
						default:
						}
					}
				}
			}(rtpSender)
		}

		// Initialize the callback that is invoked once we receive an inbound
		// packet from the peer's media stream.
		//
		// Unlike data channels, where webrtc.DataChannel.OnOpen is symmetric
		// and invoked on both peers for a single, bidirectional channel,
		// webrtc.PeerConnection.OnTrack is unidirectional. And, unlike
		// DataChannel.OnOpen, if both peers await OnTrack before proxying,
		// the tunnel will hang. One side must start sending data in order
		// for OnTrack to be invoked on the other side.
		// See: https://github.com/pion/webrtc/issues/989#issuecomment-580424615.
		//
		// This has implications for AwaitReadyToProxy: in the media stream
		// mode, and when not using the media track reliability layer,
		// AwaitReadyToProxy returns when the DTLS handshake has completed,
		// but before any SRTP packets have been received from the peer.

		conn.receiveMediaTrackOpenedSignal = make(chan struct{})
		conn.receiveMediaTrackPacket = &rtp.Packet{}

		conn.peerConnection.OnTrack(conn.onMediaTrack)
	}

	// Prepare to await full ICE completion, including STUN candidates.
	// Trickle ICE is not used, simplifying the broker API. It's expected
	// that most clients and proxies will be behind a NAT, and not have
	// publicly addressable host candidates. TURN is not used. So most
	// candidates will be STUN, or server-reflexive, candidates.
	//
	// Later, the first to complete out of ICE or port mapping is used.
	//
	// TODO: stop waiting if an IPv6 host candidate is found?

	iceComplete := webrtc.GatheringCompletePromise(conn.peerConnection)

	// Create an offer, or input a peer's offer to create an answer.

	if isOffer {

		offer, err := conn.peerConnection.CreateOffer(nil)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		err = conn.peerConnection.SetLocalDescription(offer)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

	} else {

		SDP := peerSDP.SDP
		if hasPersonalCompartmentIDs {

			// In personal pairing mode, the peer SDP may include private IP
			// addresses. To avoid unnecessary network traffic, filter out
			// any peer private IP addresses for which there is no
			// corresponding local, active interface.

			errorOnNoCandidates := false
			allowPrivateIPAddressCandidates := true
			filterPrivateIPAddressCandidates := true
			adjustedSDP, _, err := filterSDPAddresses(
				[]byte(peerSDP.SDP),
				errorOnNoCandidates,
				nil,
				false,
				common.GeoIPData{},
				allowPrivateIPAddressCandidates,
				filterPrivateIPAddressCandidates)
			if err != nil {
				return nil, nil, nil, errors.Trace(err)
			}
			SDP = string(adjustedSDP)
		}

		pionSessionDescription := webrtc.SessionDescription{
			Type: webrtc.SDPType(peerSDP.Type),
			SDP:  SDP,
		}

		err = conn.peerConnection.SetRemoteDescription(pionSessionDescription)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		answer, err := conn.peerConnection.CreateAnswer(nil)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

		err = conn.peerConnection.SetLocalDescription(answer)
		if err != nil {
			return nil, nil, nil, errors.Trace(err)
		}

	}

	// Await either ICE or port mapping completion.

	// As a future enhancement, track which of ICE or port mapping succeeds
	// and is then followed by a failed WebRTC dial; stop trying the method
	// that often fails.

	iceCompleted := false
	portMappingExternalAddr := ""

	if portMapper == nil {

		select {
		case <-iceComplete:
			iceCompleted = true
		case <-ctx.Done():
			return nil, nil, nil, errors.Trace(ctx.Err())
		}

	} else {

		select {
		case <-iceComplete:
			iceCompleted = true
		case portMappingExternalAddr = <-portMapper.portMappingExternalAddress():
		case <-ctx.Done():
			return nil, nil, nil, errors.Trace(ctx.Err())
		}

		// When the port mapping is obtained first and STUN candidates are
		// expected, also await ICE completion for a short period, so that
		// the SDP has both the port mapping candidate and any
		// server-reflexive candidates. A router may grant a port mapping
		// that doesn't forward traffic, in which case the port mapping
		// candidate alone is of no use to the peer.
		//
		// The peer is waiting for this SDP, so the await timeout should be
		// short.

		if !iceCompleted && portMappingExternalAddr != "" && doSTUN {

			timer := time.NewTimer(
				common.ValueOrDefault(
					config.WebRTCDialCoordinator.WebRTCAwaitICEGatheringTimeout(),
					iceGatheringAwaitTimeout))
			defer timer.Stop()

			select {
			case <-iceComplete:
				iceCompleted = true
			case <-timer.C:
				// Continue without ICE completion
			case <-ctx.Done():
				return nil, nil, nil, errors.Trace(ctx.Err())
			}
			timer.Stop()
		}

		// When STUN is skipped and a port mapping is expected to be
		// available, await a port mapping for a short period. In this
		// scenario, pion ICE gathering may complete first, since it's only
		// gathering local host candidates.
		//
		// It remains possible that these local candidates are sufficient, if
		// they are public IPs or private IPs on the same LAN as the peer in
		// the case of personal pairing. For that reason, the await timeout
		// should be no more than a couple of seconds.
		//
		// Also await a potential port mapping when STUN completes without any
		// server-reflexive candidates that survive SDP filtering. Host
		// candidates are ignored in this check since they could be private
		// IPs in personal pairing mode, or public IPv6 which may not be
		// dialable by the peer.
		//
		// When the local NAT is known to be strictly limited, any STUN candidate
		// is unlikely to work unless the peer's NAT is unlimited, so also await
		// a port mapping in this case. This applies even when the trial port
		// mapping was not granted: that may have been a temporary condition, a
		// port mapping is still attempted, and the await ends as soon as the
		// attempt fails.
		//
		// Unknown is classified as strictly limited, but is excluded here; this
		// case only applies when NAT discovery has run.

		natType := config.WebRTCDialCoordinator.NATType()
		hasStrictlyLimitedNAT := natType != NATTypeUnknown &&
			natType.Traversal() == NATTraversalStrictlyLimited

		// When this network granted a trial port mapping, a port mapping is
		// expected, and port mapping types are reported to the broker, which
		// may then match a peer that depends on a port mapping. Also await a
		// port mapping in this case, including when the NAT type is unknown,
		// unless the local NAT is known to be unlimited and any STUN
		// candidate should work with any peer.
		//
		// In all cases, the await ends as soon as the port mapping attempt
		// fails.

		hasUnlimitedNAT := natType != NATTypeUnknown &&
			natType.Traversal() == NATTraversalUnlimited

		awaitPortMapping := !doSTUN || hasStrictlyLimitedNAT ||
			(portMappingProbe.verified && !hasUnlimitedNAT)
		if iceCompleted && portMappingExternalAddr == "" && doPortMapping && !awaitPortMapping {

			// Check for no STUN candidates. This prepareSDPAddresses call is
			// potentially, but not always, a duplicate with the one below,
			// but should only take on the order of microseconds.

			_, metrics, err := prepareSDPAddresses(
				[]byte(conn.peerConnection.LocalDescription().SDP),
				false,
				"",
				config.WebRTCDialCoordinator.DisableIPv6ICECandidates(),
				hasPersonalCompartmentIDs)
			if err != nil {
				return nil, nil, nil, errors.Trace(err)
			}
			awaitPortMapping = true
			for _, candidateType := range metrics.iceCandidateTypes {
				if candidateType == ICECandidateServerReflexive {
					awaitPortMapping = false
					break
				}
			}
		}

		if iceCompleted && portMappingExternalAddr == "" && doPortMapping && awaitPortMapping {

			timer := time.NewTimer(
				common.ValueOrDefault(
					config.WebRTCDialCoordinator.WebRTCAwaitPortMappingTimeout(),
					portMappingAwaitTimeout))
			defer timer.Stop()

			select {
			case portMappingExternalAddr = <-portMapper.portMappingExternalAddress():
			case <-portMapper.portMappingAttemptFailed():
				// Continue without port mapping
			case <-timer.C:
				// Continue without port mapping
			case <-ctx.Done():
				return nil, nil, nil, errors.Trace(ctx.Err())
			}
			timer.Stop()
		}

		if portMapper != nil && portMappingExternalAddr == "" {

			// Release any port mapping resources when not using it.
			portMapper.close()
			conn.portMapper = nil

		}
	}

	config.Logger.WithTraceFields(common.LogFields{
		"ice_completed": iceCompleted,
		"port_mapping":  portMappingExternalAddr != "",
	}).Info("webrtc_candidates_gathered")

	// Get the offer or answer, now populated with any ICE candidates.

	localDescription := conn.peerConnection.LocalDescription()

	// Adjust the SDP, removing local network addresses and adding any
	// port mapping candidate. Clients (offer) are permitted to have
	// no ICE candidates but proxies (answer) must have at least one
	//candidate.
	errorOnNoCandidates := !isOffer

	adjustedSDP, metrics, err := prepareSDPAddresses(
		[]byte(localDescription.SDP),
		errorOnNoCandidates,
		portMappingExternalAddr,
		config.WebRTCDialCoordinator.DisableIPv6ICECandidates(),
		hasPersonalCompartmentIDs)
	if err != nil {
		return nil, nil, nil, errors.Trace(err)
	}

	// When STUN was attempted, ICE completed, and a STUN server-reflexive
	// candidate is present, notify the WebRTCDialCoordinator so that it can
	// set replay for that STUN server selection.

	if iceCompleted && doSTUN {
		hasServerReflexive := false
		for _, candidateType := range metrics.iceCandidateTypes {
			if candidateType == ICECandidateServerReflexive {
				hasServerReflexive = true
			}
		}
		if hasServerReflexive {
			config.WebRTCDialCoordinator.STUNServerAddressSucceeded(RFC5780, stunServerAddress)
		} else {
			config.WebRTCDialCoordinator.STUNServerAddressFailed(RFC5780, stunServerAddress)
		}
	}

	// The WebRTCConn is prepared, but the data channel is not yet connected.
	// On the offer end, the peer's following answer must be input to
	// SetRemoteSDP. And both ends must call AwaitInitialDataChannel to await
	// the data channel establishment.

	return conn,
		&WebRTCSessionDescription{
			Type: int(localDescription.Type),
			SDP:  string(adjustedSDP),
		},
		metrics,
		nil
}

func (conn *webRTCConn) setDataChannel(dataChannel *webrtc.DataChannel) {

	// Assumes the caller holds conn.mutex, or is newWebRTCConn, creating the
	// conn.

	conn.dataChannel = dataChannel
	conn.dataChannel.OnOpen(conn.onDataChannelOpen)
	conn.dataChannel.OnClose(conn.onDataChannelClose)

	// Set up flow control (see comment in conn.Write)
	conn.dataChannel.SetBufferedAmountLowThreshold(dataChannelBufferedAmountLowThreshold)
	conn.dataChannel.OnBufferedAmountLow(func() {
		select {
		case conn.dataChannelWriteBufferSignal <- struct{}{}:
		default:
		}
	})
}

// SetRemoteSDP takes the answer SDP that is received in response to an offer
// SDP. SetRemoteSDP initiates the WebRTC connection establishment on the
// offer end.
func (conn *webRTCConn) SetRemoteSDP(
	peerSDP WebRTCSessionDescription,
	hasPersonalCompartmentIDs bool) error {

	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	SDP := peerSDP.SDP
	if hasPersonalCompartmentIDs {

		// In personal pairing mode, the peer SDP may include private IP
		// addresses. To avoid unnecessary network traffic, filter out any
		// peer private IP addresses for which there is no corresponding
		// local, active interface.

		errorOnNoCandidates := false
		allowPrivateIPAddressCandidates := true
		filterPrivateIPAddressCandidates := true
		adjustedSDP, _, err := filterSDPAddresses(
			[]byte(peerSDP.SDP),
			errorOnNoCandidates,
			nil,
			false,
			common.GeoIPData{},
			allowPrivateIPAddressCandidates,
			filterPrivateIPAddressCandidates)
		if err != nil {
			return errors.Trace(err)
		}
		SDP = string(adjustedSDP)
	}

	pionSessionDescription := webrtc.SessionDescription{
		Type: webrtc.SDPType(peerSDP.Type),
		SDP:  SDP,
	}

	err := conn.peerConnection.SetRemoteDescription(pionSessionDescription)
	if err != nil {
		return errors.Trace(err)
	}
	return nil
}

// AwaitReadyToProxy returns when the data channel is established, or media
// streams are ready to send data, or when an error has occured.
func (conn *webRTCConn) AwaitReadyToProxy(ctx context.Context, connectionID ID) error {

	// Don't lock the mutex, or else necessary operations will deadlock.

	select {
	case <-conn.readyToProxySignal:

		// ICE is complete and DTLS is connected. In data channel mode, the
		// data channel is established using SCTP, which involves a further
		// handshake. In media stream mode, due to its unidirectional nature,
		// there is no equivalent to the the data channel establishment step.
		// See OnTrack comment in newWebRTCConn.

		err := conn.recordSelectedICECandidateStats()
		if err != nil {
			conn.config.Logger.WithTraceFields(common.LogFields{
				"error": err.Error()}).Warning("recordCandidateStats failed")
			// Continue without log
		}

	case <-ctx.Done():
		return errors.Tracef("with ICE candidate pairs %s: %w",
			conn.getICECandidatePairsSummary(),
			ctx.Err())

	case <-conn.closedSignal:
		return errors.TraceNew("connection has closed")
	}

	if conn.config.UseMediaStreams && conn.config.ReliableTransport {

		// The SRTP protocol used in media stream mode doesn't offer
		// reliable/ordered transport, so when that transport property is
		// required, add a reliability layer based on QUIC. This layer is
		// fully established here before returning read-to-proxy.

		err := conn.addRTPReliabilityLayer(ctx)
		if err != nil {
			return errors.Trace(err)
		}
	}

	conn.config.Logger.WithTraceFields(common.LogFields{
		"connectionID": connectionID,
	}).Info("WebRTC tunnel established")

	return nil
}

func (conn *webRTCConn) getICECandidatePairsSummary() string {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	stateCounts := map[webrtc.StatsICECandidatePairState]int{}

	statsReport := conn.peerConnection.GetStats()
	for key, stats := range statsReport {

		// Uses the pion StatsReport key formats "candidate:<ID>"
		// and "candidate:<ID>-candidate:<ID>"

		key, found := strings.CutPrefix(key, "candidate:")
		if !found {
			continue
		}
		candidateIDs := strings.Split(key, "-candidate:")
		if len(candidateIDs) != 2 {
			continue
		}

		candidatePairStats, ok := stats.(webrtc.ICECandidatePairStats)
		if !ok {
			continue
		}

		stateCounts[candidatePairStats.State] += 1
	}

	if len(stateCounts) == 0 {
		return "(none)"
	}

	var strs []string
	for state, count := range stateCounts {
		strs = append(strs, fmt.Sprintf("%s(%d)", state, count))
	}
	return strings.Join(strs, ", ")
}

func (conn *webRTCConn) recordSelectedICECandidateStats() error {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	statsReport := conn.peerConnection.GetStats()
	foundNominatedPair := false
	for key, stats := range statsReport {

		// Uses the pion StatsReport key formats "candidate:<ID>"
		// and "candidate:<ID>-candidate:<ID>"

		key, found := strings.CutPrefix(key, "candidate:")
		if !found {
			continue
		}
		candidateIDs := strings.Split(key, "-candidate:")
		if len(candidateIDs) != 2 {
			continue
		}

		candidatePairStats, ok := stats.(webrtc.ICECandidatePairStats)
		if !ok ||
			candidatePairStats.State != webrtc.StatsICECandidatePairStateSucceeded ||
			!candidatePairStats.Nominated {
			continue
		}

		localKey := fmt.Sprintf("candidate:%s", candidateIDs[0])
		stats, ok := statsReport[localKey]
		if !ok {
			return errors.TraceNew("missing local ICECandidateStats")
		}
		localCandidateStats, ok := stats.(webrtc.ICECandidateStats)
		if !ok {
			return errors.TraceNew("unexpected local ICECandidateStats")
		}

		remoteKey := fmt.Sprintf("candidate:%s", candidateIDs[1])
		stats, ok = statsReport[remoteKey]
		if !ok {
			return errors.TraceNew("missing remote ICECandidateStats")
		}
		remoteCandidateStats, ok := stats.(webrtc.ICECandidateStats)
		if !ok {
			return errors.TraceNew("unexpected remote ICECandidateStats")
		}

		// Use the same ICE candidate type names as logged in broker logs.
		logCandidateType := func(
			iceCandidateType webrtc.ICECandidateType) string {
			logType := ICECandidateUnknown
			switch iceCandidateType {
			case webrtc.ICECandidateTypeHost:
				logType = ICECandidateHost
			case webrtc.ICECandidateTypeSrflx:
				logType = ICECandidateServerReflexive
			case webrtc.ICECandidateTypePrflx:
				logType = ICECandidatePeerReflexive
			}
			return logType.String()
		}

		conn.iceCandidatePairMetrics = common.LogFields{}

		// TODO: log which of local/remote candidate is initiator

		conn.iceCandidatePairMetrics["inproxy_webrtc_local_ice_candidate_type"] =
			logCandidateType(localCandidateStats.CandidateType)
		localIP := net.ParseIP(localCandidateStats.IP)
		isIPv6 := "0"
		if localIP != nil && localIP.To4() == nil {
			isIPv6 = "1"
		}
		isPrivate := "0"
		if localIP != nil && localIP.IsPrivate() {
			isPrivate = "1"
		}
		conn.iceCandidatePairMetrics["inproxy_webrtc_local_ice_candidate_is_IPv6"] =
			isIPv6
		conn.iceCandidatePairMetrics["inproxy_webrtc_local_ice_candidate_is_private_IP"] =
			isPrivate
		conn.iceCandidatePairMetrics["inproxy_webrtc_local_ice_candidate_port"] =
			localCandidateStats.Port

		conn.iceCandidatePairMetrics["inproxy_webrtc_remote_ice_candidate_type"] =
			logCandidateType(remoteCandidateStats.CandidateType)
		remoteIP := net.ParseIP(remoteCandidateStats.IP)
		isIPv6 = "0"
		if remoteIP != nil && remoteIP.To4() == nil {
			isIPv6 = "1"
		}
		isPrivate = "0"
		if remoteIP != nil && remoteIP.IsPrivate() {
			isPrivate = "1"
		}
		conn.iceCandidatePairMetrics["inproxy_webrtc_remote_ice_candidate_is_IPv6"] =
			isIPv6
		conn.iceCandidatePairMetrics["inproxy_webrtc_remote_ice_candidate_is_private_IP"] =
			isPrivate
		conn.iceCandidatePairMetrics["inproxy_webrtc_remote_ice_candidate_port"] =
			remoteCandidateStats.Port

		foundNominatedPair = true
		break
	}
	if !foundNominatedPair {
		return errors.TraceNew("missing nominated ICECandidateStatsPair")
	}

	return nil
}

func (conn *webRTCConn) Close() error {

	if !atomic.CompareAndSwapInt32(&conn.isClosed, 0, 1) {
		return nil
	}

	// Synchronize reading these conn fields, which may be initialized by
	// concurrent callbacks such as onDataChannel and onMediaTrack.
	//
	// To avoid potential deadlocks, don't continue to hold the lock while
	// closing individual components. For example, internally, the quic-go
	// implementation underlying reliableConn can concurrently call through
	// to writeMediaTrackPacket, which attempts to temporarily lock
	// conn.mutex, while reliableConn's quicConn.Close will wait on that
	// write operation.

	conn.mutex.Lock()
	portMapper := conn.portMapper
	sendMediaTrackRTP := conn.sendMediaTrackRTP
	mediaTrackReliabilityLayer := conn.mediaTrackReliabilityLayer
	dataChannelConn := conn.dataChannelConn
	dataChannel := conn.dataChannel
	peerConnection := conn.peerConnection
	udpConn := conn.udpConn
	conn.mutex.Unlock()

	// Signal closing, which will unblock some waiting conditions, before
	// awaiting the close of each component.
	close(conn.closedSignal)

	var closeUDPOnce sync.Once
	closeUDP := func() {
		closeUDPOnce.Do(func() {
			if udpConn != nil {
				_ = udpConn.Close()
			}
		})
	}

	// Close in top down order so closing packets, including DTLS
	// close_notify, can be sent to the peer before the UDP socket is closed.
	//
	// Close the media receivers before waiting for QUIC cleanup, which may
	// wait for receiveMediaTrack.Read to return. Closing the peer connection
	// stops those receivers (see commit b770337a).
	//
	// The timer is a backstop that closes the UDP socket after a short delay
	// if any pion close operation blocks on network I/O.

	forceClose := time.AfterFunc(time.Second, closeUDP)

	if dataChannelConn != nil {
		_ = dataChannelConn.Close()
	}
	if dataChannel != nil {
		_ = dataChannel.Close()
	}
	if peerConnection != nil {
		// Pion sends the DTLS close_notify here, while UDP is still open.
		// This notifies the peer in both data channel and media stream modes.
		_ = peerConnection.Close()
	}

	// Neither sendMediaTrack nor receiveMediaTrack have a Close operation.

	if sendMediaTrackRTP != nil {
		_ = sendMediaTrackRTP.Stop()
	}
	if mediaTrackReliabilityLayer != nil {
		_ = mediaTrackReliabilityLayer.Close()
	}

	forceClose.Stop()
	closeUDP()

	// Keep the mapping available for closing packets. Release it after UDP
	// cleanup so router I/O cannot consume the forceClose grace period.
	if portMapper != nil {
		portMapper.close()
	}

	return nil
}

func (conn *webRTCConn) IsClosed() bool {
	return atomic.LoadInt32(&conn.isClosed) == 1
}

func (conn *webRTCConn) Read(p []byte) (int, error) {

	if len(p) == 0 {
		return 0, nil
	}

	if !conn.config.UseMediaStreams {
		// Data channel mode.
		n, err := conn.readDataChannel(p)
		return n, errors.TraceReader(err)
	}

	if conn.mediaTrackReliabilityLayer != nil {
		// Media stream mode with reliability layer.
		n, err := conn.mediaTrackReliabilityLayer.Read(p)
		return n, errors.TraceReader(err)
	}

	// Media stream mode without reliability layer.
	n, err := conn.readMediaTrack(p)
	return n, errors.TraceReader(err)
}

func (conn *webRTCConn) Write(p []byte) (int, error) {

	if !conn.config.UseMediaStreams {
		// Data channel mode.
		n, err := conn.writeDataChannelMessage(p, false)
		return n, errors.Trace(err)
	}

	if conn.mediaTrackReliabilityLayer != nil {
		// Media stream mode with reliability layer.
		n, err := conn.mediaTrackReliabilityLayer.Write(p)
		return n, errors.Trace(err)
	}

	// Media stream mode without reliability layer.
	n, err := conn.writeMediaTrackPacket(p, false)
	return n, errors.Trace(err)
}

func (conn *webRTCConn) LocalAddr() net.Addr {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	// This is the local UDP socket address, not the external, public address.
	return conn.udpConn.LocalAddr()
}

func (conn *webRTCConn) RemoteAddr() net.Addr {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	// Not supported.
	return nil
}

func (conn *webRTCConn) SetDeadline(t time.Time) error {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	return errors.TraceNew("not supported")
}

func (conn *webRTCConn) SetReadDeadline(t time.Time) error {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	if conn.IsClosed() {
		return errors.TraceNew("closed")
	}

	if conn.config.UseMediaStreams {

		// This is the same workaround used and documented in
		// mediaTrackPacketConn.SetReadDeadline.
		//
		// As in mediaTrackPacketConn, this assumes that SetReadDeadline is
		// called only in the terminating quic-go case.

		go func() {
			_ = conn.Close()
		}()
	}

	readDeadliner, ok := conn.dataChannelConn.(datachannel.ReadDeadliner)
	if !ok {
		return errors.TraceNew("no data channel")
	}

	return readDeadliner.SetReadDeadline(t)
}

func (conn *webRTCConn) SetWriteDeadline(t time.Time) error {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	return errors.TraceNew("not supported")
}

// GetMetrics implements the common.MetricsSource interface and returns log
// fields detailing the WebRTC dial parameters.
func (conn *webRTCConn) GetMetrics() common.LogFields {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	logFields := make(common.LogFields)

	logFields.Add(conn.iceCandidatePairMetrics)

	useMediaStreams := "0"
	if conn.config.UseMediaStreams {
		useMediaStreams = "1"
	}
	logFields["inproxy_webrtc_use_media_streams"] = useMediaStreams

	logFields["inproxy_webrtc_padded_messages_sent"] = atomic.LoadInt32(&conn.paddedMessagesSent)
	logFields["inproxy_webrtc_padded_messages_received"] = atomic.LoadInt32(&conn.paddedMessagesReceived)
	logFields["inproxy_webrtc_decoy_messages_sent"] = atomic.LoadInt32(&conn.decoyMessagesSent)
	logFields["inproxy_webrtc_decoy_messages_received"] = atomic.LoadInt32(&conn.decoyMessagesReceived)

	return logFields
}

func (conn *webRTCConn) onConnectionStateChange(state webrtc.PeerConnectionState) {

	switch state {
	case webrtc.PeerConnectionStateConnected:

		if conn.config.UseMediaStreams {

			// webrtc.PeerConnectionStateConnected is received once the DTLS
			// connection is established. At this point, media track data may
			// be sent. In media stream mode, unblock AwaitForReadyToProxy to
			// allow peers to start sending data. In data channel mode, wait
			// and signal in onDataChannelOpen.

			conn.readyToProxyOnce.Do(func() { close(conn.readyToProxySignal) })
		}

	case webrtc.PeerConnectionStateDisconnected,
		webrtc.PeerConnectionStateFailed,
		webrtc.PeerConnectionStateClosed:

		// Close the WebRTCConn when the connection is no longer connected. Close
		// will lock conn.mutex, so do not aquire the lock here.
		//
		// Currently, ICE Restart is not used, and there is no transition from
		// Disconnected back to Connected.

		conn.Close()
	}

	conn.config.Logger.WithTraceFields(common.LogFields{
		"state": state.String(),
	}).Debug("peer connection state changed")
}

func (conn *webRTCConn) onICECandidate(candidate *webrtc.ICECandidate) {
	if candidate == nil {
		return
	}

	conn.config.Logger.WithTraceFields(common.LogFields{
		"candidate": candidate.String(),
	}).Debug("new ICE candidate")
}

func (conn *webRTCConn) onICEBindingRequest(m *stun.Message, local, remote ice.Candidate, pair *ice.CandidatePair) bool {

	// SetICEBindingRequestHandler is used to hook onICEBindingRequest into
	// STUN bind events for logging. The return values is always false as
	// this callback makes no adjustments to ICE candidate selection. When
	// the data channel or media track tunnel has already opened, skip
	// logging events, as this callback appears to be invoked for keepalive
	// pings.

	if local == nil || remote == nil {
		return false
	}

	select {
	case <-conn.readyToProxySignal:
		return false
	default:
	}

	conn.config.Logger.WithTraceFields(common.LogFields{
		"local_candidate":  local.String(),
		"remote_candidate": remote.String(),
	}).Debug("new ICE STUN binding request")

	return false
}

func (conn *webRTCConn) onICEConnectionStateChange(state webrtc.ICEConnectionState) {

	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	conn.config.Logger.WithTraceFields(common.LogFields{
		"state": state.String(),
	}).Debug("ICE connection state changed")
}

func (conn *webRTCConn) onICEGatheringStateChange(state webrtc.ICEGatheringState) {

	conn.config.Logger.WithTraceFields(common.LogFields{
		"state": state.String(),
	}).Debug("ICE gathering state changed")
}

func (conn *webRTCConn) onNegotiationNeeded() {

	conn.config.Logger.WithTrace().Debug("negotiation needed")
}

func (conn *webRTCConn) onSignalingStateChange(state webrtc.SignalingState) {

	conn.config.Logger.WithTraceFields(common.LogFields{
		"state": state.String(),
	}).Debug("signaling state changed")
}

func (conn *webRTCConn) onDataChannel(dataChannel *webrtc.DataChannel) {

	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	conn.setDataChannel(dataChannel)

	conn.config.Logger.WithTraceFields(common.LogFields{
		"label": dataChannel.Label(),
		"ID":    dataChannel.ID(),
	}).Debug("new data channel")
}

func (conn *webRTCConn) onMediaTrack(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {

	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	conn.receiveMediaTrack = track
	close(conn.receiveMediaTrackOpenedSignal)

	conn.config.Logger.WithTraceFields(common.LogFields{
		"ID":           track.ID(),
		"payload_type": track.Kind().String(),
	}).Info("media track open")
}

func (conn *webRTCConn) onDataChannelOpen() {

	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	dataChannelConn, err := conn.dataChannel.Detach()
	if err == nil {
		conn.dataChannelConn = dataChannelConn

		// TODO: can a data channel be connected, disconnected, and then
		// reestablished in one session?

		conn.readyToProxyOnce.Do(func() { close(conn.readyToProxySignal) })
	}

	conn.config.Logger.WithTraceFields(common.LogFields{
		"detachError": err,
	}).Info("data channel open")
}

func (conn *webRTCConn) onDataChannelClose() {

	// Close the WebRTCConn when the data channel is closed. Close will lock
	// conn.mutex, so do not aquire the lock here.
	conn.Close()

	conn.config.Logger.WithTrace().Info("data channel closed")
}

func (conn *webRTCConn) readDataChannel(p []byte) (int, error) {
	for {

		n, err := conn.readDataChannelMessage(p)
		if err != nil || n > 0 {
			return n, errors.TraceReader(err)
		}

		// A decoy message was read; discard and read again.
	}
}

func (conn *webRTCConn) readDataChannelMessage(p []byte) (int, error) {

	if conn.IsClosed() {
		return 0, errors.TraceNew("closed")
	}

	// Don't hold this lock, or else concurrent Writes will be blocked.
	conn.mutex.Lock()
	dataChannelConn := conn.dataChannelConn
	conn.mutex.Unlock()

	if dataChannelConn == nil {
		return 0, errors.TraceNew("no data channel")
	}

	// The input read buffer, p, may not be the same length as the message
	// read from the data channel. Buffer the read message if another Read
	// call is necessary to consume it. As per https://pkg.go.dev/io#Reader,
	// dataChannelConn bytes read are processed even when
	// dataChannelConn.Read returns an error; the error value is stored and
	// returned with the Read call that consumes the end of the message buffer.

	conn.readMutex.Lock()
	defer conn.readMutex.Unlock()

	if conn.readOffset == conn.readLength {
		n, err := dataChannelConn.Read(conn.readBuffer)
		conn.readOffset = 0
		conn.readLength = n
		conn.readError = err

		if conn.readLength == 0 && conn.readError != nil {
			// No bytes were read, so return the error immediately.
			return 0, errors.TraceReader(err)
		}

		// Skip over padding.

		if conn.readLength > 0 && !conn.peerPaddingDone {

			paddingSize, n := binary.Varint(conn.readBuffer[0:conn.readLength])

			if (paddingSize == 0 && n <= 0) || paddingSize > int64(conn.readLength-n) {
				if conn.readError == nil {
					return 0, errors.Tracef(
						"invalid padding: %d, %d, %d,", n, paddingSize, conn.readLength)
				}
				return 0, errors.Tracef(
					"invalid padding: %d, %d, %d, %w",
					n, paddingSize, conn.readLength, conn.readError)
			}

			if paddingSize < 0 {

				// When the padding header indicates a padding size of -1, the
				// peer is indicating that padding is done. Subsequent
				// messages will have no padding header or padding bytes.

				conn.peerPaddingDone = true
				conn.readOffset += n

			} else {

				conn.readOffset += n + int(paddingSize)

				if conn.readOffset == conn.readLength {
					atomic.AddInt32(&conn.decoyMessagesReceived, 1)
				} else if paddingSize > 0 {
					atomic.AddInt32(&conn.paddedMessagesReceived, 1)
				}
			}
		}
	}

	n := copy(p, conn.readBuffer[conn.readOffset:conn.readLength])
	conn.readOffset += n

	var err error
	if conn.readOffset == conn.readLength {
		err = conn.readError
	}

	// When decoy messages are enabled, periodically respond to an incoming
	// messages with an immediate outbound decoy message. This is similar to
	// the design here:
	// https://github.com/Psiphon-Labs/psiphon-tunnel-core/blob/c4f6a593a645db4479a7032a9e97d3c0b905cdfc/psiphon/common/quic/obfuscator.go#L361-L409
	//
	// writeDataChannelMessage handles conn.decoyMessageCount, which is
	// synchronized with conn.WriteMutex, as well as other specific logic.
	// Here we just signal writeDataChannelMessage based on the read event.
	//
	// When the data channel already has buffered writes in excess of a decoy
	// message size, the writeDataChannelMessage skips the decoy message and
	// returns without blocking, so Read calls will not block.

	if !conn.decoyDone.Load() {
		_, _ = conn.writeDataChannelMessage(nil, true)
	}

	return n, errors.TraceReader(err)
}

func (conn *webRTCConn) writeDataChannelMessage(p []byte, decoy bool) (int, error) {

	if p != nil && decoy {
		return 0, errors.TraceNew("invalid write parameters")
	}

	// pion/sctp doesn't handle 0-byte writes correctly, so drop/skip at this level.
	//
	// Testing shows that the SCTP connection stalls after a 0-byte write. In
	// the pion/sctp implementation,
	// https://github.com/pion/sctp/blob/v1.8.8/stream.go#L254-L278 and
	// https://github.com/pion/sctp/blob/v1.8.8/stream.go#L280-L336, it
	// appears that a zero-byte write won't send an SCTP messages but does
	// increment a sequence number.

	if len(p) == 0 && !decoy {
		return 0, nil
	}

	if conn.IsClosed() {
		return 0, errors.TraceNew("closed")
	}

	// Don't hold this lock, or else concurrent Reads will be blocked.
	conn.mutex.Lock()
	dataChannel := conn.dataChannel
	dataChannelConn := conn.dataChannelConn
	conn.mutex.Unlock()

	if dataChannel == nil || dataChannelConn == nil {
		return 0, errors.TraceNew("no data channel")
	}

	bufferedAmount := dataChannel.BufferedAmount()

	// Only proceed with a decoy message when no pending writes are buffered.
	//
	// This check is made before acquiring conn.writeMutex so that, in most
	// cases, writeMessage won't block Read calls when a concurrent Write is
	// holding conn.writeMutex and potentially blocking on flow control.
	// There's still a chance that this test passes, and a concurrent Write
	// arrives at the same time.

	if decoy && bufferedAmount > 0 {
		return 0, nil
	}

	conn.writeMutex.Lock()
	defer conn.writeMutex.Unlock()

	writeSize := len(p)

	// Determine padding size and padding header size.

	doPadding := false
	paddingSize := 0
	var paddingHeader [binary.MaxVarintLen32]byte
	paddingHeaderSize := 0

	if decoy {

		if conn.decoyMessageCount < 1 {
			return 0, nil
		}

		if !conn.trafficShapingPRNG.FlipWeightedCoin(
			conn.config.TrafficShapingParameters.DecoyMessageProbability) {
			return 0, nil
		}

		conn.decoyMessageCount -= 1

		decoySize := conn.trafficShapingPRNG.Range(
			conn.config.TrafficShapingParameters.MinDecoySize,
			conn.config.TrafficShapingParameters.MaxDecoySize)

		// When sending a decoy message, the entire message is padding.

		doPadding = true
		paddingSize = decoySize

		if conn.decoyMessageCount == 0 {

			// Set the shared flag that readMessage uses to stop invoking
			// writeMessage for decoy events.

			conn.decoyDone.Store(true)
		}

	} else if conn.paddedMessageCount > 0 {

		// Add padding to a normal write.

		conn.paddedMessageCount -= 1

		doPadding = true
		paddingSize = prng.Range(
			conn.config.TrafficShapingParameters.MinPaddingSize,
			conn.config.TrafficShapingParameters.MaxPaddingSize)

	} else if conn.decoyMessageCount > 0 {

		// Padding normal messages is done, but there are still outstanding
		// decoy messages, so add a padding header indicating padding size 0
		// to this normal message.

		doPadding = true
		paddingSize = 0

	} else if !conn.trafficShapingDone {

		doPadding = true

		if conn.config.ReliableTransport {

			// Reliable data channels deliver messages in order, so send a
			// special padding header with padding size -1, signaling that no
			// subsequent messages will contain a padding header.

			paddingSize = -1

		} else {

			// Limitation: in this mode, the padding header is always sent.
			// Unreliable data channel messages may be lost or delivered out
			// of order. Continue sending a zero padding header, since a -1
			// header could otherwise be lost or delivered after a subsequent
			// unpadded message. Since trafficShapingDone is never set in
			// this mode, the allocation and copy overhead associated with
			// trafficShapingBuffer is permanent.
			//
			// Potential future enhancement: in a new negotiated protocol
			// version, use SCTP PPIDs to distinguish padded binary messages
			// from unpadded string messages. This would eliminate the ongoing
			// one byte padding header without relying on message ordering.

			paddingSize = 0
		}

	}

	if doPadding {

		if paddingSize > 0 {

			// Reduce, if necessary, to stay within the maximum data channel
			// message size. This is not expected to happen for the io.Copy use
			// case, with 32K message size, plus reasonable padding sizes.

			if writeSize+binary.MaxVarintLen32+paddingSize > dataChannelMaxMessageSize {
				paddingSize -= (writeSize + binary.MaxVarintLen32 + paddingSize) - dataChannelMaxMessageSize
				if paddingSize < 0 {
					paddingSize = 0
				}
			}

			// Add padding overhead to total writeSize before the flow control check.

			writeSize += paddingSize
		}

		paddingHeaderSize = binary.PutVarint(paddingHeader[:], int64(paddingSize))
		writeSize += paddingHeaderSize
	}

	// Limitation: when a padding header is attached a write of len(p) exactly
	// dataChannelMaxMessageSize fails this check. In practice, writes don't
	// exceed 32K (io.Copy) or 65507 (maximum UDP payload) bytes.

	if writeSize > dataChannelMaxMessageSize {
		return 0, errors.TraceNew("write too large")
	}

	// Flow control is required to ensure that Write calls don't result in
	// unbounded buffering in pion/webrtc. Use similar logic and the same
	// buffer size thresholds as the pion sample code.
	//
	// https://github.com/pion/webrtc/tree/master/examples/data-channels-flow-control#when-do-we-need-it:
	// > Send or SendText methods are called on DataChannel to send data to
	// > the connected peer. The methods return immediately, but it does not
	// > mean the data was actually sent onto the wire. Instead, it is
	// > queued in a buffer until it actually gets sent out to the wire.
	// >
	// > When you have a large amount of data to send, it is an application's
	// > responsibility to control the buffered amount in order not to
	// > indefinitely grow the buffer size to eventually exhaust the memory.

	// If the pion write buffer is too full, wait for a signal that sufficient
	// write data has been consumed before writing more.
	if !conn.IsClosed() && bufferedAmount+uint64(writeSize) > dataChannelMaxBufferedAmount {
		select {
		case <-conn.dataChannelWriteBufferSignal:
		case <-conn.closedSignal:
			return 0, errors.TraceNew("connection has closed")
		}
	}

	if conn.trafficShapingDone {

		// When traffic shaping is done, p is written directly without the
		// additional trafficShapingBuffer copy.

		// Limitation: if len(p) > 65536, the dataChannelConn.Write will fail. In
		// practise, this is not expected to happen with typical use cases such
		// as io.Copy, which uses a 32K buffer.
		n, err := dataChannelConn.Write(p)

		return n, errors.Trace(err)
	}

	conn.trafficShapingBuffer.Reset()
	conn.trafficShapingBuffer.Write(paddingHeader[:paddingHeaderSize])
	if paddingSize > 0 {
		conn.trafficShapingBuffer.Write(prng.Bytes(paddingSize))
	}
	conn.trafficShapingBuffer.Write(p)

	// Limitation: see above; len(p) + padding must be <= 65536.
	_, err := dataChannelConn.Write(conn.trafficShapingBuffer.Bytes())

	if decoy {
		atomic.AddInt32(&conn.decoyMessagesSent, 1)
	} else if doPadding && paddingSize > 0 {
		atomic.AddInt32(&conn.paddedMessagesSent, 1)
	}

	if conn.paddedMessageCount == 0 && conn.decoyMessageCount == 0 && paddingSize == -1 {

		// Set flag indicating -1 padding size was sent and release traffic
		// shaping resources.

		conn.trafficShapingDone = true
		conn.trafficShapingPRNG = nil
		conn.trafficShapingBuffer = nil
	}

	return len(p), errors.Trace(err)
}

// GetQUICMaxPacketSizeAdjustment returns the value to be specified in
// Psiphon's quic-go configuration ClientMaxPacketSizeAdjustment
// ServerMaxPacketSizeAdjustment fields. Psiphon's quic-go max packet size
// adjustment reduces the QUIC payload to accomodate overhead from
// obfuscation, as in Obfuscated QUIC. In the in-proxy case, the same
// mechanism is used to ensure that QUIC packets fit within the space
// available for SRTP packet payloads, allowing for the overhead of the RTP
// packet. Beyond that allowance, the adjustment is tuned to produce SRTP
// packets that match common SRTP traffic with maximum packet sizes of 1200
// bytes, excluding IP and UDP headers.
//
// INPROXY-QUIC-OSSH must apply GetQUICMaxPacketSizeAdjustment on both the
// client and server side. In addition, the client must disable
// DisablePathMTUDiscovery.
func GetQUICMaxPacketSizeAdjustment() int {

	// Limitations:
	//
	// - For INPROXY-QUIC-OSSH, the second hop egressing from the proxy is
	//   identical regardless of whether the 1st hop uses data channel mode
	//   or media stream mode. Currently, the INPROXY-QUIC-OSSH server won't
	//   be able to distinguish, early enough, between the modes used by the
	//   1st hop. In order to conform with the required adustment for media
	//   stream mode, the server must always apply the adjustment. This
	//   reduction in QUIC packet size may impact the performance of data
	//   channel mode. Furthermore, the lower maximum QUIC packet size is
	//   directly observable on the 2nd hop.

	// common/quic.MAX_PRE_DISCOVERY_PACKET_SIZE = 1280
	quicMTU := 1280
	targetMTUAdjustment := quicMTU - mediaTrackMaxUDPPayloadLength
	if targetMTUAdjustment < 0 {
		targetMTUAdjustment = 0
	}

	adjustment := targetMTUAdjustment + mediaTrackRTPPacketOverhead
	if adjustment < 0 {
		adjustment = 0
	}

	return adjustment
}

func (conn *webRTCConn) readMediaTrack(p []byte) (int, error) {
	for {

		n, err := conn.readMediaTrackPacket(p)
		if err != nil || n > 0 {
			return n, errors.TraceReader(err)
		}

		// A decoy message was read; discard and read again.
	}
}

func (conn *webRTCConn) readMediaTrackPacket(p []byte) (int, error) {

	// Await opening the peer's media track, the OnTrack event. This
	// synchronization is necessary since AwaitReadyToProxy returns before
	// receiving a media track packet from the peer, which triggers OnTrack.

	select {
	case <-conn.receiveMediaTrackOpenedSignal:
	case <-conn.closedSignal:
		return 0, errors.TraceNew("closed")
	}

	if conn.IsClosed() {
		return 0, errors.TraceNew("closed")
	}

	// Don't hold this lock, or else concurrent Writes will be blocked.
	conn.mutex.Lock()
	receiveMediaTrack := conn.receiveMediaTrack
	conn.mutex.Unlock()

	if receiveMediaTrack == nil {
		return 0, errors.TraceNew("no media track")
	}

	conn.readMutex.Lock()
	defer conn.readMutex.Unlock()

	// Use the lower-level Read and Unmarshal functions to avoid per-call allocations
	// performed by the higher-level ReadRTP.

	n, _, err := receiveMediaTrack.Read(conn.readBuffer)
	if err != nil {
		return 0, errors.TraceReader(err)
	}
	err = conn.receiveMediaTrackPacket.Unmarshal(conn.readBuffer[:n])
	if err != nil {
		return 0, errors.Trace(err)
	}

	payload := conn.receiveMediaTrackPacket.Payload

	if len(payload) < 1 {
		return 0, errors.TraceNew("invalid padding")
	}

	// Read the padding header byte, which is always present (see comment in
	// writeMediaTrackPacket).

	paddingSize := int(payload[0])

	if paddingSize == 255 {
		// When the header is 255, this is a decoy packet with no application
		// payload. Discard the entire packet. Return n = 0 bytes read, and
		// the caller will read again.
		return 0, nil
	}

	if len(payload) < 1+paddingSize {
		return 0, errors.Tracef("invalid padding: %d < %d", len(payload), 1+paddingSize)
	}

	payload = payload[1+paddingSize:]

	// Unlike the data channel case, there is no carry over data left in
	// conn.readBuffer between readMediaTrackPacket calls: the entire packet
	// payload must be read in this one call.

	if len(p) < len(payload) {
		return 0, errors.Tracef("read buffer too short: %d < %d", len(p), len(payload))
	}

	copy(p, payload)

	// When decoy messages are enabled, periodically respond to an incoming
	// messages with an immediate outbound decoy message.
	//
	// writeMediaTrackPacket handles conn.decoyMessageCount, which is
	// synchronized with conn.WriteMutex, as well as other specific logic.
	// Here we just signal writeDataChannelMessage based on the read event.

	if !conn.decoyDone.Load() {
		_, _ = conn.writeMediaTrackPacket(nil, true)
	}

	return len(payload), nil
}

func (conn *webRTCConn) writeMediaTrackPacket(p []byte, decoy bool) (int, error) {

	if p != nil && decoy {
		return 0, errors.TraceNew("invalid write parameters")
	}

	if conn.IsClosed() {
		return 0, errors.TraceNew("closed")
	}

	// Don't hold this lock, or else concurrent Writes will be blocked.
	conn.mutex.Lock()
	sendMediaTrack := conn.sendMediaTrack
	conn.mutex.Unlock()

	if sendMediaTrack == nil {
		return 0, errors.TraceNew("no media track")
	}

	conn.writeMutex.Lock()
	defer conn.writeMutex.Unlock()

	// Packet writes can't be split.

	maxRTPPayloadLength := mediaTrackMaxRTPPayloadLength
	if len(p) > maxRTPPayloadLength {
		return 0, errors.Tracef("write too large: %d > %d", len(p), maxRTPPayloadLength)
	}

	// Determine padding size and padding header size.

	// Limitation: unlike the data channel in reliable transport mode, the
	// padding header is always sent. Media stream packets may be lost or
	// reordered, so each packet is framed independently and always includes
	// a padding header. Unlike data channel padding, the header size is
	// fixed, not a varint. The fixed QUIC max packet size adjustment
	// accounts for this always-present byte. To limit the overhead, and
	// because the maximum SRTP payload size is much smaller than the maximum
	// data channel message size, the padding is limited to 254 bytes,
	// represented with a 1 byte header. The value 255 is reserved to signal
	// that the entire packet is a decoy packet.

	conn.trafficShapingBuffer.Reset()

	if decoy {

		if conn.decoyMessageCount < 1 {
			return 0, nil
		}

		if !conn.trafficShapingPRNG.FlipWeightedCoin(
			conn.config.TrafficShapingParameters.DecoyMessageProbability) {
			return 0, nil
		}

		conn.decoyMessageCount -= 1

		// When sending a decoy message, the entire message is padding, and
		// the padding can be up to the full packet size.
		//
		// Note that the actual decoy payload size is decoySize+1, including
		// the padding header.

		decoySize := conn.trafficShapingPRNG.Range(
			conn.config.TrafficShapingParameters.MinDecoySize,
			conn.config.TrafficShapingParameters.MaxDecoySize)

		if decoySize > maxRTPPayloadLength-1 {
			// Ensure there's space for the 1 byte padding header.
			decoySize = maxRTPPayloadLength - 1
		}

		// Set the padding header to 255, which indicates a decoy packet.
		conn.trafficShapingBuffer.WriteByte(255)
		if decoySize > 0 {
			conn.trafficShapingBuffer.Write(prng.Bytes(decoySize))
		}

		if conn.decoyMessageCount == 0 {
			// Set the shared flag that readMessage uses to stop invoking
			// writeMessage for decoy events.
			conn.decoyDone.Store(true)
		}

	} else {

		// Add padding to a normal write.

		paddingSize := 0

		if conn.paddedMessageCount > 0 {

			paddingSize = prng.Range(
				conn.config.TrafficShapingParameters.MinPaddingSize,
				conn.config.TrafficShapingParameters.MaxPaddingSize)

			if paddingSize > 254 {
				// The maximum padding size is 254.
				paddingSize = 254
			}
			if len(p)+1+paddingSize > maxRTPPayloadLength {
				paddingSize -= (len(p) + 1 + paddingSize) - maxRTPPayloadLength
			}
			if paddingSize < 0 {
				paddingSize = 0
			}

			conn.paddedMessageCount -= 1
		}

		conn.trafficShapingBuffer.WriteByte(byte(paddingSize))
		if paddingSize > 0 {
			conn.trafficShapingBuffer.Write(prng.Bytes(paddingSize))
		}
		conn.trafficShapingBuffer.Write(p)
	}

	paddedPayload := conn.trafficShapingBuffer.Bytes()

	// Sanity check, in case there's a bug in the padding logic above; +1 here
	// is the padding header.
	if len(paddedPayload) > maxRTPPayloadLength+1 {
		return 0, errors.Tracef("write too large: %d > %d", len(paddedPayload), maxRTPPayloadLength)
	}

	// Send the RTP packet.

	// Dynamic plaintext RTP header values are set here: the sequence number
	// is set when sending the packet; Marker is set if this packet completes
	// the current video frame; the timestamp, initialized in
	// newWebRTCConn, is updated once payload equivalent to a complete
	// video "frame" has been sent. See the "Plaintext RTP header fields"
	// comment in newWebRTCConn.

	conn.sendMediaTrackPacket.Marker = len(paddedPayload) >= conn.sendMediaTrackRemainingFrameSize
	conn.sendMediaTrackPacket.SequenceNumber = conn.sendMediaTrackSequencer.NextSequenceNumber()
	conn.sendMediaTrackPacket.Payload = paddedPayload
	err := sendMediaTrack.WriteRTP(conn.sendMediaTrackPacket)
	if err != nil {
		return 0, errors.Trace(err)
	}

	conn.sendMediaTrackRemainingFrameSize -= len(paddedPayload)
	if conn.sendMediaTrackRemainingFrameSize <= 0 {
		conn.sendMediaTrackPacket.Timestamp += uint32(conn.sendMediaTrackTimestampTick)
		conn.sendMediaTrackRemainingFrameSize = prng.Range(conn.sendMediaTrackFrameSizeRange[0], conn.sendMediaTrackFrameSizeRange[1])
	}

	return len(p), nil
}

func (conn *webRTCConn) addRTPReliabilityLayer(ctx context.Context) error {

	// Add a QUIC layer over the SRTP packet flow to provide reliable delivery
	// and ordering. The proxy runs a QUIC server and the client runs a QUIC
	// client that connects to the proxy's server. As all of the QUIC traffic
	// is encapsulated in the secure SRTP layer.

	// Wrap the RTP track read and write operations in a mediaTrackPacketConn
	// provides the net.PacketConn interface required by quic-go. There is no
	// Close-on-error for mediaTrackPacketConn since it doesn't allocate or use
	// any resources.
	mediaTrackPacketConn := newMediaTrackPacketConn(conn)

	// Use the Psiphon QUIC obfuscated PSK mechanism to facilitate a faster
	// QUIC TLS handshake. QUIC client hello randomization is not used: it
	// may omit the PSK cipher suite, causing the proxy to reject the PSK
	// and perform a full handshake.

	var obfuscatedPSKKey [32]byte
	obfuscationSecret, err := deriveObfuscationSecret(
		conn.config.ClientRootObfuscationSecret, "in-proxy-RTP-QUIC-reliability-layer")
	if err != nil {
		return errors.Trace(err)
	}
	obfuscationSeed := prng.Seed(obfuscationSecret)
	copy(obfuscatedPSKKey[:], prng.NewPRNGWithSeed(&obfuscationSeed).Bytes(len(obfuscatedPSKKey)))

	// To effectively disable them, quic-go's idle timeouts and keep-alives
	// are initialized to the maximum possible duration. The higher-level
	// WebRTC connection will provide this functionality.
	maxDuration := time.Duration(math.MaxInt64)

	// Set the handshake timeout to align with the ctx deadline. Setting
	// HandshakeIdleTimeout to maxDuration causes the quic-go dial to fail.
	// Assumes ctx has a deadline.
	deadline, _ := ctx.Deadline()
	handshakeIdleTimeout := time.Until(deadline) / 2

	if conn.isOffer {

		// The client is a QUIC client.

		// Initialize the obfuscated PSK.
		// The cache key must not be common.TLS_NULL_SESSION_KEY.
		sessionCacheKey := "obfuscated-psk"
		sessionCache := common.WrapClientSessionCache(
			tls.NewLRUClientSessionCache(1), sessionCacheKey)
		obfuscatedSessionState, err := tls.NewObfuscatedClientSessionState(
			obfuscatedPSKKey, true, false)
		if err != nil {
			return errors.Trace(err)
		}
		sessionCache.Put(
			sessionCacheKey, tls.MakeClientSessionState(
				obfuscatedSessionState.SessionTicket,
				obfuscatedSessionState.Vers,
				obfuscatedSessionState.CipherSuite,
				obfuscatedSessionState.MasterSecret,
				obfuscatedSessionState.CreatedAt,
				obfuscatedSessionState.AgeAdd,
				obfuscatedSessionState.UseBy))

		// Offer only X25519. The default curve preferences include
		// X25519MLKEM768, and its key share makes the ClientHello larger
		// than necessary, given the prearranged PSK.
		tlsConfig := &tls.Config{
			InsecureSkipVerify:     true,
			InsecureSkipTimeVerify: true,
			NextProtos:             []string{"h3"},
			ServerName:             values.GetHostName(),
			ClientSessionCache:     sessionCache,
			CurvePreferences:       []tls.CurveID{tls.X25519},
		}

		maxPacketSizeAdjustment := GetQUICMaxPacketSizeAdjustment()

		// Set ClientMaxPacketSizeAdjustment to so that quic-go will produce
		// packets with a small enough max size to produce the overall target
		// packet MTU.
		quicConfig := &quic_go.Config{
			HandshakeIdleTimeout:          handshakeIdleTimeout,
			MaxIdleTimeout:                maxDuration,
			KeepAlivePeriod:               maxDuration,
			Versions:                      []quic_go.Version{0x1},
			ClientMaxPacketSizeAdjustment: maxPacketSizeAdjustment,
			DisablePathMTUDiscovery:       true,
		}

		deadline, ok := ctx.Deadline()
		if ok {
			quicConfig.HandshakeIdleTimeout = time.Until(deadline)
		}

		// Establish the QUIC connection with the server and open a single
		// data stream for relaying traffic.
		//
		// Limitation: although DialEarly is used, 0-RTT is not in effect.
		// The obfuscated PSK session state doesn't enable early data, so
		// the open stream message from the following OpenStreamSync call is
		// sent after the handshake completes.
		//
		// TODO: enable early data for the obfuscated PSK. There is no
		// replay concern with 0-RTT here, as the QUIC traffic is
		// encapsulated in the secure SRTP flow.

		quicConn, err := quic_go.DialEarly(
			ctx,
			mediaTrackPacketConn,
			mediaTrackPacketConn.remoteAddr,
			tlsConfig,
			quicConfig)
		if err != nil {
			return errors.Trace(err)
		}

		quicStream, err := quicConn.OpenStreamSync(ctx)
		if err != nil {
			// Ensure any background quic-go goroutines are stopped.
			_ = quicConn.CloseWithError(0, "")
			return errors.Trace(err)
		}

		conn.mediaTrackReliabilityLayer = &reliableConn{
			mediaTrackConn: mediaTrackPacketConn,
			quicConn:       quicConn,
			quicStream:     quicStream,
		}

		return nil

	} else {

		// The proxy is a QUIC server.

		// The certificate is used only when the client doesn't resume with
		// the obfuscated PSK, so it's generated on demand. It's not cached:
		// a client can force a full handshake, and a reused certificate
		// would let clients identify this proxy across connections.
		tlsConfig := &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				certificate, privateKey, _, err := common.GenerateWebServerCertificate(
					values.GetHostName(), true)
				if err != nil {
					return nil, errors.Trace(err)
				}
				tlsCertificate, err := tls.X509KeyPair(
					[]byte(certificate), []byte(privateKey))
				if err != nil {
					return nil, errors.Trace(err)
				}
				return &tlsCertificate, nil
			},
			NextProtos: []string{"h3"},
		}
		tlsConfig.SetSessionTicketKeys([][32]byte{
			obfuscatedPSKKey,
		})

		// Anti-probing via VerifyClientHelloRandom, for passthrough, is not
		// necessary here and is not initialized.
		quicConfig := &quic_go.Config{
			Allow0RTT:               true,
			HandshakeIdleTimeout:    handshakeIdleTimeout,
			MaxIdleTimeout:          maxDuration,
			KeepAlivePeriod:         maxDuration,
			MaxIncomingStreams:      1,
			MaxIncomingUniStreams:   -1,
			VerifyClientHelloRandom: nil,
			ServerMaxPacketSizeAdjustment: func(addr net.Addr) int {
				return GetQUICMaxPacketSizeAdjustment()
			},
		}

		quicTransport := &quic_go.Transport{
			Conn:                             mediaTrackPacketConn,
			DisableVersionNegotiationPackets: true,
		}

		quicListener, err := quicTransport.ListenEarly(tlsConfig, quicConfig)
		if err != nil {
			return errors.Trace(err)
		}

		// Accept the single expected QUIC client and its QUIC data stream.

		quicConn, err := quicListener.Accept(ctx)
		if err != nil {
			_ = quicTransport.Close()
			return errors.Trace(err)
		}

		quicStream, err := quicConn.AcceptStream(ctx)
		if err != nil {
			_ = quicConn.CloseWithError(0, "")
			_ = quicTransport.Close()
			return errors.Trace(err)
		}

		// Closing the quic-go Transport/Listener closes all client
		// connections, so retain the Transport for the duration of the
		// overall connection.
		conn.mediaTrackReliabilityLayer = &reliableConn{
			mediaTrackConn: mediaTrackPacketConn,
			quicTransport:  quicTransport,
			quicConn:       quicConn,
			quicStream:     quicStream,
		}

		return nil
	}
}

// incrementingIPv6Address provides successive, distinct IPv6 addresses from
// the 2001:db8::/32 range, reserved for documentation purposes as defined in
// RFC 3849. It will wrap after 2^96 calls.
type incrementingIPv6Address struct {
	mutex sync.Mutex
	ip    [12]byte
}

var uniqueIPv6Address incrementingIPv6Address

func (inc *incrementingIPv6Address) next() net.IP {
	inc.mutex.Lock()
	defer inc.mutex.Unlock()
	for i := 11; i >= 0; i-- {
		inc.ip[i]++
		if inc.ip[i] != 0 {
			break
		}
	}
	ip := make([]byte, 16)
	copy(ip[0:4], []byte{0x20, 0x01, 0x0d, 0xb8})
	copy(ip[4:16], inc.ip[:])
	return net.IP(ip)
}

// mediaTrackPacketConn provides the required net.PacketConn interface for
// quic-go to use to read and write packets to the RTP media track conn.
type mediaTrackPacketConn struct {
	webRTCConn *webRTCConn
	localAddr  net.Addr
	remoteAddr net.Addr
	isClosed   int32
}

func newMediaTrackPacketConn(conn *webRTCConn) *mediaTrackPacketConn {

	// Create distinct, artificial local/remote addrs for the synthetic
	// net.PacketConn.
	//
	// For its local operations, quic-go references local/remote addrs for the
	// net.PacketConns it uses. Furthermore, the quic-go server listener
	// currently uses a singleton multiplexer, connMultiplexer, which panics
	// if multiple conns with the same local addr are added. Since this is a
	// singleton, this panic occurs even when using distinct quic-go
	// listeners per conn.
	//
	// No actual network traffic is sent to these artificial addresses.

	ip := uniqueIPv6Address.next()
	localAddr := &net.UDPAddr{IP: ip, Port: 1}
	remoteAddr := &net.UDPAddr{IP: ip, Port: 2}

	return &mediaTrackPacketConn{
		webRTCConn: conn,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
}

func (conn *mediaTrackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {

	if atomic.LoadInt32(&conn.isClosed) == 1 {
		return 0, conn.remoteAddr, errors.TraceNew("closed")
	}

	n, err := conn.webRTCConn.readMediaTrack(p)
	return n, conn.remoteAddr, errors.TraceReader(err)
}

func (conn *mediaTrackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {

	if atomic.LoadInt32(&conn.isClosed) == 1 {
		return 0, errors.TraceNew("closed")
	}

	n, err := conn.webRTCConn.writeMediaTrackPacket(p, false)
	return n, errors.Trace(err)
}

func (conn *mediaTrackPacketConn) Close() error {
	if !atomic.CompareAndSwapInt32(&conn.isClosed, 0, 1) {
		return nil
	}
	return nil
}

func (conn *mediaTrackPacketConn) LocalAddr() net.Addr {
	return conn.localAddr
}

func (conn *mediaTrackPacketConn) SetDeadline(t time.Time) error {
	return errors.TraceNew("not supported")
}

func (conn *mediaTrackPacketConn) SetReadDeadline(t time.Time) error {

	// Workaround:
	//
	// When a quic-go DialEarly fails, it invokes Transport.Close. In turn,
	// Transport.Close calls this SetReadDeadline in order to interrupt any
	// blocked read. The underlying pion/webrtc.TrackRemote has a
	// SetReadDeadline. However, at this time webRTCConn.receiveMediaTrack
	// may be nil, and readMediaTrack may be blocking on
	// receiveMediaTrackOpenedSignal.
	//
	// In addition, as of v2.2.4, pion/transport/v2/packetio.Buffer.Read,
	// which underlies receiveMediaTrack.Read, isn't interrupted when
	// SetReadDeadline is update -- it only checks and applies the read
	// deadline once before blocking.
	//
	// Simply calling webRTCConn.Close unblocks both cases.
	//
	// Invoke in a goroutine to avoid a deadlock that would otherwise occur
	// when webRTCConn.Close is invoked directly, as it will call down to
	// mediaTrackPacketConn.SetReadDeadline via reliableConn.Close. The
	// webRTCConn.Close isClosed check ensures there isn't an endless loop of
	// calls.
	//
	// Assumes that mediaTrackPacketConn.SetReadDeadline is called only in
	// this terminating quic-go case.

	go func() {
		_ = conn.webRTCConn.Close()
	}()

	return nil
}

func (conn *mediaTrackPacketConn) SetWriteDeadline(t time.Time) error {
	return errors.TraceNew("not supported")
}

// reliableConn provides a reliable/ordered delivery layer on top of the media
// track RTP conn. This is implemented as a QUIC connection.
type reliableConn struct {
	mediaTrackConn *mediaTrackPacketConn
	quicTransport  *quic_go.Transport
	quicConn       quic_go.EarlyConnection
	quicStream     quic_go.Stream

	readMutex  sync.Mutex
	writeMutex sync.Mutex

	isClosed int32
}

func (conn *reliableConn) Read(b []byte) (int, error) {

	if atomic.LoadInt32(&conn.isClosed) == 1 {
		return 0, errors.TraceNew("closed")
	}

	// Add mutex to provide full net.Conn concurrency semantics.
	// https://github.com/lucas-clemente/quic-go/blob/9cc23135d0477baf83aa4715de39ae7070039cb2/stream.go#L64
	// "Read() and Write() may be called concurrently, but multiple calls to
	// "Read() or Write() individually must be synchronized manually."
	conn.readMutex.Lock()
	defer conn.readMutex.Unlock()

	n, err := conn.quicStream.Read(b)
	if quic.IsIETFErrorIndicatingClosed(err) {
		_ = conn.Close()
		err = io.EOF
	}
	return n, errors.TraceReader(err)
}

func (conn *reliableConn) Write(b []byte) (int, error) {

	if atomic.LoadInt32(&conn.isClosed) == 1 {
		return 0, errors.TraceNew("closed")
	}

	conn.writeMutex.Lock()
	defer conn.writeMutex.Unlock()

	n, err := conn.quicStream.Write(b)
	if quic.IsIETFErrorIndicatingClosed(err) {
		_ = conn.Close()
		if n == len(b) {
			err = nil
		}
	}
	return n, errors.Trace(err)
}

func (conn *reliableConn) Close() error {
	if !atomic.CompareAndSwapInt32(&conn.isClosed, 0, 1) {
		return nil
	}

	// Close mediaTrackConn first, or else quic-go's Close will attempt to
	// Write, which leads to deadlock between webRTCConn.writeMediaTrack and
	// webRTCConn.Close. The graceful QUIC close write will fail, but that's
	// not an issue.

	_ = conn.mediaTrackConn.Close()

	err := conn.quicConn.CloseWithError(0, "")
	if conn.quicTransport != nil {
		conn.quicTransport.Close()
	}
	return errors.Trace(err)
}

func (conn *reliableConn) LocalAddr() net.Addr {
	return conn.quicConn.LocalAddr()
}

func (conn *reliableConn) RemoteAddr() net.Addr {
	return conn.quicConn.RemoteAddr()
}

func (conn *reliableConn) SetDeadline(t time.Time) error {
	return conn.quicStream.SetDeadline(t)
}

func (conn *reliableConn) SetReadDeadline(t time.Time) error {
	return conn.quicStream.SetReadDeadline(t)
}

func (conn *reliableConn) SetWriteDeadline(t time.Time) error {
	return conn.quicStream.SetWriteDeadline(t)
}

// prepareSDPAddresses adjusts the SDP, pruning local network addresses,
// replacing the related addresses of candidates, and adding any port mapping
// as a host candidate.
func prepareSDPAddresses(
	encodedSDP []byte,
	errorOnNoCandidates bool,
	portMappingExternalAddr string,
	disableIPv6Candidates bool,
	allowPrivateIPAddressCandidates bool) ([]byte, *webRTCSDPMetrics, error) {

	modifiedSDP, metrics, err := processSDPAddresses(
		encodedSDP,
		errorOnNoCandidates,
		portMappingExternalAddr,
		disableIPv6Candidates,
		nil,
		false,
		common.GeoIPData{},
		allowPrivateIPAddressCandidates,
		false)
	return modifiedSDP, metrics, errors.Trace(err)
}

// filterSDPAddresses checks that the SDP does not contain an empty list of
// candidates, bogon candidates, or candidates outside of the country and ASN
// for the specified expectedGeoIPData. Invalid candidates are stripped and a
// filtered SDP is returned, with the related addresses of the remaining
// candidates replaced. When errorOnNoCandidates is true and no candidates
// remain, metrics are returned with an error and a nil SDP.
func filterSDPAddresses(
	encodedSDP []byte,
	errorOnNoCandidates bool,
	lookupGeoIP LookupGeoIP,
	allowGeoIPMismatchCandidates bool,
	expectedGeoIPData common.GeoIPData,
	allowPrivateIPAddressCandidates bool,
	filterPrivateIPAddressCandidates bool) ([]byte, *webRTCSDPMetrics, error) {

	filteredSDP, metrics, err := processSDPAddresses(
		encodedSDP,
		errorOnNoCandidates,
		"",
		false,
		lookupGeoIP,
		allowGeoIPMismatchCandidates,
		expectedGeoIPData,
		allowPrivateIPAddressCandidates,
		filterPrivateIPAddressCandidates)
	return filteredSDP, metrics, errors.Trace(err)
}

// isSingleSpaced indicates whether the only whitespace in value is single
// spaces between fields.
func isSingleSpaced(value string) bool {
	previousIsSpace := true
	for _, r := range value {
		if r == ' ' {
			if previousIsSpace {
				return false
			}
			previousIsSpace = true
			continue
		}
		if unicode.IsSpace(r) {
			return false
		}
		previousIsSpace = false
	}
	return !previousIsSpace
}

// replaceICECandidateRelatedAddress replaces any related address and port in
// an ICE candidate attribute value with the placeholder specified in RFC
// 8839 section 5.1. A value with no related address is returned unchanged.
func replaceICECandidateRelatedAddress(
	value string, isIPv6 bool) (string, error) {

	// Most candidates have no related address.

	if !strings.Contains(value, " raddr ") {
		return value, nil
	}

	// The fields are: foundation, component, transport, priority, address,
	// port, "typ", type; then, optionally, "raddr", related address,
	// "rport", related port; followed by any extensions.

	fields := strings.Split(value, " ")

	if len(fields) < 8 || fields[6] != "typ" {
		return "", errors.TraceNew("unexpected ICE candidate fields")
	}

	if len(fields) < 12 || fields[8] != "raddr" || fields[10] != "rport" {
		return "", errors.TraceNew("unexpected ICE candidate related address")
	}

	fields[9] = "0.0.0.0"
	if isIPv6 {
		fields[9] = "::"
	}
	fields[11] = "9"

	return strings.Join(fields, " "), nil
}

// webRTCSDPMetrics are network capability metrics values for an SDP.
type webRTCSDPMetrics struct {
	iceCandidateCount      int
	iceCandidateTypes      []ICECandidateType
	iceRegion              string
	iceASN                 string
	hasIPv4                bool
	hasIPv6                bool
	hasPrivateIP           bool
	filteredICECandidates  []string
	allowedGeoIPMismatches int
}

// processSDPAddresses is based on snowflake/common/util.StripLocalAddresses
// https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/blob/v2.5.1/common/util/util.go#L70-99
/*
              This file contains the license for "Snowflake"
     a free software project which provides a WebRTC pluggable transport.

================================================================================
Copyright (c) 2016, Serene Han, Arlo Breault
Copyright (c) 2019-2020, The Tor Project, Inc

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

  * Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

  * Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation and/or
other materials provided with the distribution.

  * Neither the names of the copyright owners nor the names of its
contributors may be used to endorse or promote products derived from this
software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
================================================================================

*/
func processSDPAddresses(
	encodedSDP []byte,
	errorOnNoCandidates bool,
	portMappingExternalAddr string,
	disableIPv6Candidates bool,
	lookupGeoIP LookupGeoIP,
	allowGeoIPMismatchCandidates bool,
	expectedGeoIPData common.GeoIPData,
	allowPrivateIPAddressCandidates bool,
	filterPrivateIPAddressCandidates bool) ([]byte, *webRTCSDPMetrics, error) {

	if portMappingExternalAddr != "" && lookupGeoIP != nil {
		// portMappingExternalAddr is used by prepareSDPAddresses and bypasses
		// GeoIP checks. GeoIP checks are used by filterSDPAddresses.
		return nil, nil, errors.TraceNew("unsupported")
	}

	var sessionDescription sdp.SessionDescription
	err := sessionDescription.Unmarshal(encodedSDP)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}

	candidateTypes := map[ICECandidateType]bool{}
	hasIPv4 := false
	hasIPv6 := false
	hasPrivateIP := false
	filteredCandidateReasons := make(map[string]int)
	allowedGeoIPMismatches := 0
	iceRegion := ""
	iceASN := ""
	recordedICEGeoIP := false

	var portMappingICECandidates []sdp.Attribute
	if portMappingExternalAddr != "" {

		// Prepare ICE candidate attibute pair for the port mapping, modeled
		// after the definition of host candidates.

		host, portStr, err := net.SplitHostPort(portMappingExternalAddr)
		if err != nil {
			return nil, nil, errors.Trace(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, nil, errors.Trace(err)
		}

		// Only IPv4 port mapping addresses are supported due to the
		// NewCandidateHost limitation noted below. It is expected that port
		// mappings will be IPv4, as NAT and IPv6 is not a typical combination.
		//
		// Skip the port mapping if the address doesn't appear to be a public,
		// routable IP address. There is no allowPrivateIPAddressCandidates
		// exception in this case, since the port mapping is not expected to
		// be a common LAN address that could be used in personal pairing mode.

		hostIP := net.ParseIP(host)
		if isUsablePortMappingIP(hostIP) {

			for _, component := range []webrtc.ICEComponent{webrtc.ICEComponentRTP, webrtc.ICEComponentRTCP} {

				// The candidate ID is generated and the priority and foundation
				// use the default for hosts.
				//
				// Limitation: NewCandidateHost initializes the networkType to
				// NetworkTypeUDP4, and this field is not-exported.
				// https://github.com/pion/ice/blob/6d301287654b05a36248842c278d58d501454bff/candidate_host.go#L27-L64

				iceCandidate, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
					Network:   "udp",
					Address:   host,
					Port:      port,
					Component: uint16(component),
				})
				if err != nil {
					return nil, nil, errors.Trace(err)
				}

				portMappingICECandidates = append(
					portMappingICECandidates,
					sdp.Attribute{Key: "candidate", Value: iceCandidate.Marshal()})
			}

			candidateTypes[ICECandidatePortMapping] = true
		}
	}

	candidateCount := len(portMappingICECandidates)

	for _, mediaDescription := range sessionDescription.MediaDescriptions {

		addPortMappingCandidates := len(portMappingICECandidates) > 0
		var attributes []sdp.Attribute
		for _, attribute := range mediaDescription.Attributes {

			// Insert the port mapping candidate either before the
			// first "a=candidate", or before "a=end-of-candidates"(there may
			// be no "a=candidate" attributes).

			if addPortMappingCandidates &&
				(attribute.IsICECandidate() || attribute.Key == sdp.AttrKeyEndOfCandidates) {

				attributes = append(attributes, portMappingICECandidates...)
				addPortMappingCandidates = false
			}

			if attribute.IsICECandidate() {

				// ICE candidate fields are separated by single spaces. Fail
				// the SDP when a candidate has any other whitespace, which
				// parsers may split differently, so that the candidate
				// checked here is the candidate that the peer parses.

				if !isSingleSpaced(attribute.Value) {
					return nil, nil, errors.TraceNew(
						"unexpected ICE candidate whitespace")
				}

				candidate, err := ice.UnmarshalCandidate(attribute.Value)
				if err != nil {
					return nil, nil, errors.Trace(err)
				}

				candidateIP := net.ParseIP(candidate.Address())

				if candidateIP == nil {
					return nil, nil, errors.TraceNew("unexpected non-IP")
				}

				candidateIsIPv4 := false
				candidateIsIPv6 := false
				if candidateIP.To4() != nil {
					candidateIsIPv4 = true
				} else {
					if disableIPv6Candidates {
						reason := fmt.Sprintf("disabled %s IPv6",
							candidate.Type().String())
						filteredCandidateReasons[reason] += 1
						continue
					}
					candidateIsIPv6 = true
				}

				// Strip non-routable bogons, including RFC 1918/4193 private
				// IP addresses. Same-LAN client/proxy hops are not expected
				// to be useful, and this also avoids unnecessary network traffic.
				//
				// Well-behaved clients and proxies should strip these values;
				// the broker enforces this with filtering.
				//
				// In personal pairing mode, private IP addresses are allowed,
				// as connection may be made between devices the same LAN and
				// not all routers support NAT hairpinning.

				candidateIsPrivateIP := candidateIP.IsPrivate()

				if !GetAllowBogonWebRTCConnections() &&
					!(candidateIsPrivateIP && allowPrivateIPAddressCandidates) &&
					common.IsBogonDestination(candidateIP) {

					version := "IPv4"
					if candidateIsIPv6 {
						version = "IPv6"
					}
					reason := fmt.Sprintf("bogon %s %s",
						candidate.Type().String(), version)
					filteredCandidateReasons[reason] += 1
					continue
				}

				// In personal pairing mode, filter out any private IP
				// addresses for which there is no corresponding local,
				// active interface. This avoids unnecessary network traffic.
				// This filtering option is applied post-broker exchange,
				// with the SDP received, via the broker, from the peer.

				if candidateIsPrivateIP && filterPrivateIPAddressCandidates {
					if !hasInterfaceForPrivateIPAddress(candidateIP) {
						continue
					}
				}

				// The broker will check that clients and proxies specify only
				// candidates that map to the same GeoIP country and ASN as
				// the client/proxy connection to the broker. This limits
				// misuse of candidates to connect to other locations.
				// Legitimate candidates will not all have the exact same IP
				// address, as there could be a mix of IPv4 and IPv6, as well
				// as potentially different NAT paths.
				//
				// For IPv6, only the ASN must match as IPv6 GeoIP country
				// data appears less reliable in practise.
				//
				// In some cases, legitimate clients and proxies may
				// unintentionally submit candidates with mismatching GeoIP.
				// This can occur, for example, when a STUN candidate is only
				// a partial hole punch through double NAT, and when internal
				// network addresses misuse non-private IP ranges (so are
				// technically not bogons). Instead of outright rejecting
				// SDPs containing unexpected GeoIP candidates, they are
				// instead stripped out and the resulting filtered SDP is
				// used.
				//
				// In personal pairing mode, mismatching GeoIP candidates are
				// allowed and peers are trusted to not misdirect each other
				// to arbitrary destinations. This enables modes such as
				// InproxyProxySplitUpstreamInterfaceName and broker
				// tunneling that cannot relay the original client IP.

				if lookupGeoIP != nil {
					candidateGeoIPData := lookupGeoIP(candidate.Address())

					mismatch := false
					if candidateIsIPv6 {
						mismatch = candidateGeoIPData.ASN != expectedGeoIPData.ASN
					} else {
						mismatch = candidateGeoIPData.Country != expectedGeoIPData.Country ||
							candidateGeoIPData.ASN != expectedGeoIPData.ASN
					}

					if mismatch {

						if allowGeoIPMismatchCandidates {
							allowedGeoIPMismatches += 1

							// Record the first non-private, mismatching ICE
							// candidate's GeoIP. Matching candidates are
							// skipped because they duplicate the peer's
							// broker-observed region.
							//
							// Limitation: in some circumstances, an SDP may
							// contain multiple non-private, mismatching
							// candidates with distinct GeoIP regions/ASNs;
							// only the first is recorded.
							if !recordedICEGeoIP && !candidateIsPrivateIP {
								iceRegion = candidateGeoIPData.Country
								iceASN = candidateGeoIPData.ASN
								recordedICEGeoIP = true
							}
						} else {
							version := "IPv4"
							if candidateIsIPv6 {
								version = "IPv6"
							}
							reason := fmt.Sprintf(
								"unexpected GeoIP %s %s: %s/%s",
								candidate.Type().String(),
								version,
								candidateGeoIPData.Country,
								candidateGeoIPData.ASN)
							filteredCandidateReasons[reason] += 1
							continue
						}
					}
				}

				// A server reflexive candidate has a related address, which
				// is the local address that the candidate was gathered
				// from. The related address is not dialed. Replace it with
				// the placeholder that RFC 8839 section 5.1 specifies, so
				// that the local address is not sent to the peer.
				//
				// This is done for all candidates, including in personal
				// pairing mode, where the local address may also be sent as
				// a host candidate.

				attribute.Value, err = replaceICECandidateRelatedAddress(
					attribute.Value, candidateIsIPv6)
				if err != nil {
					return nil, nil, errors.Trace(err)
				}

				if candidateIsIPv4 {
					hasIPv4 = true
				}
				if candidateIsIPv6 {
					hasIPv6 = true
				}
				if candidateIsPrivateIP {
					hasPrivateIP = true
				}

				// These types are not reported:
				// - CandidateTypeRelay: TURN servers are not used.
				// - CandidateTypePeerReflexive: this candidate type only
				//   emerges later in the connection process.

				switch candidate.Type() {
				case ice.CandidateTypeHost:
					candidateTypes[ICECandidateHost] = true
				case ice.CandidateTypeServerReflexive:
					candidateTypes[ICECandidateServerReflexive] = true
				}

				candidateCount += 1
			}

			attributes = append(attributes, attribute)
		}

		mediaDescription.Attributes = attributes
	}

	metrics := &webRTCSDPMetrics{
		iceCandidateCount:      candidateCount,
		iceRegion:              iceRegion,
		iceASN:                 iceASN,
		hasIPv4:                hasIPv4,
		hasIPv6:                hasIPv6,
		hasPrivateIP:           hasPrivateIP,
		allowedGeoIPMismatches: allowedGeoIPMismatches,
	}
	for candidateType := range candidateTypes {
		metrics.iceCandidateTypes = append(metrics.iceCandidateTypes, candidateType)
	}
	for reason, count := range filteredCandidateReasons {
		metrics.filteredICECandidates = append(metrics.filteredICECandidates,
			fmt.Sprintf("%s: %d", reason, count))
	}

	if errorOnNoCandidates && candidateCount == 0 {
		return nil, metrics, errors.TraceNew("no candidates")
	}

	encodedSDP, err = sessionDescription.Marshal()
	if err != nil {
		return nil, nil, errors.Trace(err)
	}

	return encodedSDP, metrics, nil
}

type pionLoggerFactory struct {
	logger       common.Logger
	stopLogging  func() bool
	debugLogging bool
}

func newPionLoggerFactory(
	logger common.Logger, stopLogging func() bool, debugLogging bool) *pionLoggerFactory {

	return &pionLoggerFactory{
		logger:       logger,
		stopLogging:  stopLogging,
		debugLogging: debugLogging,
	}
}

func (f *pionLoggerFactory) NewLogger(scope string) pion_logging.LeveledLogger {
	return newPionLogger(scope, f.logger, f.stopLogging, f.debugLogging)
}

// pionLogger wraps common.Logger and implements
// https://pkg.go.dev/github.com/pion/logging#LeveledLogger for passing into
// pion.
type pionLogger struct {
	scope        string
	logger       common.Logger
	stopLogging  func() bool
	debugLogging bool
	warnNoPairs  int32
}

func newPionLogger(
	scope string, logger common.Logger, stopLogging func() bool, debugLogging bool) *pionLogger {

	return &pionLogger{
		scope:        scope,
		logger:       logger,
		stopLogging:  stopLogging,
		debugLogging: debugLogging,
	}
}

func (l *pionLogger) Trace(msg string) {
	if l.stopLogging() || !l.debugLogging {
		return
	}
	l.logger.WithTrace().Debug(fmt.Sprintf("webRTC: %s: %s", l.scope, msg))
}

func (l *pionLogger) Tracef(format string, args ...interface{}) {
	if l.stopLogging() || !l.debugLogging {
		return
	}
	l.logger.WithTrace().Debug(fmt.Sprintf("webRTC: %s: %s", l.scope, fmt.Sprintf(format, args...)))
}

func (l *pionLogger) Debug(msg string) {
	if l.stopLogging() || !l.debugLogging {
		return
	}
	l.logger.WithTrace().Debug(fmt.Sprintf("[webRTC: %s: %s", l.scope, msg))
}

func (l *pionLogger) Debugf(format string, args ...interface{}) {
	if l.stopLogging() || !l.debugLogging {
		return
	}
	l.logger.WithTrace().Debug(fmt.Sprintf("webRTC: %s: %s", l.scope, fmt.Sprintf(format, args...)))
}

func (l *pionLogger) Info(msg string) {
	if l.stopLogging() {
		return
	}
	l.logger.WithTrace().Info(fmt.Sprintf("webRTC: %s: %s", l.scope, msg))
}

func (l *pionLogger) Infof(format string, args ...interface{}) {
	if l.stopLogging() {
		return
	}
	l.logger.WithTrace().Info(fmt.Sprintf("webRTC: %s: %s", l.scope, fmt.Sprintf(format, args...)))
}

func (l *pionLogger) Warn(msg string) {

	if l.stopLogging() {
		return
	}

	// To reduce diagnostic log noise, only log this message once per dial attempt.
	if msg == "Failed to ping without candidate pairs. Connection is not possible yet." &&
		!atomic.CompareAndSwapInt32(&l.warnNoPairs, 0, 1) {
		return
	}

	l.logger.WithTrace().Warning(fmt.Sprintf("webRTC: %s: %s", l.scope, msg))
}

func (l *pionLogger) Warnf(format string, args ...interface{}) {
	if l.stopLogging() {
		return
	}
	l.logger.WithTrace().Warning(fmt.Sprintf("webRTC: %s: %s", l.scope, fmt.Sprintf(format, args...)))
}

func (l *pionLogger) Error(msg string) {
	if l.stopLogging() {
		return
	}
	l.logger.WithTrace().Error(fmt.Sprintf("webRTC: %s: %s", l.scope, msg))
}

func (l *pionLogger) Errorf(format string, args ...interface{}) {
	if l.stopLogging() {
		return
	}
	l.logger.WithTrace().Error(fmt.Sprintf("webRTC: %s: %s", l.scope, fmt.Sprintf(format, args...)))
}

func hasInterfaceForPrivateIPAddress(IP net.IP) bool {

	if !IP.IsPrivate() {
		return false
	}

	// The anet package is used to work around net.Interfaces not working on
	// Android at this time: https://github.com/golang/go/issues/40569.
	//
	// Any errors are silently dropped; the caller will proceed without using
	// the input private IP; and equivalent anet calls are made in
	// pionNetwork.Interfaces, with errors logged.

	netInterfaces, err := anet.Interfaces()
	if err != nil {
		return false
	}

	for _, netInterface := range netInterfaces {
		// Note: don't exclude interfaces with the net.FlagPointToPoint flag,
		// which is set for certain mobile networks
		if netInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := anet.InterfaceAddrsByInterface(&netInterface)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			_, IPNet, err := net.ParseCIDR(addr.String())
			if err != nil {
				continue
			}
			if IPNet.Contains(IP) {
				return true
			}
		}
	}

	return false
}

// setDTLSHooks configures ClientHello and ServerHello randomization hooks
// on the pion SettingEngine based on the selected DTLS fingerprint.
func setDTLSHooks(
	settingEngine *webrtc.SettingEngine,
	dtlsFingerprint string,
	clientHelloSeed *prng.Seed,
	serverHelloSeed *prng.Seed,
) {
	if protocol.DTLSFingerprintIsRandomized(dtlsFingerprint) || dtlsFingerprint == "" {
		r := &randomize.RandomizedMessageClientHello{
			Seed:       clientHelloSeed,
			RandomALPN: true,
		}
		settingEngine.SetDTLSClientHelloMessageHook(r.Hook)
	} else {
		fpData, ok := getDTLSFingerprintData(dtlsFingerprint)
		if ok {
			m := &mimicry.MimickedClientHello{Seed: clientHelloSeed}
			if err := m.LoadFingerprint(fpData); err == nil {
				settingEngine.SetDTLSClientHelloMessageHook(m.Hook)
			}
		}
	}

	sh := &randomize.RandomizedMessageServerHello{Seed: serverHelloSeed}
	settingEngine.SetDTLSServerHelloMessageHook(sh.Hook)
}

// getDTLSFingerprintData maps Psiphon DTLS fingerprint names to covert-dtls
// fingerprint hex data. Psiphon fingerprint names are independent of the
// underlying implementation.
func getDTLSFingerprintData(dtlsFingerprint string) (fingerprints.ClientHelloFingerprint, bool) {
	switch dtlsFingerprint {
	case protocol.DTLS_FINGERPRINT_CHROME_138:
		return fingerprints.Chrome_linux_138_0_7204_157, true
	case protocol.DTLS_FINGERPRINT_FIREFOX_148:
		return fingerprints.Firefox_linux_stable_148_0_2, true
	default:
		return "", false
	}
}

type iceKeepaliveTiming struct {
	baseMin time.Duration
	baseMax time.Duration
	jitter  float64
}

// Established-connection timing; excludes Chrome's startup and weak states.
var iceKeepaliveTimings = map[string]iceKeepaliveTiming{
	protocol.DTLS_FINGERPRINT_CHROME_138: {
		baseMin: 2500 * time.Millisecond,
		baseMax: 2500 * time.Millisecond,
	},
	protocol.DTLS_FINGERPRINT_FIREFOX_148: {
		baseMin: 5 * time.Second,
		baseMax: 5 * time.Second,
		jitter:  0.2,
	},
	protocol.DTLS_FINGERPRINT_RANDOMIZED: {
		baseMin: 5 * time.Second,
		baseMax: 10 * time.Second,
		jitter:  0.2,
	},
}

func makeICEKeepaliveSchedule(
	fingerprint string,
	rootSecret ObfuscationSecret,
	isOffer bool,
) (time.Duration, float64, error) {
	// Legacy callers may omit the fingerprint.
	if fingerprint == "" {
		fingerprint = protocol.DTLS_FINGERPRINT_RANDOMIZED
	}
	timing, ok := iceKeepaliveTimings[fingerprint]
	if !ok {
		return 0, 0, errors.TraceNew("unsupported DTLS fingerprint")
	}

	if timing.baseMin == timing.baseMax {
		return timing.baseMin, timing.jitter, nil
	}

	context := "in-proxy-ICE-keepalive-offer"
	if !isOffer {
		context = "in-proxy-ICE-keepalive-answer"
	}
	secret, err := deriveObfuscationSecret(rootSecret, context)
	if err != nil {
		return 0, 0, errors.Trace(err)
	}
	seed := prng.Seed(secret)
	PRNG := prng.NewPRNGWithSeed(&seed)

	// Replay the base keepalive period.
	baseMS := PRNG.Range(
		int(timing.baseMin/time.Millisecond),
		int(timing.baseMax/time.Millisecond))
	return time.Duration(baseMS) * time.Millisecond, timing.jitter, nil
}

// pionNetwork implements pion/transport.Net.
//
// Via the SettingsEngine, pion is configured to use a pionNetwork instance,
// which providing alternative implementations for various network functions.
// The Interfaces implementation provides a workaround for Android
// net.Interfaces issues and reduces the number of IPv6 candidates to avoid
// excess STUN requests; and the ResolveUDPAddr implementation hooks into the
// Psiphon custom resolver.
type pionNetwork struct {
	dialCtx               context.Context
	logger                pion_logging.LeveledLogger
	webRTCDialCoordinator WebRTCDialCoordinator
	excludeInterfaceName  string
	logFallbackOnce       sync.Once
}

func newPionNetwork(
	dialCtx context.Context,
	logger pion_logging.LeveledLogger,
	webRTCDialCoordinator WebRTCDialCoordinator,
	excludeInterfaceName string) *pionNetwork {

	return &pionNetwork{
		dialCtx:               dialCtx,
		logger:                logger,
		webRTCDialCoordinator: webRTCDialCoordinator,
		excludeInterfaceName:  excludeInterfaceName,
	}
}

func (p *pionNetwork) Interfaces() ([]*transport.Interface, error) {

	// To determine the active IPv4 and IPv6 interfaces, let the OS bind IPv4
	// and IPv6 UDP sockets with a specified external destination address.
	// Then iterate over all interfaces, but return interface info for only
	// the interfaces those sockets were bound to.
	//
	// The destination IPs are the IPs that currently resolve for example.com.
	// No actual traffic to these IPs or example.com is sent, as the UDP
	// sockets are not used to send any packets.
	//
	// This scheme should select just one IPv4 and one IPv6 address, which
	// should be the active, externally routable addresses, and the IPv6
	// address should be the preferred, non-deprecated temporary IPv6 address.
	//
	// In post-ICE gathering processing, processSDPAddresses will also strip
	// all bogon addresses, so there is no explicit bogon check here.
	//
	// Limitations:
	//
	// - The active interface could change between the socket operation and
	//   iterating over all interfaces. Higher-level code is expected to
	//   react to active network changes.
	//
	// - The public IPs for example.com may not be robust in all routing
	//   situations. Alternatively, we could use the configured STUN server
	//   as the test destination, but the STUN server domain is not resolved
	//   at this point and STUN is not always configured and used.
	//
	// - The results could be cached and reused.

	var defaultIPv4, defaultIPv6 net.IP

	udpConnIPv4, err := p.webRTCDialCoordinator.UDPConn(
		context.Background(), "udp4", "93.184.216.34:3478")
	if err == nil {
		defaultIPv4 = udpConnIPv4.LocalAddr().(*net.UDPAddr).IP
		udpConnIPv4.Close()
	}

	udpConnIPv6, err := p.webRTCDialCoordinator.UDPConn(
		context.Background(), "udp6", "[2606:2800:220:1:248:1893:25c8:1946]:3478")
	if err == nil {
		defaultIPv6 = udpConnIPv6.LocalAddr().(*net.UDPAddr).IP
		udpConnIPv6.Close()
	}

	// The anet package is used to work around net.Interfaces not working on
	// Android at this time: https://github.com/golang/go/issues/40569.

	transportInterfaces := []*transport.Interface{}

	netInterfaces, err := anet.Interfaces()
	if err != nil {
		return p.fallbackInterfaces(defaultIPv4, defaultIPv6, err)
	}

	for _, netInterface := range netInterfaces {
		if p.excludeInterfaceName != "" && netInterface.Name == p.excludeInterfaceName {
			continue
		}

		// Note: don't exclude interfaces with the net.FlagPointToPoint flag,
		// which is set for certain mobile networks
		if (netInterface.Flags&net.FlagUp == 0) ||
			(!GetAllowBogonWebRTCConnections() && (netInterface.Flags&net.FlagLoopback != 0)) {
			continue
		}
		addrs, err := anet.InterfaceAddrsByInterface(&netInterface)
		if err != nil {
			return p.fallbackInterfaces(defaultIPv4, defaultIPv6, err)
		}
		var transportInterface *transport.Interface
		for _, addr := range addrs {
			IP, _, err := net.ParseCIDR(addr.String())
			if err != nil {
				return nil, errors.Trace(err)
			}
			if IP.Equal(defaultIPv4) || IP.Equal(defaultIPv6) ||
				(GetAllowBogonWebRTCConnections() && (netInterface.Flags&net.FlagLoopback != 0)) {
				if transportInterface == nil {
					transportInterface = transport.NewInterface(netInterface)
				}
				transportInterface.AddAddress(addr)
			}
		}
		if transportInterface != nil {
			transportInterfaces = append(transportInterfaces, transportInterface)
		}
	}

	return transportInterfaces, nil
}

// fallbackInterfaces creates fallback interface information when anet fails
// due to permission errors. The bound socket IPs are used to create stub
// interfaces. The fallback stub interface is not fully populated and has no
// name, index, or subnet masks, but contains sufficient information for pion.
//
// Limitation: when an excluded interface is specified, the bound socket IPs
// can't be checked for exclusion, so no fallback is allowed.
func (p *pionNetwork) fallbackInterfaces(
	defaultIPv4, defaultIPv6 net.IP, interfaceErr error) ([]*transport.Interface, error) {

	if p.excludeInterfaceName != "" || !std_errors.Is(interfaceErr, os.ErrPermission) {
		return nil, errors.Trace(interfaceErr)
	}

	var transportInterface *transport.Interface
	for _, IP := range []net.IP{defaultIPv4, defaultIPv6} {
		if !IP.IsGlobalUnicast() {
			continue
		}
		if transportInterface == nil {
			transportInterface = transport.NewInterface(net.Interface{Flags: net.FlagUp})
		}
		transportInterface.AddAddress(&net.IPAddr{IP: IP})
	}
	if transportInterface == nil {
		return nil, errors.Trace(interfaceErr)
	}

	// Interfaces is called many times per dial; log the fallback once.
	p.logFallbackOnce.Do(func() {
		p.logger.Warnf("using socket addresses after interface enumeration failed: %v", interfaceErr)
	})

	return []*transport.Interface{transportInterface}, nil
}

func (p *pionNetwork) ResolveUDPAddr(network, address string) (retAddr *net.UDPAddr, retErr error) {

	defer func() {
		if retErr != nil {
			// Explicitly log an error since certain pion operations -- e.g.,
			// ICE gathering -- don't propagate all pion/transport.Net errors.
			p.logger.Errorf("pionNetwork.ResolveUDPAddr failed: %v", retErr)
		}
	}()

	// Currently, pion appears to call ResolveUDPAddr with "udp4"/udp6"
	// instead of "ip4"/"ip6", as expected by, e.g., net.Resolver.LookupIP.
	// Convert to "ip4"/"ip6".

	// Specifying v4/v6 ensures that the resolved IP address is the correct
	// type. In the case of STUN servers, the correct type is required in
	// order to create the correct IPv4 or IPv6 whole punch address.

	switch network {
	case "udp4", "tcp4":
		network = "ip4"
	case "udp6", "tcp6":
		network = "ip6"
	default:
		network = "ip"
	}

	// Currently, pion appears to call ResolveUDPAddr with an improperly
	// formatted address, <IPv6>:443 not [<IPv6>]:443; handle this case.
	index := strings.LastIndex(address, ":")
	if index != -1 {
		address = net.JoinHostPort(address[:index], address[index+1:])
	}

	// Use the Psiphon custom resolver to resolve any STUN server domains.
	resolvedAddress, err := p.webRTCDialCoordinator.ResolveAddress(
		p.dialCtx, network, address)
	if err != nil {
		return nil, errors.Trace(err)
	}

	IPStr, portStr, err := net.SplitHostPort(resolvedAddress)
	if err != nil {
		return nil, errors.Trace(err)
	}
	IP := net.ParseIP(IPStr)
	if IP == nil {
		return nil, errors.TraceNew("invalid IP address")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, errors.Trace(err)
	}
	return &net.UDPAddr{IP: IP, Port: port}, nil
}

var errNotSupported = std_errors.New("not supported")

func (p *pionNetwork) ListenPacket(network string, address string) (net.PacketConn, error) {
	// Explicitly log an error since certain pion operations -- e.g., ICE
	// gathering -- don't propagate all pion/transport.Net errors.
	p.logger.Errorf("unexpected pionNetwork.ListenPacket call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) ListenUDP(network string, locAddr *net.UDPAddr) (transport.UDPConn, error) {
	p.logger.Errorf("unexpected pionNetwork.ListenUDP call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) ListenTCP(network string, laddr *net.TCPAddr) (transport.TCPListener, error) {
	p.logger.Errorf("unexpected pionNetwork.ListenTCP call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) Dial(network, address string) (net.Conn, error) {
	p.logger.Errorf("unexpected pionNetwork.Dial call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) DialUDP(network string, laddr, raddr *net.UDPAddr) (transport.UDPConn, error) {
	p.logger.Errorf("unexpected pionNetwork.DialUDP call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) DialTCP(network string, laddr, raddr *net.TCPAddr) (transport.TCPConn, error) {
	p.logger.Errorf("unexpected pionNetwork.DialTCP call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	p.logger.Errorf("unexpected pionNetwork.ResolveIPAddr call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	p.logger.Errorf("unexpected pionNetwork.ResolveTCPAddr call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) InterfaceByIndex(index int) (*transport.Interface, error) {
	p.logger.Errorf("unexpected pionNetwork.InterfaceByIndex call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) InterfaceByName(name string) (*transport.Interface, error) {
	p.logger.Errorf("unexpected pionNetwork.InterfaceByName call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}

func (p *pionNetwork) CreateDialer(dialer *net.Dialer) transport.Dialer {
	return &pionNetworkDialer{pionNetwork: p}
}

func (p *pionNetwork) CreateListenConfig(listenerConfig *net.ListenConfig) transport.ListenConfig {
	p.logger.Errorf("unexpected pionNetwork.CreateListenConfig call from %s", stacktrace.GetParentFunctionName())
	return nil
}

type pionNetworkDialer struct {
	pionNetwork *pionNetwork
}

func (d pionNetworkDialer) Dial(network, address string) (net.Conn, error) {
	d.pionNetwork.logger.Errorf("unexpected pionNetworkDialer.Dial call from %s", stacktrace.GetParentFunctionName())
	return nil, errors.Trace(errNotSupported)
}
