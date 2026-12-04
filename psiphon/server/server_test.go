/*
 * Copyright (c) 2016, Psiphon Inc.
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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	std_errors "errors"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	udsipc "github.com/Psiphon-Inc/uds-ipc"
	socks "github.com/Psiphon-Labs/goptlib"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/accesscontrol"
	lrucache "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/cache"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/dsl"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/inproxy"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/light"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/osl"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/proxyheader"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/quic"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/tactics"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/transforms"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/values"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/internal/testutils"
	pb "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server/pb/psiphond"
	pbr "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server/pb/router"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server/psinet"
	"github.com/miekg/dns"
	proxyproto "github.com/pires/go-proxyproto"
	"golang.org/x/net/nettest"
	"golang.org/x/net/proxy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var useProtobufLogging bool
var testDataDirName string
var mockWebServerURL, mockWebServerPort, mockWebServerExpectedResponse string
var validateProxyProtocolHeader atomic.Value

func TestMain(m *testing.M) {
	flag.Parse()

	var err error
	testDataDirName, err = ioutil.TempDir("", "psiphon-server-test")
	if err != nil {
		fmt.Printf("TempDir failed: %s\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(testDataDirName)

	psiphon.SetEmitDiagnosticNotices(true, true)

	mockWebServerURL, mockWebServerExpectedResponse = runMockWebServer()

	os.Exit(m.Run())
}

func runMockWebServer() (string, string) {

	responseBody := prng.HexString(100000)

	serveMux := http.NewServeMux()
	serveMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(responseBody))
	})
	server := &http.Server{
		Handler: serveMux,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("net.Listen failed: %s\n", err)
		os.Exit(1)
	}

	// Add a listener layer to process optional PROXY protocol headers;
	// related test cases will populate validateProxyProtocolHeader and check
	// the header.
	listener = &proxyproto.Listener{
		Listener: listener,
		ValidateHeader: func(header *proxyproto.Header) error {
			v, ok := validateProxyProtocolHeader.Load().(func(header *proxyproto.Header) error)
			if ok {
				err := v(header)
				if err != nil {
					fmt.Printf("validateProxyProtocolHeader failed: %v\n", err.Error())
				}
				return errors.Trace(err)
			}
			return nil
		},
	}

	listenAddress := listener.Addr().String()
	_, mockWebServerPort, _ = net.SplitHostPort(listenAddress)

	go func() {
		err := server.Serve(listener)
		if err != nil {
			fmt.Printf("http.Server.Serve failed: %s\n", err)
			os.Exit(1)
		}
	}()

	// TODO: properly synchronize with web server readiness
	time.Sleep(1 * time.Second)

	return fmt.Sprintf("http://%s/", listenAddress), responseBody
}

// Note: not testing fronted meek protocols, which client is
// hard-wired to expect running on privileged ports 80 and 443.

func TestSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "SSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestPersonalLightProxyTLSTLSSSH(t *testing.T) {

	for _, testCase := range []struct {
		name                    string
		doPersonalPairing       bool
		trustedProxy            bool
		prependUnreachableEntry bool
	}{
		{"LightOnly", false, false, false},
		{"InproxyBrokerUnavailable", true, false, false},
		{"TrustedLightOnly", false, true, false},
		{"SecondPersonalEntry", false, false, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runServer(t,
				&runServerConfig{
					tunnelProtocol:                            protocol.TUNNEL_PROTOCOL_LIGHT_TLS_TLS_SSH,
					passthrough:                               true,
					requireAuthorization:                      true,
					doTunneledWebRequest:                      true,
					doLogHostProvider:                         true,
					doLogProtobuf:                             useProtobufLogging,
					usePersonalLightProxyTunnel:               true,
					doPersonalPairing:                         testCase.doPersonalPairing,
					trustedLightProxy:                         testCase.trustedProxy,
					prependUnreachablePersonalLightProxyEntry: testCase.prependUnreachableEntry,
				})
		})
	}
}

func TestPersonalLightProxyTLSQUICSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:              protocol.TUNNEL_PROTOCOL_LIGHT_TLS_QUIC_SSH,
			requireAuthorization:        true,
			doTunneledWebRequest:        true,
			doLogHostProvider:           true,
			doLogProtobuf:               useProtobufLogging,
			usePersonalLightProxyTunnel: true,
		})
}

func TestPersonalLightProxyQUICTLSSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:              protocol.TUNNEL_PROTOCOL_LIGHT_TLS_TLS_SSH,
			clientTunnelProtocol:        protocol.TUNNEL_PROTOCOL_LIGHT_QUIC_TLS_SSH,
			passthrough:                 true,
			requireAuthorization:        true,
			doTunneledWebRequest:        true,
			doLogHostProvider:           true,
			doLogProtobuf:               useProtobufLogging,
			usePersonalLightProxyTunnel: true,
		})
}

func TestPersonalLightProxyQUICQUICSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:              protocol.TUNNEL_PROTOCOL_LIGHT_TLS_QUIC_SSH,
			clientTunnelProtocol:        protocol.TUNNEL_PROTOCOL_LIGHT_QUIC_QUIC_SSH,
			requireAuthorization:        true,
			doTunneledWebRequest:        true,
			doLogHostProvider:           true,
			doLogProtobuf:               useProtobufLogging,
			usePersonalLightProxyTunnel: true,
		})
}

func TestCommonLightProxyTunnel(t *testing.T) {
	for _, tunnelProtocol := range protocol.LightTunnelProtocols {
		t.Run(tunnelProtocol, func(t *testing.T) {
			if (protocol.TunnelProtocolUsesLightQUICIngress(tunnelProtocol) ||
				protocol.TunnelProtocolUsesLightQUICEgress(tunnelProtocol)) && !quic.Enabled() {

				t.Skip("QUIC is not enabled")
			}
			runServer(t, &runServerConfig{
				tunnelProtocol:            tunnelProtocol,
				passthrough:               protocol.TunnelProtocolUsesLightTLSEgress(tunnelProtocol),
				requireAuthorization:      true,
				doTunneledWebRequest:      true,
				doLogHostProvider:         true,
				doLogProtobuf:             useProtobufLogging,
				useCommonLightProxyTunnel: true,
			})
		})
	}
}

func TestLightProxyFallback(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:        "OSSH",
			requireAuthorization:  true,
			doTunneledWebRequest:  true,
			doLogHostProvider:     true,
			doLogProtobuf:         useProtobufLogging,
			useLightProxyFallback: true,
		})
}

func TestOSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			lengthStructureCheck: true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestFragmentedOSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceFragmenting:     true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			lengthStructureCheck: true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestPrefixedOSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			applyPrefix:          true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			inspectFlows:         true,
			lengthStructureCheck: true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestFragmentedPrefixedOSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			applyPrefix:          true,
			forceFragmenting:     true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			inspectFlows:         true,
			lengthStructureCheck: true,
			doLogProtobuf:        useProtobufLogging,
		})
}

// NOTE: breaks the naming convention of dropping the OSSH suffix
// because TestTLS is ambiguous as there are other protocols which
// use TLS, e.g. UNFRONTED-MEEK-HTTPS-OSSH.
func TestTLSOSSH(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "TLS-OSSH",
			passthrough:          true,
			forceFragmenting:     true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestShadowsocks(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "SHADOWSOCKS-OSSH",
			forceFragmenting:     true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			applyPrefix:          true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestUnfrontedMeek(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestFragmentedUnfrontedMeek(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceFragmenting:     true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestUnfrontedMeekHTTPS(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:           "UNFRONTED-MEEK-HTTPS-OSSH",
			tlsProfile:               protocol.TLS_PROFILE_RANDOMIZED,
			requireAuthorization:     true,
			doTunneledWebRequest:     true,
			doTunneledNTPRequest:     true,
			doDanglingTCPConn:        true,
			doLogHostProvider:        true,
			doLogProtobuf:            useProtobufLogging,
			useECDSACerts:            true,
			doNetworkOutageReconnect: true,
		})
}

func TestFragmentedUnfrontedMeekHTTPS(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-HTTPS-OSSH",
			tlsProfile:           protocol.TLS_PROFILE_RANDOMIZED,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceFragmenting:     true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestUnfrontedMeekHTTPSTLS13(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-HTTPS-OSSH",
			tlsProfile:           protocol.TLS_PROFILE_CHROME_70,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestUnfrontedMeekSessionTicket(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			tlsProfile:           protocol.TLS_PROFILE_CHROME_58,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestUnfrontedMeekSessionTicketDemux(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			passthrough:          true,
			tlsProfile:           protocol.TLS_PROFILE_CHROME_58,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestUnfrontedMeekSessionTicketTLS13(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:        "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			tlsProfile:            protocol.TLS_PROFILE_CHROME_70,
			requireAuthorization:  true,
			doTunneledWebRequest:  true,
			doTunneledNTPRequest:  true,
			doDanglingTCPConn:     true,
			doLogHostProvider:     true,
			doLogProtobuf:         useProtobufLogging,
			doUncompressedTactics: true,
		})
}

func TestTLSOSSHOverUnfrontedMeekHTTPSDemux(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-HTTPS-OSSH",
			clientTunnelProtocol: "TLS-OSSH",
			passthrough:          true,
			tlsProfile:           protocol.TLS_PROFILE_CHROME_96, // TLS-OSSH requires TLS 1.3 support
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestTLSOSSHOverUnfrontedMeekSessionTicketDemux(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			clientTunnelProtocol: "TLS-OSSH",
			passthrough:          true,
			tlsProfile:           protocol.TLS_PROFILE_CHROME_96, // TLS-OSSH requires TLS 1.3 support
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestQUICOSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "QUIC-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestLimitedQUICOSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "QUIC-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			limitQUICVersions:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
			useECDSACerts:        true,
		})
}

func TestInproxyOSSH(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "INPROXY-WEBRTC-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doTargetBrokerSpecs:  true,
			testDSLAccessToken:   true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestRestrictInproxy(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:    "INPROXY-WEBRTC-OSSH",
			doRestrictInproxy: true,
			doLogProtobuf:     useProtobufLogging,
		})
}

func TestInproxyQUICOSSH(t *testing.T) {
	if !quic.Enabled() {
		t.Skip("QUIC is not enabled")
	}
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "INPROXY-WEBRTC-QUIC-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestInproxyUnfrontedMeekHTTPS(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "INPROXY-WEBRTC-UNFRONTED-MEEK-HTTPS-OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestInproxyTLSOSSH(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:        "INPROXY-WEBRTC-TLS-OSSH",
			requireAuthorization:  true,
			doTunneledWebRequest:  true,
			doTunneledNTPRequest:  true,
			doDanglingTCPConn:     true,
			doLogHostProvider:     true,
			doLogProtobuf:         useProtobufLogging,
			doUncompressedTactics: true,
		})
}

func TestInproxyPersonalPairing(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}

	for _, testCase := range []struct {
		name                        string
		usePersonalLightProxyTunnel bool
	}{
		{"InproxyOnly", false},
		{"LightConfigured", true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runServer(t,
				&runServerConfig{
					tunnelProtocol:              "INPROXY-WEBRTC-OSSH",
					requireAuthorization:        true,
					doTunneledWebRequest:        true,
					doTunneledNTPRequest:        true,
					doDanglingTCPConn:           true,
					doLogHostProvider:           true,
					doTargetBrokerSpecs:         true,
					doPersonalPairing:           true,
					doLogProtobuf:               useProtobufLogging,
					usePersonalLightProxyTunnel: testCase.usePersonalLightProxyTunnel,
				})
		})
	}
}

func TestInproxyOSSHMediaStreams(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:         "INPROXY-WEBRTC-OSSH",
			requireAuthorization:   true,
			doTunneledWebRequest:   true,
			doTunneledNTPRequest:   true,
			doDanglingTCPConn:      true,
			doLogHostProvider:      true,
			doTargetBrokerSpecs:    true,
			useInproxyMediaStreams: true,
			doLogProtobuf:          useProtobufLogging,
		})
}

func TestInproxyQUICOSSHMediaStreams(t *testing.T) {
	if !inproxy.Enabled() {
		t.Skip("inproxy is not enabled")
	}
	runServer(t,
		&runServerConfig{
			tunnelProtocol:         "INPROXY-WEBRTC-QUIC-OSSH",
			requireAuthorization:   true,
			doTunneledWebRequest:   true,
			doTunneledNTPRequest:   true,
			doLogHostProvider:      true,
			doTargetBrokerSpecs:    true,
			useInproxyMediaStreams: true,
			doLogProtobuf:          useProtobufLogging,
		})
}

func TestHotReload(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestHotReloadWithTactics(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "UNFRONTED-MEEK-HTTPS-OSSH",
			doHotReload:          true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestDefaultSponsorID(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			doDefaultSponsorID:   true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestDenyTrafficRules(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			denyTrafficRules:     true,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestOmitAuthorization(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			requireAuthorization: true,
			omitAuthorization:    true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestNoAuthorization(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			omitAuthorization:    true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestUnusedAuthorization(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			doHotReload:          true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestTCPOnlySLOK(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestUDPOnlySLOK(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledNTPRequest: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestLivenessTest(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceLivenessTest:    true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestHandshakeExtendsInactivityTimeout(t *testing.T) {
	serverConn, peerConn := net.Pipe()
	defer serverConn.Close()
	defer peerConn.Close()

	const initialTimeout = 100 * time.Millisecond
	activityConn, err := common.NewActivityMonitoredConn(
		serverConn, initialTimeout, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	support := &SupportServices{
		Config:          &Config{},
		TrafficRulesSet: &TrafficRulesSet{},
		TacticsServer:   &tactics.Server{},
	}
	support.ServerTacticsParametersCache = NewServerTacticsParametersCache(support)
	client := &sshClient{
		sshServer:    &sshServer{support: support},
		activityConn: activityConn,
	}

	_, err = client.setHandshakeState(handshakeState{completed: true}, nil)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(2 * initialTimeout)
	go peerConn.Write([]byte{1})

	var buffer [1]byte
	_, err = activityConn.Read(buffer[:])
	if err != nil {
		t.Fatalf("read after initial timeout failed: %v", err)
	}
}

func TestPruneServerEntries(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceLivenessTest:    true,
			doPruneServerEntries: true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestCheckPruneServerEntries(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:          "OSSH",
			requireAuthorization:    true,
			doTunneledWebRequest:    true,
			doTunneledNTPRequest:    true,
			forceLivenessTest:       true,
			doPruneServerEntries:    true,
			checkPruneServerEntries: true,
			doLogHostProvider:       true,
			doLogProtobuf:           useProtobufLogging,
		})
}

func TestBurstMonitorAndASNDestBytes(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doBurstMonitor:       true,
			doASNDestBytes:       true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestChangeDestBytesConfig(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:          "OSSH",
			requireAuthorization:    true,
			doTunneledWebRequest:    true,
			doTunneledNTPRequest:    true,
			doDanglingTCPConn:       true,
			doASNDestBytes:          true,
			doChangeDestBytesConfig: true,
			doLogHostProvider:       true,
			doLogProtobuf:           useProtobufLogging,
		})
}

func TestSplitTunnel(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doSplitTunnel:        true,
			doLogHostProvider:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestOmitProvider(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestSteeringIP(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol: "FRONTED-MEEK-OSSH",
			// use a TLS profile that offers h2 in the ALPN
			tlsProfile:           protocol.TLS_PROFILE_CHROME_102,
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			forceFragmenting:     true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			doSteeringIP:         true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestLegacyAPIEncoding(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:       "OSSH",
			requireAuthorization: true,
			doTunneledWebRequest: true,
			doTunneledNTPRequest: true,
			doDanglingTCPConn:    true,
			doLogHostProvider:    true,
			useLegacyAPIEncoding: true,
			doLogProtobuf:        useProtobufLogging,
		})
}

func TestDomainRequest(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:          "SSH",
			requireAuthorization:    true,
			doTunneledDomainRequest: true,
			doLogHostProvider:       true,
			doLogProtobuf:           useProtobufLogging,
		})
}

func TestProxyProtocolHeader(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:        "OSSH",
			requireAuthorization:  true,
			doTunneledWebRequest:  true,
			doTunneledNTPRequest:  true,
			doDanglingTCPConn:     true,
			doLogHostProvider:     true,
			doLogProtobuf:         useProtobufLogging,
			doProxyProtocolHeader: true,
		})
}

func TestReplaceProxyProtocolHeader(t *testing.T) {
	runServer(t,
		&runServerConfig{
			tunnelProtocol:               "OSSH",
			requireAuthorization:         true,
			doTunneledWebRequest:         true,
			doTunneledNTPRequest:         true,
			doDanglingTCPConn:            true,
			doLogHostProvider:            true,
			doLogProtobuf:                useProtobufLogging,
			doProxyProtocolHeader:        true,
			doReplaceProxyProtocolHeader: true,
		})
}

type runServerConfig struct {
	tunnelProtocol               string
	clientTunnelProtocol         string
	passthrough                  bool
	tlsProfile                   string
	doHotReload                  bool
	doDefaultSponsorID           bool
	denyTrafficRules             bool
	requireAuthorization         bool
	omitAuthorization            bool
	doTunneledWebRequest         bool
	doTunneledDomainRequest      bool
	doTunneledNTPRequest         bool
	applyPrefix                  bool
	forceFragmenting             bool
	forceLivenessTest            bool
	doPruneServerEntries         bool
	checkPruneServerEntries      bool
	doDanglingTCPConn            bool
	doPacketManipulation         bool
	doBurstMonitor               bool
	doSplitTunnel                bool
	limitQUICVersions            bool
	doASNDestBytes               bool
	doChangeDestBytesConfig      bool
	doLogHostProvider            bool
	inspectFlows                 bool
	lengthStructureCheck         bool
	doSteeringIP                 bool
	doTargetBrokerSpecs          bool
	useLegacyAPIEncoding         bool
	doPersonalPairing            bool
	doRestrictInproxy            bool
	useInproxyMediaStreams       bool
	doUncompressedTactics        bool
	doLogProtobuf                bool
	doProxyProtocolHeader        bool
	doReplaceProxyProtocolHeader bool
	usePersonalLightProxyTunnel  bool
	useCommonLightProxyTunnel    bool
	trustedLightProxy            bool
	useLightProxyFallback        bool
	testDSLAccessToken           bool
	useECDSACerts                bool
	doNetworkOutageReconnect     bool

	prependUnreachablePersonalLightProxyEntry bool
}

var (
	testSSHClientVersions                = []string{"SSH-2.0-A", "SSH-2.0-B", "SSH-2.0-C"}
	testUserAgents                       = []string{"ua1", "ua2", "ua3"}
	testNetworkType                      = "WIFI"
	testCustomHostNameRegex              = `[a-z0-9]{5,10}\.example\.org`
	testClientVersion                    = 1
	testExpectedClientPlatform           = "Android_10_com.test.app" + strings.Repeat("x", 1000) + "*"
	testClientPlatform                   = "Android_10_com.test.app" + strings.Repeat("x", 1000) + "é"
	testRequiredClientFeature            = strings.Repeat("r", 1025)
	testClientFeatures                   = []string{"feature 1", "feature 2", testRequiredClientFeature}
	testExpectedClientFeatures           = []string{"feature 1", "feature 2", strings.Repeat("r", 1023) + "*"}
	testDeviceRegion                     = "US"
	testServerRegion                     = "US"
	testDeviceLocation                   = "gzzzz"
	testDisallowedTrafficAlertActionURLs = []string{"https://example.org/disallowed"}
	testHostID                           = "example-host-id"

	testClientEvents = []struct {
		event    string
		expected string
	}{
		{"test-event-1", "test-event-1"},
		{"test-event-2", "test-event-2"},
		{"test-event-1", "test-event-1"},
		{strings.Repeat("a", 64), strings.Repeat("a", 64)},
		{strings.Repeat("a", 65), strings.Repeat("a", 63) + "*"},
		{strings.Repeat("a", 62) + "éx", strings.Repeat("a", 62) + "*"},
	}

	// A steering IP must not be a bogon; this address is not dialed.
	testSteeringIP = "1.1.1.1"
)

var lastConnectedUpdateCount = 0

func runServer(t *testing.T, runConfig *runServerConfig) {

	psiphonServerIPAddress := "127.0.0.1"
	psiphonServerPort := 4000
	psiphonServerAddress := net.JoinHostPort(
		psiphonServerIPAddress, strconv.Itoa(psiphonServerPort))

	clientTunnelProtocol := runConfig.tunnelProtocol
	if runConfig.clientTunnelProtocol != "" {
		clientTunnelProtocol = runConfig.clientTunnelProtocol
	}

	// initialize server entry signing

	serverEntrySignaturePublicKey,
		serverEntrySignaturePrivateKey, err := protocol.NewServerEntrySignatureKeyPair()
	if err != nil {
		t.Fatalf("error generating server entry signature key pair: %s", err)
	}

	useLightProxyTunnel := runConfig.usePersonalLightProxyTunnel || runConfig.useCommonLightProxyTunnel
	var lightProxyPrivateKey inproxy.SessionPrivateKey
	var lightProxyID, lightTrustedProxyPublicKey string
	var lightTrustedProxyAuthorization []byte
	if useLightProxyTunnel {
		lightProxyPrivateKey, err = inproxy.GenerateSessionPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		publicKey, err := lightProxyPrivateKey.GetPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		curvePublicKey, err := publicKey.ToCurve25519()
		if err != nil {
			t.Fatal(err)
		}
		lightProxyID = inproxy.ID(curvePublicKey).String()
		if runConfig.trustedLightProxy {
			issuerPublicKey, issuerPrivateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			lightTrustedProxyPublicKey = base64.StdEncoding.EncodeToString(issuerPublicKey)
			lightTrustedProxyAuthorization, err = light.SignTunnelTrustedProxyAuthorization(
				issuerPrivateKey,
				&light.TunnelTrustedProxyAuthorization{
					Version:        light.TunnelTrustedProxyAuthorizationVersion,
					ProxyPublicKey: publicKey[:],
					NotBeforeUnix:  time.Now().Add(-time.Hour).Unix(),
					NotAfterUnix:   time.Now().Add(time.Hour).Unix(),
				})
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	// generate inproxy configuration

	doInproxy := protocol.TunnelProtocolUsesInproxy(runConfig.tunnelProtocol)

	var inproxyTestConfig *inproxyTestConfig
	if doInproxy {

		addMeekServerForBroker := true
		brokerIPAddress := "127.0.0.1"
		brokerPort := 4001

		if protocol.TunnelProtocolUsesMeek(runConfig.tunnelProtocol) {
			// Use the existing meek server as the broker server
			addMeekServerForBroker = false
			brokerPort = 4000
		}

		var err error
		inproxyTestConfig, err = generateInproxyTestConfig(
			addMeekServerForBroker,
			runConfig.doTargetBrokerSpecs,
			brokerIPAddress,
			brokerPort,
			serverEntrySignaturePublicKey,
			runConfig.useInproxyMediaStreams)
		if err != nil {
			t.Fatalf("error generating inproxy test config: %s", err)
		}
	}

	// set up DSL components

	// Add the DSL tests, including an initial untunneled DSL request to get
	// the primary server entry, when an in-proxy broker is available to be
	// the DSL relay.
	//
	// Limiting this to addMeekServerForBroker ensures the
	// configureDSLTestServerEntries bootstrap can only perform tactics
	// requests and not dial a tunnel, so the DSL request must succeed.

	doDSL := doInproxy && inproxyTestConfig.addMeekServerForBroker
	if runConfig.testDSLAccessToken && !doDSL {
		t.Fatal("DSL access token test requires DSL")
	}

	var dslTestConfig *dslTestConfig
	var testDSLAccessToken []byte
	enableDSLFetcher := "false"
	if doDSL {

		t.Log("testing DSL")

		dslTestConfig, err = generateDSLTestConfig()
		if err != nil {
			t.Fatalf("error generating DSL test config: %s", err)
		}
		if runConfig.testDSLAccessToken {
			testDSLAccessToken = []byte{0xff, 0x00, 0x80, 0x2b, 0x2f}
			dslTestConfig.backend.SetDSLAccessToken(testDSLAccessToken)
		}

		err = dslTestConfig.backend.Start()
		if err != nil {
			t.Fatalf("error starting DSL backend: %s", err)
		}
		defer dslTestConfig.backend.Stop()

		enableDSLFetcher = "true"
	}

	// configure authorized access

	accessType := "test-access-type"

	accessControlSigningKey, accessControlVerificationKey, err := accesscontrol.NewKeyPair(accessType)
	if err != nil {
		t.Fatalf("error creating access control key pair: %s", err)
	}

	accessControlVerificationKeyRing := &accesscontrol.VerificationKeyRing{
		Keys: []*accesscontrol.VerificationKey{accessControlVerificationKey},
	}

	var seedAuthorizationID [32]byte

	clientAuthorization, authorizationID, err := accesscontrol.IssueAuthorization(
		accessControlSigningKey,
		seedAuthorizationID[:],
		time.Now().Add(1*time.Hour))
	if err != nil {
		t.Fatalf("error issuing authorization: %s", err)
	}

	authorizationIDStr := base64.StdEncoding.EncodeToString(authorizationID)

	// Flip a coin to exercise meek payload padding. With many Test*Meek
	// cases, both padding enabled and not enabled will get exercised.

	doMeekPayloadPadding := protocol.TunnelProtocolUsesMeek(clientTunnelProtocol) &&
		prng.FlipCoin()

	// Enable tactics when the test protocol is meek or uses inproxy. Both the
	// client and the server will be configured to support tactics. The
	// client config will be set with a nonfunctional config so that the
	// tactics request must succeed, overriding the nonfunctional values, for
	// the tunnel to establish.

	doClientTactics := protocol.TunnelProtocolSupportsTactics(clientTunnelProtocol) ||
		doInproxy

	doServerTactics := doClientTactics ||
		useLightProxyTunnel ||
		runConfig.applyPrefix ||
		runConfig.forceFragmenting ||
		runConfig.doBurstMonitor ||
		runConfig.doASNDestBytes ||
		runConfig.doTunneledDomainRequest ||
		doMeekPayloadPadding ||
		runConfig.doProxyProtocolHeader

	// All servers require a tactics config with valid keys.
	tacticsRequestPublicKey, tacticsRequestPrivateKey, tacticsRequestObfuscatedKey, err :=
		tactics.GenerateKeys()
	if err != nil {
		t.Fatalf("error generating tactics keys: %s", err)
	}

	livenessTestSize := 0
	if doClientTactics || runConfig.forceLivenessTest {
		livenessTestSize = 1048576
	}

	// create a server

	var limitQUICVersions protocol.QUICVersions
	if runConfig.limitQUICVersions {

		// Limit the server entry to one specific QUICv1 version, and check
		// that this is used (see expectQUICVersion below). This test case
		// also exercises disabling gQUIC in the server config and
		// using "QUICv1" as the server entry capability.

		selectedQUICVersion := protocol.SupportedQUICv1Versions[prng.Intn(
			len(protocol.SupportedQUICv1Versions))]
		limitQUICVersions = protocol.QUICVersions{selectedQUICVersion}
	}

	var tunnelProtocolPassthroughAddresses map[string]string
	var passthroughAddress *string

	if runConfig.passthrough {
		passthroughAddress = new(string)
		*passthroughAddress = "x.x.x.x:x"

		tunnelProtocolPassthroughAddresses = map[string]string{
			// Tests do not trigger passthrough so set invalid IP and port.
			runConfig.tunnelProtocol: *passthroughAddress,
		}
	}

	tunnelProtocolPorts := map[string]int{runConfig.tunnelProtocol: psiphonServerPort}
	if doInproxy && inproxyTestConfig.addMeekServerForBroker {
		tunnelProtocolPorts["UNFRONTED-MEEK-HTTPS-OSSH"] = inproxyTestConfig.brokerPort
	}

	generateConfigParams := &GenerateConfigParams{
		ServerEntrySignaturePublicKey:      serverEntrySignaturePublicKey,
		ServerEntrySignaturePrivateKey:     serverEntrySignaturePrivateKey,
		ServerIPAddress:                    psiphonServerIPAddress,
		TunnelProtocolPorts:                tunnelProtocolPorts,
		TunnelProtocolPassthroughAddresses: tunnelProtocolPassthroughAddresses,
		Passthrough:                        runConfig.passthrough,
		LimitQUICVersions:                  limitQUICVersions,
		EnableGQUIC:                        !runConfig.limitQUICVersions,
		ProviderID:                         strings.ToUpper(prng.HexString(8)),
		Region:                             testServerRegion,
	}

	if doServerTactics {
		generateConfigParams.TacticsRequestPublicKey = tacticsRequestPublicKey
		generateConfigParams.TacticsRequestObfuscatedKey = tacticsRequestObfuscatedKey
	}

	if protocol.TunnelProtocolUsesFrontedMeek(runConfig.tunnelProtocol) {
		generateConfigParams.FrontingProviderID = prng.HexString(8)
	}

	var configTacticsRequestPublicKey, configTacticsRequestPrivateKey, configTacticsRequestObfuscatedKey string
	if prng.FlipCoin() {

		// Exercise specifying the tactics key parameters in the main server
		// config file and not in the tactics config file.

		configTacticsRequestPublicKey = tacticsRequestPublicKey
		configTacticsRequestPrivateKey = tacticsRequestPrivateKey
		configTacticsRequestObfuscatedKey = tacticsRequestObfuscatedKey

		tacticsRequestPublicKey = ""
		tacticsRequestPrivateKey = ""
		tacticsRequestObfuscatedKey = ""
	}

	serverConfigJSON, _, _, _, encodedServerEntry, err := GenerateConfig(generateConfigParams)
	if err != nil {
		t.Fatalf("error generating server config: %s", err)
	}

	// customize server config

	discoveryServers, err := newDiscoveryServers([]string{"1.1.1.1", "2.2.2.2"})
	if err != nil {
		t.Fatalf("newDiscoveryServers failed: %s\n", err)
	}

	// Initialize prune server entry test cases and associated data to pave into psinet.
	pruneServerEntryTestCases, psinetValidServerEntryTags, expectedNumPruneNotices :=
		initializePruneServerEntriesTest(t, runConfig)

	// Pave psinet with random values to test handshake homepages.
	psinetFilename := filepath.Join(testDataDirName, "psinet.json")
	sponsorID, expectedHomepageURL := pavePsinetDatabaseFile(
		t, psinetFilename, "", runConfig.doDefaultSponsorID, psinetValidServerEntryTags, discoveryServers)

	// Pave OSL config for SLOK testing
	oslConfigFilename := filepath.Join(testDataDirName, "osl_config.json")
	propagationChannelID := paveOSLConfigFile(t, oslConfigFilename)

	// Pave traffic rules file which exercises handshake parameter filtering. Client
	// must handshake with specified sponsor ID in order to allow ports for tunneled
	// requests.
	trafficRulesFilename := filepath.Join(testDataDirName, "traffic_rules.json")
	paveTrafficRulesFile(
		t,
		trafficRulesFilename,
		propagationChannelID,
		accessType,
		authorizationIDStr,
		runConfig.requireAuthorization,
		runConfig.denyTrafficRules,
		livenessTestSize)

	var tacticsConfigFilename string
	var inproxyTacticsParametersJSON string

	// Only pave the tactics config when tactics are required. This exercises the
	// case where the tactics config is omitted.
	if doServerTactics {
		tacticsConfigFilename = filepath.Join(testDataDirName, "tactics_config.json")

		if doInproxy {
			inproxyTacticsParametersJSON = inproxyTestConfig.tacticsParametersJSON
		}

		paveTacticsConfigFile(
			t,
			tacticsConfigFilename,
			tacticsRequestPublicKey,
			tacticsRequestPrivateKey,
			tacticsRequestObfuscatedKey,
			clientTunnelProtocol,
			sponsorID,
			propagationChannelID,
			livenessTestSize,
			runConfig.doBurstMonitor,
			runConfig.doASNDestBytes,
			runConfig.applyPrefix,
			runConfig.forceFragmenting,
			"classic",
			enableDSLFetcher,
			inproxyTacticsParametersJSON,
			runConfig.doRestrictInproxy,
			generateConfigParams.ProviderID,
			runConfig.doProxyProtocolHeader)
	}

	blocklistFilename := filepath.Join(testDataDirName, "blocklist.csv")
	paveBlocklistFile(t, blocklistFilename)

	var serverConfig map[string]interface{}
	json.Unmarshal(serverConfigJSON, &serverConfig)

	serverConfig["HostID"] = testHostID
	serverConfig["LightTrustedProxyAuthorizationPublicKey"] = lightTrustedProxyPublicKey

	// The test GeoIP databases map all IPs to a single, non-"None" country
	// and ASN.
	//
	// When split tunnel mode is enabled, this should cause port forwards to
	// be untunneled. When split tunnel mode is not enabled, port forwards
	// should be tunneled despite the country match.
	//
	// When destination bytes metrics are enabled, all traffic will map to the
	// single ASN.
	geoIPCityDatabaseFilename := filepath.Join(testDataDirName, "geoip_city_database.mmbd")
	geoIPISPDatabaseFilename := filepath.Join(testDataDirName, "geoip_isp_database.mmbd")
	paveGeoIPDatabaseFiles(t, geoIPCityDatabaseFilename, geoIPISPDatabaseFilename)
	serverConfig["GeoIPDatabaseFilenames"] = []string{geoIPCityDatabaseFilename, geoIPISPDatabaseFilename}

	serverConfig["PsinetDatabaseFilename"] = psinetFilename
	serverConfig["TrafficRulesFilename"] = trafficRulesFilename
	serverConfig["OSLConfigFilename"] = oslConfigFilename
	if doServerTactics {
		serverConfig["TacticsConfigFilename"] = tacticsConfigFilename

		if configTacticsRequestPublicKey != "" {
			serverConfig["TacticsRequestPublicKey"] = configTacticsRequestPublicKey

		}
		if configTacticsRequestPrivateKey != "" {
			serverConfig["TacticsRequestPrivateKey"] = configTacticsRequestPrivateKey

		}
		if configTacticsRequestObfuscatedKey != "" {
			serverConfig["TacticsRequestObfuscatedKey"] = configTacticsRequestObfuscatedKey

		}
	}
	serverConfig["BlocklistFilename"] = blocklistFilename

	serverConfig["LogFilename"] = filepath.Join(testDataDirName, "psiphond.log")
	serverConfig["LogLevel"] = "debug"

	// Only SIGUSR2 should collect/reset load metrics in this test.
	serverConfig["LoadMonitorPeriodSeconds"] = 0

	serverConfig["AccessControlVerificationKeyRing"] = accessControlVerificationKeyRing

	// Set this parameter so at least the semaphore functions are called.
	// TODO: test that the concurrency limit is correctly enforced.
	serverConfig["MaxConcurrentSSHHandshakes"] = 1

	// Ensure peak failure rate log fields for a single port forward attempt
	serverConfig["PeakUpstreamFailureRateMinimumSampleSize"] = 1

	// Exercise this option.
	serverConfig["PeriodicGarbageCollectionSeconds"] = 1

	// Allow port forwards to local test web server.
	serverConfig["AllowBogons"] = true

	serverConfig["RunPacketManipulator"] = runConfig.doPacketManipulation

	if protocol.TunnelProtocolUsesQUICOSSH(runConfig.tunnelProtocol) &&
		!runConfig.limitQUICVersions &&
		quic.GQUICEnabled() {

		// Enable legacy QUIC version support.
		serverConfig["EnableGQUIC"] = true
	}

	serverConfig["UseECDSAWebServerCertificates"] = runConfig.useECDSACerts

	if runConfig.doLogHostProvider {
		serverConfig["HostProvider"] = "example-host-provider"
	}

	if runConfig.doSteeringIP {
		serverConfig["EnableSteeringIPs"] = true
	}

	// In-proxy setup.

	if doInproxy {

		serverConfig["MeekServerRunInproxyBroker"] = true

		// Limitation: can't exercise MeekServerInproxyBrokerOnly, as the
		// single meek server must also provide a tactics endpoint.

		serverConfig["MeekServerCertificate"] = inproxyTestConfig.brokerServerCertificate
		serverConfig["MeekServerPrivateKey"] = inproxyTestConfig.brokerServerPrivateKey
		serverConfig["MeekRequiredHeaders"] = inproxyTestConfig.brokerMeekRequiredHeaders

		serverConfig["InproxyBrokerSessionPrivateKey"] =
			inproxyTestConfig.brokerSessionPrivateKey

		serverConfig["InproxyBrokerObfuscationRootSecret"] =
			inproxyTestConfig.brokerObfuscationRootSecret

		serverConfig["InproxyBrokerServerEntrySignaturePublicKey"] =
			inproxyTestConfig.brokerServerEntrySignaturePublicKey

		serverConfig["InproxyBrokerAllowCommonASNMatching"] = true
		serverConfig["InproxyBrokerAllowBogonWebRTCConnections"] = true
	}

	if runConfig.doLogProtobuf {
		serverConfig["LogFormat"] = "protobuf"

		metricSocketPath, _ := nettest.LocalPath()
		defer os.Remove(metricSocketPath)

		serverConfig["MetricSocketPath"] = metricSocketPath
		serverConfig["LogDestinationPrefix"] = "testprefix"
	}

	if doDSL {

		serverConfig["DSLRelayServiceAddress"] = dslTestConfig.backend.GetAddress()
		serverConfig["DSLRelayCACertificatesFilename"] = dslTestConfig.relayCACertificatesFilename
		serverConfig["DSLRelayHostCertificateFilename"] = dslTestConfig.relayHostCertificateFilename
		serverConfig["DSLRelayHostKeyFilename"] = dslTestConfig.relayHostKeyFilename
	} else if runConfig.doHotReload {
		tlsConfig, err := testutils.NewTestDSLTLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		caFilename, certificateFilename, keyFilename, err := tlsConfig.WriteRelayFiles(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		serverConfig["DSLRelayServiceAddress"] = "127.0.0.1:1"
		serverConfig["DSLRelayCACertificatesFilename"] = caFilename
		serverConfig["DSLRelayHostCertificateFilename"] = certificateFilename
		serverConfig["DSLRelayHostKeyFilename"] = keyFilename
	}

	var proxyProtocolHeaderMACKey []byte
	var proxyProtocolHeaderCustomTLV []byte
	if runConfig.doProxyProtocolHeader {
		if runConfig.doDefaultSponsorID {
			t.Fatalf("invalid test configuration")
		}
		keyID := []byte{0x00, 0x00, 0x00, 0x01}
		proxyProtocolHeaderMACKey = append(
			keyID, prng.Bytes(proxyheader.ProxyProtocolHeaderMACKeySize)...)
		serverConfig["ProxyProtocolHeaderMACKeys"] = map[string]string{
			sponsorID: base64.StdEncoding.EncodeToString(proxyProtocolHeaderMACKey)}
		proxyProtocolHeaderCustomTLV = append(
			[]byte{byte(proxyproto.PP2_TYPE_MAX_CUSTOM)}, prng.Bytes(16)...)
		serverConfig["ProxyProtocolHeaderCustomTLVs"] = map[string]string{
			sponsorID: base64.StdEncoding.EncodeToString(
				proxyProtocolHeaderCustomTLV)}
	} else if runConfig.doReplaceProxyProtocolHeader {
		t.Fatalf("invalid test configuration")
	}

	// Uncomment to enable SIGUSR2 profile dumps
	//serverConfig["ProcessProfileOutputDirectory"] = "/tmp"

	serverConfigJSON, _ = json.Marshal(serverConfig)

	// Reset server_load log reassembly with the expected number of protocol
	// log components.

	expectedServerLoadProtocolLogs := len(tunnelProtocolPorts)
	if protocol.TunnelProtocolUsesLight(runConfig.tunnelProtocol) {
		expectedServerLoadProtocolLogs += 1 // One listener produces two protocol logs.
	} else if runConfig.clientTunnelProtocol != "" {
		expectedServerLoadProtocolLogs += 1 // Demux case
	}
	if runConfig.denyTrafficRules || runConfig.omitAuthorization {
		expectedServerLoadProtocolLogs = 0
	}
	resetReassembleServerLoadLogs(expectedServerLoadProtocolLogs)

	serverTunnelLog := make(chan map[string]interface{}, 1)
	reconnectedServerTunnelLog := make(chan map[string]interface{}, 1)
	reconnectedUniqueUserLog := make(chan struct{}, 1)
	var networkOutageStarted atomic.Bool
	var tacticsRequestLogCount atomic.Int32
	uniqueUserLog := make(chan map[string]interface{}, 1)
	asnDestBytesLog := make(chan map[string]interface{}, 1)
	reloadFilenames := []string{trafficRulesFilename, oslConfigFilename, psinetFilename}
	if doServerTactics {
		reloadFilenames = append(reloadFilenames, tacticsConfigFilename)
	}
	reloadFilenames = append(reloadFilenames,
		blocklistFilename, geoIPCityDatabaseFilename, geoIPISPDatabaseFilename)
	var relayFilenames []string
	if doDSL || runConfig.doHotReload {
		for _, name := range []string{
			"DSLRelayCACertificatesFilename", "DSLRelayHostCertificateFilename", "DSLRelayHostKeyFilename"} {
			relayFilenames = append(relayFilenames, serverConfig[name].(string))
		}
		reloadFilenames = append(reloadFilenames, relayFilenames...)
	}
	configReloadLog := make(chan map[string]interface{}, len(reloadFilenames))

	// Max 3 discovery logs:
	// 1. server startup
	// 2. hot reload of psinet db (runConfig.doHotReload)
	// 3. hot reload of server tactics (runConfig.doHotReload && doServerTactics)
	discoveryLog := make(chan map[string]interface{}, 3)

	// Up to 3 server_load logs: one without a region on start up, followed by
	// a pair including a region after the client connects.
	serverLoadLog := make(chan map[string]interface{}, 3)

	inproxyProxyAnnounceLog := make(chan map[string]interface{}, 1)
	inproxyClientOfferLog := make(chan map[string]interface{}, 1)
	inproxyProxyAnswerLog := make(chan map[string]interface{}, 1)
	inproxyServerProxyQualityLog := make(chan map[string]interface{}, 1)

	logCallback := func(log []byte) {
		logFields := make(map[string]interface{})
		err := json.Unmarshal(log, &logFields)
		if err != nil {
			return
		}

		if logFields["event_name"] == nil {
			if logFields["discovery_strategy"] != nil {
				select {
				case discoveryLog <- logFields:
				default:
				}
			}
			return
		}

		switch logFields["event_name"].(string) {
		case "config_reload":
			select {
			case configReloadLog <- logFields:
			default:
			}
		case "unique_user":
			if networkOutageStarted.Load() {
				sendNotificationReceived(reconnectedUniqueUserLog)
				break
			}
			select {
			case uniqueUserLog <- logFields:
			default:
			}
		case "asn_dest_bytes":
			select {
			case asnDestBytesLog <- logFields:
			default:
			}
		case "server_tunnel":
			if runConfig.doNetworkOutageReconnect {
				// Deliver the log for the tunnel established after the
				// network outage separately, so that the existing checks
				// apply to the first tunnel.
				isFirst, _ := logFields["is_first_tunnel_in_session"].(bool)
				if !isFirst {
					select {
					case reconnectedServerTunnelLog <- logFields:
					default:
					}
					break
				}
			}
			select {
			case serverTunnelLog <- logFields:
			default:
			}
		case "tactics":
			if isTacticsRequest, _ := logFields["is_tactics_request"].(bool); isTacticsRequest {
				tacticsRequestLogCount.Add(1)
			}
		case "server_load":
			select {
			case serverLoadLog <- logFields:
			default:
			}
		case "inproxy_broker":

			event, ok := logFields["broker_event"].(string)
			if !ok {
				t.Errorf("missing inproxy_broker.broker_event")
			}
			switch event {
			case "proxy-announce":
				select {
				case inproxyProxyAnnounceLog <- logFields:
				default:
				}
			case "client-offer":
				select {
				case inproxyClientOfferLog <- logFields:
				default:
				}
			case "proxy-answer":
				select {
				case inproxyProxyAnswerLog <- logFields:
				default:
				}
			case "server-proxy-quality":
				select {
				case inproxyServerProxyQualityLog <- logFields:
				default:
				}
			}
		}
	}

	// Capture log events in order to check both that events are logged and
	// verify expected log contents.
	//
	// For JSON logging mode, the debug helper setLogCallback directly
	// captures each log line.
	//
	// For protobuf logging mode, exercise the IPC mechanism and capture the
	// logs via the IPC recipient handler. Protobuf logs are converted to
	// JSON in order to use the same content checking helpers.

	setLogCallback(logCallback)

	var socketReader *udsipc.Reader
	if runConfig.doLogProtobuf {

		handler := func(data []byte) (retErr error) {
			defer func() {
				if retErr != nil {
					t.Error(retErr.Error())
				}
			}()

			// The Router message is not needed in testing, so we deserialize it to
			// get the byte slice from the Value field, containing the seriailized
			// Psiphond message that we want to work with to reconstruct the log map.
			routedMsg := &pbr.Router{}
			err := proto.Unmarshal(data, routedMsg)
			if err != nil {
				return errors.Trace(err)
			}

			protoMsg := &pb.Psiphond{}
			err = proto.Unmarshal(routedMsg.GetValue(), protoMsg)
			if err != nil {
				return errors.Trace(err)
			}
			routedMsg = nil

			reflectedLogFields := map[string]interface{}{}
			protoToLogFields(protoMsg, reflectedLogFields, runConfig)

			eventName, _ := reflectedLogFields["event_name"].(string)

			if strings.HasPrefix(eventName, "server_load") {

				// Multiple protobuf server_load* logs are reassembled into
				// one JSON server_load log.
				reflectedLogFields, err = reassembleServerLoadLog(
					eventName, reflectedLogFields)
				if err != nil {
					return errors.Trace(err)
				}
			}

			if reflectedLogFields != nil {
				jsonLog, err := json.Marshal(reflectedLogFields)
				if err != nil {
					return errors.Trace(err)
				}
				logCallback(jsonLog)
			}
			return nil
		}

		socketReader, err = udsipc.NewReader(
			handler,
			serverConfig["MetricSocketPath"].(string))
		if err != nil {
			t.Fatalf("error creating metric socket reader: %s", err)
		}

		socketReader.Start()
		defer func() {
			readerShutdownCtx, readerShutdownCtxCancel :=
				context.WithDeadline(context.Background(), time.Now())
			readerShutdownCtxCancel()
			socketReader.Stop(readerShutdownCtx)
		}()
	}

	// run flow inspector if requested
	var flowInspectorProxy *flowInspectorProxy
	if runConfig.inspectFlows || runConfig.lengthStructureCheck {
		flowInspectorProxy, err = newFlowInspectorProxy()
		if err != nil {
			t.Fatalf("error starting flow inspector: %s", err)
		}
		flowInspectorProxy.start()
		defer flowInspectorProxy.close()
	}

	// run server

	serverWaitGroup := new(sync.WaitGroup)
	serverWaitGroup.Add(1)
	go func() {
		defer serverWaitGroup.Done()

		// Workaround for one-time logging initialization that persists across
		// test runs. Reset logging to uninitialized. This assumes the
		// previous run has completed and not left any dangling goroutines
		// that may access these variables.
		if log != nil {
			log = nil
			initLogging = sync.Once{}
		}

		err := RunServices(serverConfigJSON)
		if err != nil {
			// TODO: wrong goroutine for t.FatalNow()
			t.Errorf("error running server: %s", err)
		}
	}()

	stopServer := func() {

		// Test: orderly server shutdown

		p, _ := os.FindProcess(os.Getpid())
		p.Signal(os.Interrupt)

		shutdownTimeout := time.NewTimer(5 * time.Second)

		shutdownOk := make(chan struct{}, 1)
		go func() {
			serverWaitGroup.Wait()
			shutdownOk <- struct{}{}
		}()

		select {
		case <-shutdownOk:
		case <-shutdownTimeout.C:
			t.Fatalf("server shutdown timeout exceeded")
		}
	}

	// Stop server on early exits due to failure.
	defer func() {
		if stopServer != nil {
			stopServer()
		}
	}()

	// TODO: monitor logs for more robust wait-until-loaded. For example,
	// especially with the race detector on, QUIC-OSSH tests can fail as the
	// client sends its initial packet before the server is ready.
	time.Sleep(1 * time.Second)

	// Test: hot reload (of psinet and traffic rules)

	if runConfig.doHotReload {

		// Change discovery servers. Tests that discovery switches over to
		// these new servers.
		discoveryServers, err = newDiscoveryServers([]string{"3.3.3.3"})
		if err != nil {
			t.Fatalf("newDiscoveryServers failed: %s\n", err)
		}

		// Pave new config files with different random values.
		sponsorID, expectedHomepageURL = pavePsinetDatabaseFile(
			t, psinetFilename, "", runConfig.doDefaultSponsorID, psinetValidServerEntryTags, discoveryServers)

		propagationChannelID = paveOSLConfigFile(t, oslConfigFilename)

		paveTrafficRulesFile(
			t,
			trafficRulesFilename,
			propagationChannelID,
			accessType,
			authorizationIDStr,
			runConfig.requireAuthorization,
			runConfig.denyTrafficRules,
			livenessTestSize)

		if doServerTactics {
			// Pave new tactics file with different discovery strategy. Tests
			// that discovery switches over to the new strategy.
			paveTacticsConfigFile(
				t,
				tacticsConfigFilename,
				tacticsRequestPublicKey,
				tacticsRequestPrivateKey,
				tacticsRequestObfuscatedKey,
				clientTunnelProtocol,
				sponsorID,
				propagationChannelID,
				livenessTestSize,
				runConfig.doBurstMonitor,
				runConfig.doASNDestBytes,
				runConfig.applyPrefix,
				runConfig.forceFragmenting,
				"consistent",
				enableDSLFetcher,
				inproxyTacticsParametersJSON,
				runConfig.doRestrictInproxy,
				generateConfigParams.ProviderID,
				runConfig.doProxyProtocolHeader)
		}

		expectedReloadNames := map[string]string{
			trafficRulesFilename:      "traffic-rules-config",
			oslConfigFilename:         "osl-config",
			psinetFilename:            "psinet-database",
			tacticsConfigFilename:     "tactics-config",
			blocklistFilename:         "blocklist",
			geoIPCityDatabaseFilename: "geoip2-city-database",
			geoIPISPDatabaseFilename:  "geoip2-isp-database",
			relayFilenames[0]:         "dsl-ca-certificates",
			relayFilenames[1]:         "dsl-host-certificate",
			relayFilenames[2]:         "dsl-host-key",
		}

		reload := func(changed []string, tlsError bool) {
			t.Helper()
			expectedHashes := make(map[string]string)
			for _, filename := range reloadFilenames {
				content, err := os.ReadFile(filename)
				if err != nil {
					t.Fatal(err)
				}
				expectedHashes[filename] = fmt.Sprintf("%x", sha256.Sum256(content))
			}
			p, err := os.FindProcess(os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			err = p.Signal(syscall.SIGUSR1)
			if err != nil {
				t.Fatal(err)
			}
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			for range reloadFilenames {
				select {
				case fields := <-configReloadLog:
					filename, _ := fields["file_path"].(string)
					hash, ok := expectedHashes[filename]
					if !ok || fields["name"] != expectedReloadNames[filename] ||
						fields["hash_sha256"] != hash || fields["reloaded"] != slices.Contains(changed, filename) {
						t.Fatalf("unexpected config_reload: %+v", fields)
					}
					reloadErrors, ok := fields["errors"].([]interface{})
					if !ok {
						t.Fatalf("missing config_reload.errors: %+v", fields)
					}
					if tlsError && slices.Contains(relayFilenames, filename) {
						if len(reloadErrors) != 1 || !strings.Contains(fmt.Sprint(reloadErrors[0]), "AppendCertsFromPEM failed") {
							t.Fatalf("missing TLS reload error: %+v", fields)
						}
					} else if len(reloadErrors) != 0 {
						t.Fatalf("unexpected config_reload.errors: %+v", fields)
					}
					delete(expectedHashes, filename)
				case <-timer.C:
					t.Fatalf("missing config_reload events: %v", expectedHashes)
				}
			}
		}
		changed := []string{trafficRulesFilename, oslConfigFilename, psinetFilename}
		if doServerTactics {
			changed = append(changed, tacticsConfigFilename)
		}
		reload(changed, false)
		reload(nil, false)

		caFilename := relayFilenames[0]
		caContent, err := os.ReadFile(caFilename)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(caFilename, []byte("invalid CA certificate"), 0600)
		if err != nil {
			t.Fatal(err)
		}
		reload(nil, true)
		reload(nil, true)
		err = os.WriteFile(caFilename, caContent, 0600)
		if err != nil {
			t.Fatal(err)
		}
		reload(relayFilenames, false)
		reload(nil, false)

		// After reloading psinet, the new sponsorID/expectedHomepageURL
		// should be active, as tested in the client "Homepage" notice
		// handler below.
	}

	// Exercise server_load logging
	p, _ := os.FindProcess(os.Getpid())
	p.Signal(syscall.SIGUSR2)

	timer := time.NewTimer(1 * time.Second)
	select {
	case <-serverLoadLog:
	case <-timer.C:
		t.Fatalf("missing server load log")
	}
	timer.Stop()

	// run light proxy if configured

	var lightProxyEntry []byte
	const lightProxyEntryTracker = 0x0102030405060708
	expectLightProxyEntryTracker := int64(lightProxyEntryTracker)
	if runConfig.usePersonalLightProxyTunnel {
		expectLightProxyEntryTracker = psiphon.LightProxyEntryTrackerPersonalPairing
	}
	var tunnelLightProxyID string
	if useLightProxyTunnel {
		var stopLightProxy func()
		lightProxyEntry, tunnelLightProxyID, stopLightProxy, err =
			startLightProxy(
				t.TempDir(),
				psiphonServerAddress,
				serverEntrySignaturePublicKey,
				clientTunnelProtocol,
				runConfig.usePersonalLightProxyTunnel,
				lightProxyPrivateKey,
				lightTrustedProxyAuthorization)
		if err != nil {
			t.Fatalf("error starting light proxy: %s", err)
		}
		defer stopLightProxy()
		if tunnelLightProxyID != lightProxyID {
			t.Fatal("entry proxy ID does not match report signing key")
		}
	}

	if runConfig.useLightProxyFallback {
		// The fallback entry is configured but never dialed; only the
		// connected request metrics are exercised.
		proxyConfig, entry, err := light.Generate(
			prng.HexString(8),
			nil,
			[]light.ProxyAddress{
				{IPAddress: "127.0.0.1", Port: 443, Protocol: light.LIGHT_PROTOCOL_TLS},
			},
			"example.org",
			"",
			0.5,
			protocol.TLS_PROFILE_CHROME_133,
			0.5,
			0,
			0,
			0,
			0,
			time.Hour,
			nil,
			nil,
			nil,
			nil,
			psiphonServerAddress,
			"",
			"")
		if err != nil {
			t.Fatalf("error generating light proxy entry: %s", err)
		}
		lightProxyEntry = entry
		lightProxyID = proxyConfig.ProxyID
	}

	// reset client datastore

	_ = os.RemoveAll(filepath.Join(testDataDirName, psiphon.PsiphonDataDirectoryName))

	// configure client

	values.SetSSHClientVersionsSpec(values.NewPickOneSpec(testSSHClientVersions))

	values.SetUserAgentsSpec(values.NewPickOneSpec(testUserAgents))

	// TODO: currently, TargetServerEntry only works with one tunnel
	numTunnels := 1
	localSOCKSProxyPort := 1081
	localHTTPProxyPort := 8081

	// Use a distinct suffix for network ID for each test run to ensure tactics
	// from different runs don't apply; this is a workaround for the singleton
	// datastore.
	networkID := fmt.Sprintf("WIFI-%s", time.Now().String())
	jsonNetworkID := fmt.Sprintf(`,"NetworkID" : "%s"`, networkID)

	jsonLimitTLSProfiles := ""
	if runConfig.tlsProfile != "" {
		jsonLimitTLSProfiles = fmt.Sprintf(`,"LimitTLSProfiles" : ["%s"]`, runConfig.tlsProfile)
	}

	testClientFeaturesJSON, _ := json.Marshal(testClientFeatures)

	clientConfigJSON := fmt.Sprintf(`
    {
        "ClientVersion" : "%d",
        "ClientPlatform" : "%s",
        "ClientFeatures" : %s,
        "SponsorId" : "0000000000000000",
        "PropagationChannelId" : "0000000000000000",
        "DeviceRegion" : "%s",
        "DeviceLocation" : "%s",
        "DisableRemoteServerListFetcher" : true,
        "EstablishTunnelPausePeriodSeconds" : 1,
        "ConnectionWorkerPoolSize" : %d,
        "LimitTunnelProtocols" : ["%s"]
        %s
        %s
    }`,
		testClientVersion,
		testClientPlatform,
		string(testClientFeaturesJSON),
		testDeviceRegion,
		testDeviceLocation,
		numTunnels,
		clientTunnelProtocol,
		jsonLimitTLSProfiles,
		jsonNetworkID)

	// Don't print initial config setup notices
	err = psiphon.SetNoticeWriter(io.Discard)
	if err != nil {
		t.Fatalf("error setting notice writer: %s", err)
	}
	defer psiphon.ResetNoticeWriter()

	clientConfig, err := psiphon.LoadConfig([]byte(clientConfigJSON))
	if err != nil {
		t.Fatalf("error processing configuration file: %s", err)
	}

	clientConfig.DataRootDirectory = testDataDirName

	if !runConfig.doDefaultSponsorID {
		clientConfig.SponsorId = sponsorID
	}
	clientConfig.PropagationChannelId = propagationChannelID
	clientConfig.TunnelPoolSize = numTunnels
	clientConfig.LocalSocksProxyPort = localSOCKSProxyPort
	clientConfig.LocalHttpProxyPort = localHTTPProxyPort
	clientConfig.EmitSLOKs = true
	clientConfig.EmitServerAlerts = true
	clientConfig.EnableDSLAccessTokenRegistration = runConfig.testDSLAccessToken
	dslAccessTokenReceived := make(chan struct{}, 1)
	clientConfig.OnAccessToken = func(token string) {
		if !runConfig.testDSLAccessToken {
			t.Errorf("unexpected DSL access token callback")
		} else if token != base64.RawURLEncoding.EncodeToString(testDSLAccessToken) {
			t.Errorf("DSL access token callback did not deliver the expected token")
		} else {
			sendNotificationReceived(dslAccessTokenReceived)
		}
	}

	// In the classic test path, TargetServerEntry is used to specify the
	// server enrty. In the DSL test case, the server entry is fetched from
	// the mock.DSL backend.
	if !doDSL {
		clientConfig.TargetServerEntry = string(encodedServerEntry)
	}

	if runConfig.useLightProxyFallback {
		clientConfig.EnableLightProxyFallback = true
		clientConfig.FallbackLightProxyEntry = lightProxyEntry
		clientConfig.FallbackLightProxyEntryTracker = lightProxyEntryTracker
	}

	var lightIngressQUICVersion, lightEgressQUICVersion string
	if useLightProxyTunnel {
		if runConfig.usePersonalLightProxyTunnel {
			clientConfig.EnablePersonalLightProxyTunnels = true
			if runConfig.prependUnreachablePersonalLightProxyEntry {
				// Round robin must reach the second entry.
				clientConfig.PersonalLightProxyEntries = append(
					clientConfig.PersonalLightProxyEntries,
					generateUnreachablePersonalLightProxyEntry(t, psiphonServerAddress))
			}
			clientConfig.PersonalLightProxyEntries = append(
				clientConfig.PersonalLightProxyEntries, lightProxyEntry)
		}
		one, zero := 1.0, 0.0
		padding := 64
		clientConfig.LightTunnelIngressLimitTLSProfiles = []string{protocol.TLS_PROFILE_CHROME_133}
		clientConfig.LightTunnelEgressLimitTLSProfiles = []string{protocol.TLS_PROFILE_CHROME_133}
		clientConfig.LightTunnelIngressSelectRandomizedTLSProfileProbability = &zero
		clientConfig.LightTunnelEgressSelectRandomizedTLSProfileProbability = &zero
		quicVersions := []string{
			protocol.QUIC_VERSION_V1,
			protocol.QUIC_VERSION_RANDOMIZED_V1,
			protocol.QUIC_VERSION_OBFUSCATED_V1,
		}
		if protocol.TunnelProtocolUsesLightQUICIngress(clientTunnelProtocol) {
			lightIngressQUICVersion = quicVersions[prng.Intn(len(quicVersions))]
			clientConfig.LightTunnelIngressLimitQUICVersions = []string{lightIngressQUICVersion}
			t.Logf("Light ingress QUIC version: %s", lightIngressQUICVersion)

			// Exercise the Light ingress QUIC metrics.
			clientConfig.QUICDisablePathMTUDiscoveryProbability = &one
			clientConfig.ObfuscatedQUICNonceTransformSpecs = transforms.Specs{
				"TEST": {{"", ""}},
			}
			clientConfig.ObfuscatedQUICNonceTransformScopedSpecNames = transforms.ScopedSpecNames{
				"": {"TEST"},
			}
			clientConfig.ObfuscatedQUICNonceTransformProbability = &one
		}
		if protocol.TunnelProtocolUsesLightQUICEgress(clientTunnelProtocol) {
			lightEgressQUICVersion = quicVersions[prng.Intn(len(quicVersions))]
			clientConfig.LightTunnelEgressLimitQUICVersions = []string{lightEgressQUICVersion}
			t.Logf("Light egress QUIC version: %s", lightEgressQUICVersion)
		}
		clientConfig.LightTunnelIngressCustomHostNameRegexes = []string{`light-ingress\.example\.org`}
		clientConfig.LightTunnelEgressCustomHostNameRegexes = []string{`light-egress\.example\.org`}
		clientConfig.LightTunnelIngressCustomHostNameProbability = &one
		clientConfig.LightTunnelEgressCustomHostNameProbability = &one
		clientConfig.LightTunnelTLSFragmentClientHelloProbability = &one
		clientConfig.LightTunnelTLSPaddingProbability = &one
		clientConfig.LightTunnelMinTLSPadding = &padding
		clientConfig.LightTunnelMaxTLSPadding = &padding
	}

	// Exercise the WaitForNetworkConnectivity wired-up code path.
	clientConfig.NetworkConnectivityChecker = &networkConnectivityChecker{}

	// minOutageDuration is shorter than the default TacticsWaitPeriod, so
	// the network is restored before TacticsWaitPeriod would elapse. If the
	// client were to make a tactics request after the network is restored,
	// it would wait for that request before establishing a tunnel, and the
	// request would be logged.
	minOutageDuration := 2 * time.Second
	var outageNetworkState *testOutageNetworkState
	var reconnectDuration time.Duration

	if runConfig.doNetworkOutageReconnect {
		if !doClientTactics {
			t.Fatalf("invalid test run configuration")
		}

		outageNetworkState = &testOutageNetworkState{
			networkID:         networkID,
			minOutageDuration: minOutageDuration,
		}
		clientConfig.NetworkConnectivityChecker = outageNetworkState
		clientConfig.NetworkIDGetter = outageNetworkState
	}

	if runConfig.inspectFlows || runConfig.lengthStructureCheck {
		trueVal := true
		clientConfig.UpstreamProxyURL = fmt.Sprintf("socks5://%s", flowInspectorProxy.listener.Addr())
		clientConfig.UpstreamProxyAllowAllServerEntrySources = &trueVal
	}

	if runConfig.doSplitTunnel {
		clientConfig.SplitTunnelOwnRegion = true
	}

	if !runConfig.omitAuthorization {
		clientConfig.Authorizations = []string{clientAuthorization}
	}

	// When using TLS-OSSH the test expects the server to log the fields
	// tls_ossh_sni_server_name and tls_ossh_transformed_host_name, which are
	// only shipped by the client when the host name is transformed.
	//
	// Also a workaround for UNFRONTED-MEEK-HTTP not supporting tactics requests.
	// See limitation documented in protocol.TunnelProtocolSupportsTactics.
	if protocol.TunnelProtocolUsesTLSOSSH(clientTunnelProtocol) ||
		protocol.TunnelProtocolUsesMeekHTTPNormalizer(clientTunnelProtocol) {

		transformHostNameProbability := 1.0
		clientConfig.TransformHostNameProbability = &transformHostNameProbability
		clientConfig.CustomHostNameRegexes = []string{testCustomHostNameRegex}
		customHostNameProbability := 1.0
		clientConfig.CustomHostNameProbability = &customHostNameProbability
		clientConfig.CustomHostNameLimitProtocols = []string{clientTunnelProtocol}

		if protocol.TunnelProtocolUsesMeekHTTPNormalizer(clientTunnelProtocol) {
			pickUserAgentProbability := 1.0
			clientConfig.PickUserAgentProbability = &pickUserAgentProbability
		}
	}

	if runConfig.doSteeringIP {

		if runConfig.tunnelProtocol != protocol.TUNNEL_PROTOCOL_FRONTED_MEEK {
			t.Fatalf("steering IP test requires FRONTED-MEEK-OSSH")
		}

		protocol.SetFrontedMeekHTTPDialPortNumber(psiphonServerPort)

		// Note that in an actual fronting deployment, the steering IP header
		// is added to the HTTP request by the CDN and any ingress steering
		// IP header would be stripped to avoid spoofing. To facilitate this
		// test case, we just have the client add the steering IP header as
		// if it were the CDN.

		headers := make(http.Header)
		headers.Set("X-Psiphon-Steering-Ip", testSteeringIP)
		clientConfig.MeekAdditionalHeaders = headers
	}

	if runConfig.useLegacyAPIEncoding {
		clientConfig.TargetAPIEncoding = protocol.PSIPHON_API_ENCODING_JSON
	}

	if doInproxy {

		// Limitation: can't exercise DisableTunnels = true since the client
		// is a singleton and so the single instance must act as both a
		// client and proxy. This self-proxy scheme also requires setting
		// InproxySkipAwaitFullyConnected.

		clientConfig.DisableTunnels = false
		clientConfig.InproxyEnableProxy = true
		clientConfig.InproxySkipAwaitFullyConnected = true

		clientConfig.InproxyProxySessionPrivateKey = inproxyTestConfig.proxySessionPrivateKey
		clientConfig.InproxyMaxClients = 1 // Deprecated; kept to make sure nothing breaks.
		clientConfig.InproxyMaxCommonClients = 1
		clientConfig.InproxyMaxPersonalClients = 0
		clientConfig.InproxyLimitUpstreamBytesPerSecond = 0
		clientConfig.InproxyLimitDownstreamBytesPerSecond = 0
		clientConfig.ServerEntrySignaturePublicKey = inproxyTestConfig.brokerServerEntrySignaturePublicKey

		if runConfig.doPersonalPairing {

			psiphon.SetAllowOverlappingPersonalCompartmentIDs(true)
			defer psiphon.SetAllowOverlappingPersonalCompartmentIDs(false)

			clientConfig.InproxyClientPersonalCompartmentID = inproxyTestConfig.personalCompartmentID
			clientConfig.InproxyProxyPersonalCompartmentID = inproxyTestConfig.personalCompartmentID
			clientConfig.InproxyMaxPersonalClients = 1
		}

		// Simulate a CDN adding required HTTP headers by injecting them at
		// the client.
		headers := make(http.Header)
		for name, value := range inproxyTestConfig.brokerMeekRequiredHeaders {
			headers.Add(name, value)
		}
		clientConfig.MeekAdditionalHeaders = headers

		// Configure the CAs required to verify the broker TLS certificate.
		clientConfig.TrustedCACertificatesFilename = filepath.Join(testDataDirName, "rootCAs")
		err = ioutil.WriteFile(
			clientConfig.TrustedCACertificatesFilename,
			[]byte(inproxyTestConfig.brokerServerCertificate),
			0600)
		if err != nil {
			t.Fatalf("WriteFile failed: %s", err)
		}
	} else if runConfig.doPersonalPairing {
		personalCompartmentID, err := inproxy.MakeID()
		if err != nil {
			t.Fatalf("inproxy.MakeID failed: %s", err)
		}
		clientConfig.InproxyClientPersonalCompartmentID =
			personalCompartmentID.String()
	}

	if runConfig.doRestrictInproxy {
		// Ensure a fast failure for the rejected handshake request.
		requestTimeout := 1000
		clientConfig.InproxyPsiphonAPIRequestTimeoutMilliseconds = &requestTimeout
	}

	if runConfig.doUncompressedTactics {
		compressTactics := false
		clientConfig.CompressTactics = &compressTactics
	}

	if doMeekPayloadPadding {
		payloadPaddingProbability := 1.0
		clientConfig.MeekPayloadPaddingProbability = &payloadPaddingProbability
	}

	if runConfig.doProxyProtocolHeader {
		enableProxyProtocolHeaders := true
		clientConfig.EnableProxyProtocolHeaders = &enableProxyProtocolHeaders
	}

	err = clientConfig.Commit(false)
	if err != nil {
		t.Fatalf("error committing configuration file: %s", err)
	}

	if doClientTactics {
		// Configure nonfunctional values that must be overridden by tactics.

		applyParameters := make(map[string]interface{})

		applyParameters[parameters.TunnelConnectTimeout] = "1s"
		applyParameters[parameters.TunnelRateLimits] = common.RateLimits{WriteBytesPerSecond: 1}

		err = clientConfig.SetParameters("", true, applyParameters)
		if err != nil {
			t.Fatalf("SetParameters failed: %s", err)
		}

	} else {

		// Directly apply same parameters that would've come from tactics.

		applyParameters := make(map[string]interface{})

		if runConfig.applyPrefix {

			if protocol.TunnelProtocolIsObfuscatedSSH(runConfig.tunnelProtocol) {

				applyParameters[parameters.OSSHPrefixSpecs] = transforms.Specs{
					"TEST": {{"", "\x00{200}"}},
				}
				applyParameters[parameters.OSSHPrefixScopedSpecNames] = transforms.ScopedSpecNames{
					"": {"TEST"},
				}
				applyParameters[parameters.OSSHPrefixProbability] = 1.0
				applyParameters[parameters.OSSHPrefixSplitMinDelay] = "10ms"
				applyParameters[parameters.OSSHPrefixSplitMaxDelay] = "20ms"

				applyParameters[parameters.OSSHPrefixEnableFragmentor] = runConfig.forceFragmenting

			} else if protocol.TunnelProtocolUsesShadowsocks(runConfig.tunnelProtocol) {

				applyParameters[parameters.ShadowsocksPrefixSpecs] = transforms.Specs{
					"TEST": {{"", "\x00{16}"}},
				}
				applyParameters[parameters.ShadowsocksPrefixScopedSpecNames] = transforms.ScopedSpecNames{
					"": {"TEST"},
				}
				applyParameters[parameters.ShadowsocksPrefixProbability] = 1.0
			}
		}

		if runConfig.forceFragmenting {
			applyParameters[parameters.FragmentorLimitProtocols] = protocol.TunnelProtocols{runConfig.tunnelProtocol}
			applyParameters[parameters.FragmentorProbability] = 1.0
			applyParameters[parameters.FragmentorMinTotalBytes] = 1000
			applyParameters[parameters.FragmentorMaxTotalBytes] = 2000
			applyParameters[parameters.FragmentorMinWriteBytes] = 1
			applyParameters[parameters.FragmentorMaxWriteBytes] = 100
			applyParameters[parameters.FragmentorMinDelay] = 1 * time.Millisecond
			applyParameters[parameters.FragmentorMaxDelay] = 10 * time.Millisecond
		}

		if runConfig.forceLivenessTest {
			applyParameters[parameters.InitialLivenessTest] = parameters.LivenessTestSpecs{
				"": &parameters.LivenessTestSpec{
					MinUpstreamBytes:   livenessTestSize,
					MaxUpstreamBytes:   livenessTestSize,
					MinDownstreamBytes: livenessTestSize,
					MaxDownstreamBytes: livenessTestSize,
				},
			}
			applyParameters[parameters.LivenessTest] = parameters.LivenessTestSpecs{
				"": &parameters.LivenessTestSpec{
					MinUpstreamBytes:   livenessTestSize,
					MaxUpstreamBytes:   livenessTestSize,
					MinDownstreamBytes: livenessTestSize,
					MaxDownstreamBytes: livenessTestSize,
				},
			}
		}

		if runConfig.doPruneServerEntries {
			applyParameters[parameters.PsiphonAPIStatusRequestShortPeriodMin] = 1 * time.Second
			applyParameters[parameters.PsiphonAPIStatusRequestShortPeriodMax] = 1 * time.Second

			if runConfig.checkPruneServerEntries {

				// Set a low MaxSendBytes in order to exercise repeated check
				// prune requests. Also set a short deadline for the
				// subsequent status requests, as the default is minutes later.

				applyParameters[parameters.CheckServerEntryTagsRepeatRatio] = 0.0001
				applyParameters[parameters.CheckServerEntryTagsRepeatMinimum] = 0
				applyParameters[parameters.CheckServerEntryTagsMaxSendBytes] =
					(len(pruneServerEntryTestCases) / 2) * 43

				applyParameters[parameters.PsiphonAPIStatusRequestPeriodMin] = 1 * time.Second
				applyParameters[parameters.PsiphonAPIStatusRequestPeriodMax] = 1 * time.Second

			} else {

				// Force exercising the failed_tunnel prune code path.

				applyParameters[parameters.CheckServerEntryTagsEnabled] = false
			}
		}

		err = clientConfig.SetParameters("", false, applyParameters)
		if err != nil {
			t.Fatalf("SetParameters failed: %s", err)
		}
	}

	// connect to server with client

	err = psiphon.OpenDataStore(clientConfig)
	if err != nil {
		t.Fatalf("error initializing client datastore: %s", err)
	}
	defer psiphon.CloseDataStore()

	if runConfig.useCommonLightProxyTunnel {
		if err := psiphon.StoreCommonLightTunnelProxyEntry(lightProxyEntry, lightProxyEntryTracker); err != nil {
			t.Fatal(err)
		}
	}

	// Test unique user counting cases.
	var expectUniqueUser bool
	switch lastConnectedUpdateCount % 3 {
	case 0:
		// Mock no last_connected.
		psiphon.SetKeyValue("lastConnected", "")
		expectUniqueUser = true
	case 1:
		// Mock previous day last_connected.
		psiphon.SetKeyValue(
			"lastConnected",
			time.Now().UTC().AddDate(0, 0, -1).Truncate(1*time.Hour).Format(time.RFC3339))
		expectUniqueUser = true
	case 2:
		// Mock same day last_connected.
		psiphon.SetKeyValue(
			"lastConnected",
			time.Now().UTC().Add(-1*time.Minute).Truncate(1*time.Hour).Format(time.RFC3339))
		expectUniqueUser = false
	}

	// Store prune server entry test server entries and failed tunnel records.
	storePruneServerEntriesTest(
		t, runConfig, testDataDirName, pruneServerEntryTestCases)

	if doDSL {

		// Set up SLOKs and server entries required for the DSL test.

		err := configureDSLTestServerEntries(
			dslTestConfig,
			string(encodedServerEntry),
			clientTunnelProtocol,
			serverEntrySignaturePublicKey,
			serverEntrySignaturePrivateKey)
		if err != nil {
			t.Fatalf("configureDSLTestServerEntries failed: %s", err)
		}
	}

	controller, err := psiphon.NewController(clientConfig)
	if err != nil {
		t.Fatalf("error creating client controller: %s", err)
	}

	// Test: drop client events recorded before connection

	controller.RecordClientEvent("before-connect")

	connectedServer := make(chan struct{}, 1)
	inproxyActivity := make(chan struct{}, 1)
	tunnelsEstablished := make(chan struct{}, 1)
	homepageReceived := make(chan struct{}, 1)
	var clientRegionReceived atomic.Bool
	slokSeeded := make(chan struct{}, 1)
	numPruneNotices := 0
	pruneServerEntriesNoticesEmitted := make(chan struct{}, 1)
	serverAlertDisallowedNoticesEmitted := make(chan struct{}, 1)
	untunneledPortForward := make(chan struct{}, 1)
	discardTunnel := make(chan struct{}, 1)
	tunneledDSLFetched := make(chan struct{}, 1)
	dslAccessTokenAvailable := make(chan struct{}, 1)

	psiphon.ResetNoticeWriter()
	err = psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(
		func(notice []byte) {

			noticeType, payload, err := psiphon.GetNotice(notice)
			if err != nil {
				return
			}

			printNotice := false

			switch noticeType {

			case "ConnectedServer":
				// Check that client connected with the expected protocol.
				protocol := payload["protocol"].(string)
				if protocol != clientTunnelProtocol {
					// TODO: wrong goroutine for t.FatalNow()
					t.Errorf("unexpected protocol: %s", protocol)
				}
				sendNotificationReceived(connectedServer)

			case "Tunnels":
				count := int(payload["count"].(float64))
				if count >= numTunnels {
					sendNotificationReceived(tunnelsEstablished)
				}

			case "ClientRegion":
				clientRegionReceived.Store(true)

			case "Homepage":
				homepageURL := payload["url"].(string)
				if homepageURL != expectedHomepageURL {
					// TODO: wrong goroutine for t.FatalNow()
					t.Errorf("unexpected homepage: %s", homepageURL)
				}
				sendNotificationReceived(homepageReceived)

			case "SLOKSeeded":
				sendNotificationReceived(slokSeeded)

			case "PruneServerEntry":
				numPruneNotices += 1
				if numPruneNotices == expectedNumPruneNotices {
					sendNotificationReceived(pruneServerEntriesNoticesEmitted)
				}

			case "ServerAlert":
				reason := payload["reason"].(string)
				actionURLsPayload := payload["actionURLs"].([]interface{})
				actionURLs := make([]string, len(actionURLsPayload))
				for i, value := range actionURLsPayload {
					actionURLs[i] = value.(string)
				}
				if reason == protocol.PSIPHON_API_ALERT_DISALLOWED_TRAFFIC &&
					reflect.DeepEqual(actionURLs, testDisallowedTrafficAlertActionURLs) {
					sendNotificationReceived(serverAlertDisallowedNoticesEmitted)
				}

			case "Untunneled":
				sendNotificationReceived(untunneledPortForward)

			case "DSLAccessTokenAvailable":
				if !runConfig.testDSLAccessToken {
					t.Errorf("unexpected DSL access token notice")
				} else if len(payload) != 0 {
					t.Errorf("DSL access token notice contains data")
				} else {
					sendNotificationReceived(dslAccessTokenAvailable)
				}

			case "InproxyProxyTotalActivity":

				// Bytes aren't checked here since there's a chance that the
				// last infrequent InproxyProxyTotalActivity notice is posted
				// before any upstream relay.

				connectedClients := int(payload["connectedClients"].(float64))
				if connectedClients == 1 {
					sendNotificationReceived(inproxyActivity)
				}

			case "Info":
				if strings.Contains(payload["message"].(string), "discard tunnel") {
					sendNotificationReceived(discardTunnel)
				}
				if strings.HasPrefix(payload["message"].(string), "DSL: fetched server entries") {
					tunneled := payload["tunneled"].(bool)
					updated := int(payload["updated"].(float64))
					if tunneled && updated > 0 {
						err := checkExpectedDSLPendingPrioritizeDial(clientConfig, networkID)
						if err != nil {
							t.Fatalf("checkExpectedDSLPendingPrioritizeDial failed: %v", err)
						}
						sendNotificationReceived(tunneledDSLFetched)
					}
				}
			}

			if printNotice {
				fmt.Printf("%s\n", string(notice))
			}
		}))
	if err != nil {
		t.Fatalf("error setting notice writer: %s", err)
	}
	defer psiphon.ResetNoticeWriter()

	ctx, cancelFunc := context.WithCancel(context.Background())

	controllerWaitGroup := new(sync.WaitGroup)

	controllerWaitGroup.Add(1)
	go func() {
		defer controllerWaitGroup.Done()
		controller.Run(ctx)
	}()

	stopClient := func() {
		cancelFunc()

		shutdownTimeout := time.NewTimer(20 * time.Second)

		shutdownOk := make(chan struct{}, 1)
		go func() {
			controllerWaitGroup.Wait()
			shutdownOk <- struct{}{}
		}()

		select {
		case <-shutdownOk:
		case <-shutdownTimeout.C:
			t.Errorf("controller shutdown timeout exceeded")
		}
	}

	// Stop client on early exits due to failure.
	defer func() {
		if stopClient != nil {
			stopClient()
		}
	}()

	// Test: tunnels must be established, and correct homepage
	// must be received, within 30 seconds

	timeoutSignal := make(chan struct{})
	go func() {
		timer := time.NewTimer(30 * time.Second)
		<-timer.C
		close(timeoutSignal)
	}()

	expectDiscardTunnel := runConfig.doRestrictInproxy

	if expectDiscardTunnel {
		waitOnNotification(t, discardTunnel, timeoutSignal, "discard tunnel timeout exceeded")
		return
	} else {
		waitOnNotification(t, connectedServer, timeoutSignal, "connected server timeout exceeded")
		if doInproxy {
			waitOnNotification(t, inproxyActivity, timeoutSignal, "inproxy activity timeout exceeded")
		}
		waitOnNotification(t, tunnelsEstablished, timeoutSignal, "tunnel established timeout exceeded")
		waitOnNotification(t, homepageReceived, timeoutSignal, "homepage received timeout exceeded")
		if protocol.TunnelProtocolUsesLight(clientTunnelProtocol) && !doInproxy {
			p := clientConfig.GetParameters().Get()
			tacticsTag := p.Tag()
			p.Close()
			if (tacticsTag != "") != runConfig.trustedLightProxy {
				t.Fatal("unexpected Light handshake tactics update")
			}
			if clientRegionReceived.Load() != runConfig.trustedLightProxy {
				t.Fatal("unexpected Light client region notice")
			}
		}
		if doDSL {
			waitOnNotification(t, tunneledDSLFetched, timeoutSignal, "tunneled DSL timeout exceeded")
		}
		if runConfig.testDSLAccessToken {
			waitOnNotification(t, dslAccessTokenAvailable, timeoutSignal, "DSL access token timeout exceeded")
			waitOnNotification(t, dslAccessTokenReceived, timeoutSignal, "DSL access token callback timeout exceeded")

			token := controller.GetDSLAccessToken()
			if token != base64.RawURLEncoding.EncodeToString(testDSLAccessToken) {
				t.Fatalf("unexpected DSL access token: %s", token)
			}

			requests := dslTestConfig.backend.GetDSLAccessTokenRegistrationRequests()
			responses := dslTestConfig.backend.GetDSLAccessTokenResponses()
			if len(requests) != len(responses) {
				t.Fatalf("unexpected DSL access token request/response counts: %d/%d", len(requests), len(responses))
			}

			var foundUntunneled, foundTunneled bool
			for i, request := range requests {
				if request.Tunneled {
					if !request.Registration {
						t.Fatal("tunneled DSL request did not register an access token")
					}
					foundTunneled = true
					if !bytes.Equal(responses[i], testDSLAccessToken) {
						t.Fatalf("unexpected tunneled DSL access token response: %x", responses[i])
					}
				} else {
					if request.Registration {
						t.Fatal("untunneled DSL request registered an access token")
					}
					foundUntunneled = true
					if len(responses[i]) != 0 {
						t.Fatalf("unexpected untunneled DSL access token response: %x", responses[i])
					}
				}
			}
			if !foundUntunneled || !foundTunneled {
				t.Fatalf("missing expected DSL access token requests: %v", requests)
			}
		}

		// The tunnel connected, so the local last_connected has been updated.
		lastConnectedUpdateCount += 1
	}

	// Test: record a client event before application traffic

	controller.RecordClientEvent(testClientEvents[0].event)

	if runConfig.doChangeDestBytesConfig {

		if !runConfig.doASNDestBytes {
			t.Fatalf("invalid test configuration")
		}

		// Test: now that the client is connected, change the destination bytes
		// configuration. No stats should be logged, even with an already
		// connected client.

		// Pave tactics without destination bytes.
		paveTacticsConfigFile(
			t,
			tacticsConfigFilename,
			tacticsRequestPublicKey,
			tacticsRequestPrivateKey,
			tacticsRequestObfuscatedKey,
			clientTunnelProtocol,
			sponsorID,
			propagationChannelID,
			livenessTestSize,
			runConfig.doBurstMonitor,
			false,
			runConfig.applyPrefix,
			runConfig.forceFragmenting,
			"consistent",
			enableDSLFetcher,
			inproxyTacticsParametersJSON,
			runConfig.doRestrictInproxy,
			generateConfigParams.ProviderID,
			runConfig.doProxyProtocolHeader)

		p, _ := os.FindProcess(os.Getpid())
		p.Signal(syscall.SIGUSR1)

		// TODO: monitor logs for more robust wait-until-reloaded
		time.Sleep(1 * time.Second)
	}

	expectTrafficFailure := runConfig.denyTrafficRules || (runConfig.omitAuthorization && runConfig.requireAuthorization)

	if runConfig.doTunneledWebRequest {

		// Check any configured PROXY protocol header, including verifying the
		// MAC and inspecting the expected address and custom TLV values. In
		// the doReplaceProxyProtocolHeader case, this also checks that the
		// replacement succeeds.

		var validProxyProtocolHeader atomic.Bool
		if runConfig.doProxyProtocolHeader {
			validateProxyProtocolHeader.Store(func(header *proxyproto.Header) error {
				wireHeader, _ := header.Format()
				timestamp, sourceIP, destinationIP, destinationPort, err :=
					proxyheader.VerifyProxyProtocolHeader(
						proxyProtocolHeaderMACKey[:proxyheader.ProxyProtocolHeaderKeyIDSize],
						proxyProtocolHeaderMACKey[proxyheader.ProxyProtocolHeaderKeyIDSize:],
						wireHeader)
				if err != nil {
					return errors.Trace(err)
				}
				if time.Now().Sub(timestamp).Abs() > 5*time.Second ||
					sourceIP.String() != "127.0.0.1" ||
					destinationIP.String() != "127.0.0.1" ||
					strconv.Itoa(destinationPort) != mockWebServerPort {

					return errors.TraceNew("unexpected PROXY header value")
				}

				tlvs, err := header.TLVs()
				if err != nil {
					return errors.Trace(err)
				}
				if len(tlvs) != 2 ||
					tlvs[0].Type != proxyproto.PP2Type(proxyProtocolHeaderCustomTLV[0]) ||
					!bytes.Equal(tlvs[0].Value, proxyProtocolHeaderCustomTLV[1:]) {

					return errors.TraceNew("unexpected PROXY header custom TLV")
				}
				validProxyProtocolHeader.Store(true)
				return nil
			})
		} else {
			validateProxyProtocolHeader.Store(func(header *proxyproto.Header) error {
				return errors.TraceNew("unexpected PROXY protocol header")
			})
		}

		// Test: tunneled web site fetch

		err = makeTunneledWebRequest(
			runConfig.doReplaceProxyProtocolHeader,
			localHTTPProxyPort,
			mockWebServerURL,
			true,
			mockWebServerExpectedResponse)

		if err == nil {
			if expectTrafficFailure {
				t.Fatalf("unexpected tunneled web request success")
			}
		} else {
			if !expectTrafficFailure {
				t.Fatalf("tunneled web request failed: %s", err)
			}
		}

		if !expectTrafficFailure {
			if runConfig.doProxyProtocolHeader {
				if !validProxyProtocolHeader.Load() {
					t.Fatalf("failed to verify PROXY protocol header")
				}
			} else {
				if validProxyProtocolHeader.Load() {
					t.Fatalf("unexpected PROXY protocol header")
				}
			}
		}
	}

	if runConfig.doTunneledDomainRequest && !expectTrafficFailure {

		// Test: tunneled web site fetch exercising the handleTCPChannel DNS
		// resolver and cache

		err = makeTunneledWebRequest(
			false, localHTTPProxyPort, "https://psiphon.ca", false, "")
		if err != nil {
			t.Fatalf("tunneled web request failed: %s", err)
		}

		// Establish a second port forward to the same domain. The DNS
		// resolution is expected to be cached. This is checked below via the
		// dns_count reported in the server_load log.

		err = makeTunneledWebRequest(
			false, localHTTPProxyPort, "https://psiphon.ca", false, "")
		if err != nil {
			t.Fatalf("tunneled web request failed: %s", err)
		}
	}

	if runConfig.doTunneledNTPRequest {

		// Test: tunneled UDP packets

		udpgwServerAddress := serverConfig["UDPInterceptUdpgwServerAddress"].(string)

		err = makeTunneledNTPRequest(t, localSOCKSProxyPort, udpgwServerAddress)

		if err == nil {
			if expectTrafficFailure {
				t.Fatalf("unexpected tunneled NTP request success")
			}
		} else {
			if !expectTrafficFailure {
				t.Fatalf("tunneled NTP request failed: %s", err)
			}
		}
	}

	// Test: record client events after application traffic

	for _, testCase := range testClientEvents[1:] {
		controller.RecordClientEvent(testCase.event)
	}

	// Test: await SLOK payload or server alert notice

	time.Sleep(1 * time.Second)

	if !expectTrafficFailure {

		waitOnNotification(t, slokSeeded, timeoutSignal, "SLOK seeded timeout exceeded")
		expected := expectedNumSLOKs
		if doDSL {
			expected += len(dslTestConfig.clientSLOKs)
		}

		numSLOKs := psiphon.CountSLOKs()
		if numSLOKs != expected {
			t.Fatalf("unexpected number of SLOKs: %d", numSLOKs)
		}

	} else {

		// Note: in expectTrafficFailure case, timeoutSignal may have already fired.

		waitOnNotification(t, serverAlertDisallowedNoticesEmitted, nil, "")
	}

	// Test: await expected prune server entry notices
	//
	// Note: will take up to PsiphonAPIStatusRequestShortPeriodMax to emit.

	if expectedNumPruneNotices > 0 {
		waitOnNotification(t, pruneServerEntriesNoticesEmitted, nil, "")
	}

	if runConfig.doDanglingTCPConn {

		// Test: client that has established TCP connection but not completed
		// any handshakes must not block/delay server shutdown

		danglingConn, err := net.Dial(
			"tcp", net.JoinHostPort(psiphonServerIPAddress, strconv.Itoa(psiphonServerPort)))
		if err != nil {
			t.Fatalf("TCP dial failed: %s", err)
		}
		defer danglingConn.Close()
	}

	// Test: check for split tunnel notice

	if runConfig.doSplitTunnel {
		if !runConfig.doTunneledWebRequest || expectTrafficFailure {
			t.Fatalf("invalid test run configuration")
		}
		waitOnNotification(t, untunneledPortForward, nil, "")
	} else {
		// There should be no "Untunneled" notice. This check assumes that any
		// unexpected Untunneled notice will have been delivered at this point,
		// after the SLOK notice.
		select {
		case <-untunneledPortForward:
			t.Fatalf("unexpected untunneled port forward")
		default:
		}
	}

	// Trigger server_load logging once more, to exercise
	// sshClient.peakMetrics. As we don't have a reference to the server's
	// Support struct, we can't invoke logServerLoad directly and there's a
	// potential race between asynchronous logServerLoad invocation and
	// client shutdown. For now, we sleep as a workaround.

	p.Signal(syscall.SIGUSR2)
	time.Sleep(1 * time.Second)

	// Test: when the network goes down and the tunnel is reestablished after
	// the network is restored, the client uses its stored tactics and makes
	// no tactics request, and the time spent with no network is excluded
	// from establishment_duration.
	//
	// While the network is down, the client's network ID is "UNKNOWN", for
	// which there are no stored tactics. There are stored tactics for the
	// network ID that is reported once the network is restored.

	expectedTacticsRequestLogCount := tacticsRequestLogCount.Load()

	if runConfig.doNetworkOutageReconnect {

		if expectedTacticsRequestLogCount == 0 {
			t.Fatalf("missing initial tactics request log")
		}

		select {
		case <-tunnelsEstablished:
		default:
		}

		// establishment_duration is reported in the connected request,
		// which has no client notice. Clear last_connected so that the
		// server logs unique_user for the reconnected tunnel's connected
		// request, and wait for that log before stopping the client.
		err := psiphon.SetKeyValue("lastConnected", "")
		if err != nil {
			t.Fatalf("SetKeyValue failed: %s", err)
		}
		networkOutageStarted.Store(true)

		outageNetworkState.goDown()
		controller.NetworkChanged()

		reconnectTimeoutSignal := make(chan struct{})
		reconnectTimer := time.AfterFunc(
			30*time.Second, func() { close(reconnectTimeoutSignal) })
		defer reconnectTimer.Stop()

		waitOnNotification(
			t, tunnelsEstablished, reconnectTimeoutSignal,
			"reconnect tunnel established timeout exceeded")

		restoredTime, ok := outageNetworkState.getRestoredTime()
		if !ok {
			t.Fatalf("tunnel established during network outage")
		}

		// reconnectDuration is the time from when the network was restored
		// until the tunnel was observed as established, which is at least
		// the time the client spent establishing with network connectivity.
		reconnectDuration = time.Since(restoredTime)

		waitOnNotification(
			t, reconnectedUniqueUserLog, reconnectTimeoutSignal,
			"reconnect connected request timeout exceeded")
	}

	// Shutdown to ensure logs/notices are flushed

	stopClient()
	stopClient = nil
	stopServer()
	stopServer = nil

	if runConfig.doLogProtobuf {
		// Ensure logs are drained on the reader side.
		readerShutdownCtx, readerShutdownCtxCancel :=
			context.WithDeadline(context.Background(), time.Now().Add(5*time.Second))
		defer readerShutdownCtxCancel()
		socketReader.Stop(readerShutdownCtx)
	}

	// Test: all expected server logs were emitted

	// For in-proxy tunnel protocols, client BPF tactics are currently ignored and not applied by the 2nd hop.
	expectClientBPFField := psiphon.ClientBPFEnabled() && doClientTactics && !protocol.TunnelProtocolUsesInproxy(runConfig.tunnelProtocol)
	expectServerBPFField := ServerBPFEnabled() && protocol.TunnelProtocolIsDirect(runConfig.tunnelProtocol) && doServerTactics
	expectServerPacketManipulationField := runConfig.doPacketManipulation
	expectBurstFields := runConfig.doBurstMonitor
	expectTCPPortForwardDial := (runConfig.doTunneledWebRequest || runConfig.doTunneledDomainRequest)
	expectTCPDataTransfer := (runConfig.doTunneledWebRequest || runConfig.doTunneledDomainRequest) && !expectTrafficFailure && !runConfig.doSplitTunnel
	expectDomainPortForward := runConfig.doTunneledDomainRequest && !expectTrafficFailure && !runConfig.doSplitTunnel
	// Even with expectTrafficFailure, DNS port forwards will succeed
	expectUDPDataTransfer := runConfig.doTunneledNTPRequest
	expectQUICVersion := ""
	if runConfig.limitQUICVersions {
		expectQUICVersion = limitQUICVersions[0]
	}
	expectASNDestBytes := runConfig.doASNDestBytes && !runConfig.doChangeDestBytesConfig
	expectMeekHTTPVersion := ""
	if protocol.TunnelProtocolUsesMeek(runConfig.tunnelProtocol) {
		if protocol.TunnelProtocolUsesFrontedMeek(runConfig.tunnelProtocol) {
			expectMeekHTTPVersion = "HTTP/2.0"
		} else {
			expectMeekHTTPVersion = "HTTP/1.1"
		}
	}
	expectServerEntryCount := 0
	if doDSL || runConfig.checkPruneServerEntries {
		expectServerEntryCount = protocol.ServerEntryCountRoundingIncrement
	} else if runConfig.doPruneServerEntries {
		expectServerEntryCount = 2 * protocol.ServerEntryCountRoundingIncrement
	}
	expectDSLPrioritized := doDSL
	expectDSLPrioritizedTunnelProtocol := ""
	if doDSL {
		expectDSLPrioritizedTunnelProtocol = clientTunnelProtocol
	}
	expectMeekPayloadPadding := doMeekPayloadPadding
	expectAddedProxyProtocolHeader := runConfig.doProxyProtocolHeader && !runConfig.doReplaceProxyProtocolHeader
	expectReplacedProxyProtocolHeader := runConfig.doProxyProtocolHeader && runConfig.doReplaceProxyProtocolHeader

	select {
	case logFields := <-serverTunnelLog:

		expectCheckServerEntryPruneCount := 0
		if runConfig.checkPruneServerEntries {
			expectCheckServerEntryPruneCount = expectedNumPruneNotices
		}
		err := checkExpectedServerTunnelLogFields(
			runConfig,
			propagationChannelID,
			clientConfig.SponsorId,
			doClientTactics,
			expectClientBPFField,
			expectServerBPFField,
			expectServerPacketManipulationField,
			expectBurstFields,
			expectTCPPortForwardDial,
			expectTCPDataTransfer,
			expectUDPDataTransfer,
			expectDomainPortForward,
			expectQUICVersion,
			passthroughAddress,
			expectMeekHTTPVersion,
			expectCheckServerEntryPruneCount,
			expectServerEntryCount,
			expectDSLPrioritized,
			expectDSLPrioritizedTunnelProtocol,
			expectMeekPayloadPadding,
			expectAddedProxyProtocolHeader,
			expectReplacedProxyProtocolHeader,
			inproxyTestConfig,
			lightProxyID,
			expectLightProxyEntryTracker,
			lightIngressQUICVersion,
			lightEgressQUICVersion,
			logFields)
		if err != nil {
			t.Fatalf("invalid server tunnel log fields: %s", err)
		}
	default:
		t.Fatalf("missing server tunnel log")
	}

	if runConfig.doNetworkOutageReconnect {

		select {
		case logFields := <-reconnectedServerTunnelLog:
			// establishment_duration is logged as a string in JSON logs and
			// as a number in protobuf logs.
			var establishmentDuration float64
			switch v := logFields["establishment_duration"].(type) {
			case float64:
				establishmentDuration = v
			case string:
				var err error
				establishmentDuration, err = strconv.ParseFloat(v, 64)
				if err != nil {
					t.Fatalf("invalid reconnected establishment_duration: %v", v)
				}
			default:
				t.Fatalf("missing reconnected establishment_duration")
			}
			// With the network outage excluded, establishment_duration is
			// no more than reconnectDuration, apart from the brief time
			// before the client starts waiting for network connectivity.
			// Without excluding the outage, establishment_duration also
			// includes the outage, which is at least minOutageDuration. The
			// allowance is between these, and the check doesn't depend on
			// how long the tunnel takes to establish.
			allowance := minOutageDuration / 2
			limit := float64((reconnectDuration + allowance) / time.Millisecond)
			if establishmentDuration > limit {
				// Not fatal, so that the tactics request count check below
				// also runs.
				t.Errorf(
					"unexpected reconnected establishment_duration: %v, limit %v",
					establishmentDuration, limit)
			}
		default:
			t.Fatalf("missing reconnected server tunnel log")
		}

		count := tacticsRequestLogCount.Load()
		if count != expectedTacticsRequestLogCount {
			t.Fatalf(
				"unexpected tactics request count: %d, expected %d",
				count, expectedTacticsRequestLogCount)
		}
	}

	if expectUniqueUser {
		select {
		case logFields := <-uniqueUserLog:
			err := checkExpectedUniqueUserLogFields(
				runConfig,
				logFields)
			if err != nil {
				t.Fatalf("invalid unique user log fields: %s", err)
			}
		default:
			t.Fatalf("missing unique user log")
		}
	} else {
		select {
		case <-uniqueUserLog:
			t.Fatalf("unexpected unique user log")
		default:
		}
	}

	if expectASNDestBytes {
		select {
		case logFields := <-asnDestBytesLog:
			err := checkExpectedASNDestBytesLogFields(
				runConfig,
				logFields)
			if err != nil {
				t.Fatalf("invalid ASN dest bytes log fields: %s", err)
			}
		default:
			t.Fatalf("missing ASN bytes log")
		}
	} else {
		select {
		case <-asnDestBytesLog:
			t.Fatalf("unexpected ASN dest bytes log")
		default:
		}
	}

	select {
	case logFields := <-serverLoadLog:
		if logFields["server_entry_tag"] == nil ||
			fmt.Sprintf("%s", logFields["server_entry_tag"]) == "" {
			t.Fatalf("missing server_entry_tag")
		}
		if doInproxy {
			for _, name := range []string{
				"inproxy_matcher_pass_count",
				"inproxy_matcher_no_match_pass_count",
				"inproxy_matcher_pass_duration_sum_us",
				"inproxy_matcher_pass_duration_max_us",
				"inproxy_matcher_offers_visited",
				"inproxy_matcher_offers_without_eligible_queue",
				"inproxy_matcher_announcements_examined",
			} {
				value, ok := logFields[name].(float64)
				if !ok || value < 0 {
					t.Fatalf("invalid server_load.%s: %v", name, logFields[name])
				}
			}
			if logFields["inproxy_matcher_no_match_pass_count"].(float64) >=
				logFields["inproxy_matcher_pass_count"].(float64) ||
				logFields["inproxy_matcher_offers_visited"].(float64) == 0 ||
				logFields["inproxy_matcher_announcements_examined"].(float64) == 0 {
				t.Fatalf("missing successful matcher work in server_load")
			}
		}
		if expectDomainPortForward {
			dnsCount := int(logFields["dns_count"].(map[string]any)["ALL"].(float64))
			if dnsCount != 1 {
				t.Fatalf("unexpected dns_count: %d", dnsCount)
			}
		}
	default:
		t.Fatalf("missing server load log")
	}

	// Check logs emitted by discovery.

	var expectedDiscoveryStrategy []string

	// Discovery emits 1 log on startup.
	if doServerTactics {
		expectedDiscoveryStrategy = append(expectedDiscoveryStrategy, "classic")
	} else {
		expectedDiscoveryStrategy = append(expectedDiscoveryStrategy, "consistent")
	}
	if runConfig.doHotReload {
		if doServerTactics {
			// Discovery emits 1 log when tactics are reloaded, which happens
			// before the psinet database is reloaded.
			expectedDiscoveryStrategy = append(expectedDiscoveryStrategy, "classic")
		}
		// Discovery emits 1 when the psinet database is reloaded.
		expectedDiscoveryStrategy = append(expectedDiscoveryStrategy, "consistent")
	}

	for _, expectedStrategy := range expectedDiscoveryStrategy {
		select {
		case logFields := <-discoveryLog:
			if strategy, ok := logFields["discovery_strategy"].(string); ok {
				if strategy != expectedStrategy {
					t.Fatalf("expected discovery strategy \"%s\"", expectedStrategy)
				}
			} else {
				t.Fatalf("missing discovery_strategy field")
			}
		default:
			t.Fatalf("missing discovery log")
		}
	}

	// Check in-proxy broker logs. This check also confirms that the server
	// proxy quality report request succeeded.

	logChannels := []chan map[string]interface{}{
		inproxyProxyAnnounceLog,
		inproxyClientOfferLog,
		inproxyProxyAnswerLog,
		inproxyServerProxyQualityLog}
	for _, logChannel := range logChannels {

		// There's no proxy quality report in personal pairing mode.
		expectLog := !(logChannel == inproxyServerProxyQualityLog && runConfig.doPersonalPairing)

		if doInproxy && expectLog {
			select {
			case logFields := <-logChannel:

				if logChannel == inproxyProxyAnswerLog {
					// Successful handlers log no_awaiting_client even for proxy-reported
					// answer errors. A handler error overrides the proxy answer error.
					answerError, _ := logFields["answer_error"].(string)
					handlerOK := logFields["error"] == nil ||
						(answerError != "" &&
							logFields["error"] == fmt.Sprintf("proxy answer error: %s", answerError))
					if handlerOK {
						if _, ok := logFields["no_awaiting_client"].(bool); !ok {
							t.Errorf("missing inproxy_broker.no_awaiting_client")
						}
					}
				}

				// Check that broker receives the correct fronting provider ID.
				//
				// TODO: check more fields
				if logChannel == inproxyProxyAnnounceLog ||
					logChannel == inproxyClientOfferLog ||
					logChannel == inproxyServerProxyQualityLog {
					fronting_provider_id, ok := logFields["fronting_provider_id"].(string)
					if !ok || fronting_provider_id != inproxyTestConfig.brokerFrontingProviderID {
						t.Errorf("unexpected inproxy_broker.fronting_provider_id")
					}
				}

				// Client and proxy broker requests report the
				// broker client that sent them: whether it
				// replayed dial parameters, and its creation
				// ordinal in the broker client manager. The
				// server's proxy quality report is not sent by
				// a managed broker client.
				if logChannel == inproxyProxyAnnounceLog ||
					logChannel == inproxyClientOfferLog {
					if _, ok := logFields["inproxy_broker_is_replay"].(bool); !ok {
						t.Errorf("missing inproxy_broker.inproxy_broker_is_replay")
					}
					if logFields["inproxy_broker_candidate_number"] == nil {
						t.Errorf("missing inproxy_broker.inproxy_broker_candidate_number")
					}
				}
			default:
				t.Fatalf("missing in-proxy broker log")
			}
		} else {
			select {
			case <-logChannel:
				t.Fatalf("unexpected in-proxy broker log")
			default:
			}
		}
	}

	// Emit a dummy DSL relay cached request log to check that the event is
	// properly wired up in protobuf mode.
	//
	// Currently the DSL test here doesn't exercise relay cached requests; see
	// common/dsl/dsl_test.go for unit test coverage.

	CommonLogger(log).LogMetric("dsl_relay_get_server_entries", common.LogFields{})

	// Check that datastore had retained/pruned server entries as expected.
	checkPruneServerEntriesTest(t, runConfig, testDataDirName, pruneServerEntryTestCases)

	var inspectedFlows []*flows
	if runConfig.inspectFlows || runConfig.lengthStructureCheck {
		inspectedFlows = <-flowInspectorProxy.ch
	}

	// Inspect OSSH prefix flows, if applicable.
	if runConfig.inspectFlows && runConfig.applyPrefix && protocol.TunnelProtocolIsObfuscatedSSH(runConfig.tunnelProtocol) {

		serverFlows := inspectedFlows[0]
		clientFlows := inspectedFlows[1]

		expectedClientPrefix := bytes.Repeat([]byte{0x00}, 200)
		expectedServerPrefix := bytes.Repeat([]byte{0x01}, 200)

		if runConfig.forceFragmenting {

			// Fragmentor was applied, so check for prefix in stream dump.
			if !bytes.Equal(clientFlows.streamDump.Bytes()[:200], expectedClientPrefix) {
				t.Fatal("client flow does not have expected prefix")
			}

			if !bytes.Equal(serverFlows.streamDump.Bytes()[:200], expectedServerPrefix) {
				t.Fatal("server flow does not have expected prefix")
			}

			fragmentorMaxWriteBytes := 100
			if len(clientFlows.flows[0].data) > fragmentorMaxWriteBytes {
				t.Fatal("client flow was not fragmented")
			}
			if len(serverFlows.flows[0].data) > fragmentorMaxWriteBytes {
				t.Fatal("server flow was not fragmented")
			}

		} else {
			// Fragmentor was not applied, so check for prefix in first flow.
			if !bytes.Equal(clientFlows.flows[0].data, expectedClientPrefix) {
				t.Fatal("client flow does not have expected prefix")
			}
			if !bytes.Equal(serverFlows.flows[0].data, expectedServerPrefix) {
				t.Fatal("server flow does not have expected prefix")
			}

			// Analyze time between prefix and next packet.
			// client 10-20ms, 30-40ms for server with standard deviation of 2ms.
			clientZtest := testSampleInUniformRange(clientFlows.flows[1].timeDelta.Microseconds(), 10000, 20000, 2000)
			serverZtest := testSampleInUniformRange(serverFlows.flows[1].timeDelta.Microseconds(), 30000, 40000, 2000)

			if !clientZtest {
				t.Fatalf("client write delay after prefix too high: %f ms",
					clientFlows.flows[1].timeDelta.Seconds()*1e3)
			}

			if !serverZtest {
				t.Fatalf("server write delay after prefix too high: %f ms",
					serverFlows.flows[1].timeDelta.Seconds()*1e3)
			}
		}
	}

	if runConfig.lengthStructureCheck {

		serverStream := inspectedFlows[0].streamDump.Bytes()
		clientStream := inspectedFlows[1].streamDump.Bytes()

		// Check that this is the main established tunnel connection rather
		// than other potential shorter, non-tunnel connections through the
		// UpstreamProxyURL, such as tactics fetches.
		minimumInspectedTunnelBytes := len(mockWebServerExpectedResponse)
		if len(serverStream) < minimumInspectedTunnelBytes {
			t.Fatalf(
				"inspected server flow is too short to be the tunnel: got %d bytes, want at least %d",
				len(serverStream),
				minimumInspectedTunnelBytes)
		}

		serverFound := findLengthPrefixedStructure(t, serverStream, 4)
		clientFound := findLengthPrefixedStructure(t, clientStream, 4)
		if serverFound || clientFound {
			t.Fatalf(
				"unexpected length-prefixed structure: server=%v client=%v", serverFound, clientFound)
		}
	}

	if runConfig.doSteeringIP {

		// Access the unexported controller.steeringIPCache
		controllerStruct := reflect.ValueOf(controller).Elem()
		steeringIPCacheField := controllerStruct.FieldByName("steeringIPCache")
		steeringIPCacheField = reflect.NewAt(
			steeringIPCacheField.Type(), unsafe.Pointer(steeringIPCacheField.UnsafeAddr())).Elem()
		steeringIPCache := steeringIPCacheField.Interface().(*lrucache.LRUCache[string, string])

		if steeringIPCache.EstimatedSize() != 1 {
			t.Fatalf("unexpected steering IP cache size: %d", steeringIPCache.EstimatedSize())
		}

		key := fmt.Sprintf(
			"%s %s %s",
			networkID,
			generateConfigParams.FrontingProviderID,
			runConfig.tunnelProtocol)

		entry, ok := steeringIPCache.Get(key)
		if !ok {
			t.Fatalf("no entry for steering IP cache key: %s", key)
		}

		if entry != testSteeringIP {
			t.Fatalf("unexpected cached steering IP: %v", entry)
		}
	}

	expectDiscovery := !protocol.TunnelProtocolUsesLight(clientTunnelProtocol) ||
		runConfig.trustedLightProxy
	err = checkExpectedDiscoveredServer(
		clientConfig, discoveryServers, expectDiscovery)
	if err != nil {
		t.Fatalf("error checking client discovered server: %v", err)
	}
}

func sendNotificationReceived(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func waitOnNotification(t *testing.T, c, timeoutSignal <-chan struct{}, timeoutMessage string) {
	if timeoutSignal == nil {
		<-c
	} else {
		select {
		case <-c:
		case <-timeoutSignal:
			t.Fatal(timeoutMessage)
		}
	}
}

type networkConnectivityChecker struct {
}

func (c *networkConnectivityChecker) HasNetworkConnectivity() int {
	return 1
}

// testOutageNetworkState is a network connectivity checker and network ID
// getter that simulates a network outage. After goDown is called, the
// network is down: HasNetworkConnectivity reports no connectivity and
// GetNetworkID returns "UNKNOWN". The network is restored by the first
// HasNetworkConnectivity call made after minOutageDuration has elapsed, so
// the outage ends when the client checks, without a sleep in the test.
type testOutageNetworkState struct {
	networkID         string
	minOutageDuration time.Duration

	mutex        sync.Mutex
	down         bool
	downTime     time.Time
	restoredTime time.Time
}

func (s *testOutageNetworkState) goDown() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.down = true
	s.downTime = time.Now()
	s.restoredTime = time.Time{}
}

// getRestoredTime returns the time the network was restored after goDown,
// and false when the network is still down.
func (s *testOutageNetworkState) getRestoredTime() (time.Time, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.restoredTime, !s.down && !s.restoredTime.IsZero()
}

func (s *testOutageNetworkState) HasNetworkConnectivity() int {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !s.down {
		return 1
	}
	if time.Since(s.downTime) < s.minOutageDuration {
		return 0
	}
	s.down = false
	s.restoredTime = time.Now()
	return 1
}

func (s *testOutageNetworkState) GetNetworkID() string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.down {
		return "UNKNOWN"
	}
	return s.networkID
}

func protoToLogFields(msg proto.Message, logFields map[string]interface{}, runConfig *runServerConfig) {
	r := msg.ProtoReflect()
	md := r.Descriptor()
	fds := md.Fields()

	getMetricType := func(m *pb.Psiphond) string {
		md := m.ProtoReflect().Descriptor()
		populatedMetric := m.ProtoReflect().WhichOneof(
			md.Oneofs().ByName("metric"),
		)

		return populatedMetric.TextName()
	}

	shouldSkipField := func(fd protoreflect.FieldDescriptor) bool {
		if r.Has(fd) {
			return false
		}

		// Never skip these fields, even if unset
		if slices.Contains([]string{"last_connected", "errors"}, fd.TextName()) {
			return false
		}

		return true
	}

	if logFields == nil {
		logFields = map[string]interface{}{}
	}

	if _, ok := logFields["event_name"]; !ok {
		logFields["event_name"] = getMetricType(msg.(*pb.Psiphond))
	}

	for i := range fds.Len() {
		fd := fds.Get(i)
		fieldValue := r.Get(fd)

		if shouldSkipField(fd) {
			continue
		}

		switch fd.Kind() {
		case protoreflect.MessageKind:
			switch fieldValue.Message().Interface().(type) {
			case *timestamppb.Timestamp:
				if fieldValue.Message().IsValid() {
					ts := fieldValue.Message().Interface().(*timestamppb.Timestamp)
					logFields[fd.TextName()] = ts.AsTime()
				} else {
					logFields[fd.TextName()] = "None"
				}
			default:
				if fieldValue.Message().IsValid() {
					protoToLogFields(fieldValue.Message().Interface(), logFields, runConfig)
				} else if fd.ContainingOneof() == nil {
					protoToLogFields(fieldValue.Message().New().Interface(), logFields, runConfig)
				}
			}
		default:
			if fd.IsList() {
				list := fieldValue.List()
				switch fd.Kind() {
				case protoreflect.StringKind:
					result := make([]string, list.Len())
					for i := 0; i < list.Len(); i++ {
						result[i] = list.Get(i).String()
					}
					logFields[fd.TextName()] = result
				}
			} else {
				logFields[fd.TextName()] = fieldValue.Interface()
			}
		}
	}
}

var (
	reassembledServerLoadLogFields map[string]interface{}
	serverLoadLogComponentSequence []int
)

func resetReassembleServerLoadLogs(expectedProtocolLogs int) {

	// For each runServer test run, the currently expected sequences are:
	// - One server_load triggered at "Exercise server_load logging", with no
	//   server_load_protocol components.
	// - A pair of server_loads at "Trigger server_load logging once more",
	//   with multiple server_load_protocol components, including "ALL"; one
	//   server_load has a region.

	expectedProtocolLogs += 1 // for "ALL"

	serverLoadLogComponentSequence = []int{
		2,
		2 + expectedProtocolLogs,
		2 + expectedProtocolLogs}
}

func reassembleServerLoadLog(
	eventName string,
	reflectedLogFields map[string]interface{}) (map[string]interface{}, error) {

	// Reassemble protobuf server_load components into a single set of fields
	// compatible with the existing JSON log content checker.

	if !strings.HasPrefix(eventName, "server_load") {
		return nil, errors.TraceNew("unexpected non-server_load log")
	}

	i := 0
	for ; i < len(serverLoadLogComponentSequence); i++ {
		if serverLoadLogComponentSequence[i] > 0 {
			break
		}
	}
	if i >= len(serverLoadLogComponentSequence) {
		return nil, errors.TraceNew("unexpected server_load sequence")
	}

	serverLoadLogComponentSequence[i] -= 1

	sequenceComplete := serverLoadLogComponentSequence[i] == 0

	if reassembledServerLoadLogFields == nil {
		reassembledServerLoadLogFields = make(map[string]interface{})
	}

	serverLoadLogFields := reassembledServerLoadLogFields

	switch eventName {
	case "server_load":
		for k, v := range reflectedLogFields {
			serverLoadLogFields[k] = v
		}

	case "server_load_dns":
		if serverLoadLogFields["dns_count"] == nil {
			serverLoadLogFields["dns_count"] = make(map[string]interface{})
		}
		if serverLoadLogFields["dns_failed_count"] == nil {
			serverLoadLogFields["dns_failed_count"] = make(map[string]interface{})
		}
		if serverLoadLogFields["dns_duration"] == nil {
			serverLoadLogFields["dns_duration"] = make(map[string]interface{})
		}
		if serverLoadLogFields["dns_failed_duration"] == nil {
			serverLoadLogFields["dns_failed_duration"] = make(map[string]interface{})
		}

		if dnsServer, ok := reflectedLogFields["dns_server"].(string); ok {
			if dnsCount, ok := reflectedLogFields["dns_count"].(int64); ok {
				serverLoadLogFields["dns_count"].(map[string]interface{})[dnsServer] = float64(dnsCount)
			}
			if dnsFailedCount, ok := reflectedLogFields["dns_failed_count"].(int64); ok {
				serverLoadLogFields["dns_failed_count"].(map[string]interface{})[dnsServer] = float64(dnsFailedCount)
			}
			if dnsDuration, ok := reflectedLogFields["dns_duration"].(int64); ok {
				serverLoadLogFields["dns_duration"].(map[string]interface{})[dnsServer] = float64(dnsDuration)
			}
			if dnsFailedDuration, ok := reflectedLogFields["dns_failed_duration"].(int64); ok {
				serverLoadLogFields["dns_failed_duration"].(map[string]interface{})[dnsServer] = float64(dnsFailedDuration)
			}
		}

	case "server_load_protocol":
		if protocol, ok := reflectedLogFields["protocol"].(string); ok {
			if serverLoadLogFields[protocol] == nil {
				serverLoadLogFields[protocol] = make(map[string]interface{})
			}
			protocolMap := serverLoadLogFields[protocol].(map[string]interface{})

			if acceptedClients, ok := reflectedLogFields["accepted_clients"].(int64); ok {
				protocolMap["accepted_clients"] = acceptedClients
			}
			if establishedClients, ok := reflectedLogFields["established_clients"].(int64); ok {
				protocolMap["established_clients"] = establishedClients
			}
		}
	}

	if sequenceComplete {
		return serverLoadLogFields, nil
	}

	return nil, nil
}

func checkExpectedServerTunnelLogFields(
	runConfig *runServerConfig,
	expectPropagationChannelID string,
	expectSponsorID string,
	expectAppliedTacticsTag bool,
	expectClientBPFField bool,
	expectServerBPFField bool,
	expectServerPacketManipulationField bool,
	expectBurstFields bool,
	expectTCPPortForwardDial bool,
	expectTCPDataTransfer bool,
	expectUDPDataTransfer bool,
	expectDomainPortForward bool,
	expectQUICVersion string,
	expectPassthroughAddress *string,
	expectMeekHTTPVersion string,
	expectCheckServerEntryPruneCount int,
	expectServerEntryCount int,
	expectDSLPrioritized bool,
	expectDSLPrioritizedTunnelProtocol string,
	expectMeekPayloadPadding bool,
	expectAddedProxyProtocolHeader bool,
	expectReplacedProxyProtocolHeader bool,
	inproxyTestConfig *inproxyTestConfig,
	expectLightProxyID string,
	expectLightProxyEntryTracker int64,
	expectLightIngressQUICVersion string,
	expectLightEgressQUICVersion string,
	fields map[string]interface{}) error {

	// Limitations:
	//
	// - client_build_rev not set in test build (see common/buildinfo.go)
	// - egress_region, upstream_proxy_type, upstream_proxy_custom_header_names not exercised in test
	// - fronting_provider_id/meek_dial_ip_address/meek_resolved_ip_address only logged for FRONTED meek protocols

	for _, name := range []string{
		"host_id",
		"server_entry_tag",
		"start_time",
		"duration",
		"session_id",
		"is_first_tunnel_in_session",
		"last_connected",
		"establishment_duration",
		"propagation_channel_id",
		"sponsor_id",
		"client_version",
		"client_platform",
		"client_features",
		"client_events",
		"relay_protocol",
		"device_region",
		"device_location",
		"ssh_client_version",
		"server_entry_region",
		"server_entry_source",
		"server_entry_timestamp",
		"dial_port_number",
		"is_replay",
		"replay_ignored_change",
		"dsl_prioritized",
		"dial_duration",
		"candidate_number",
		"established_tunnels_count",
		"network_latency_multiplier",
		"network_type",
		"bytes",
		"ssh_protocol_bytes",
		"ssh_protocol_bytes_overhead",
		"server_entry_count",
		"unique_candidate_estimate",
		"candidates_moved_to_front",

		// The test run ensures that logServerLoad is invoked while the client
		// is connected, so the following must be logged.
		"peak_concurrent_proximate_accepted_clients",
	} {
		if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
			return fmt.Errorf("missing expected field '%s'", name)
		}
	}

	appliedTacticsTag := len(fields[tactics.APPLIED_TACTICS_TAG_PARAMETER_NAME].(string)) > 0
	if expectAppliedTacticsTag != appliedTacticsTag {
		return fmt.Errorf("unexpected applied_tactics_tag")
	}

	if fields["host_id"].(string) != "example-host-id" {
		return fmt.Errorf("unexpected host_id '%s'", fields["host_id"])
	}

	if fields["propagation_channel_id"].(string) != expectPropagationChannelID {
		return fmt.Errorf("unexpected propagation_channel_id '%s'", fields["propagation_channel_id"])
	}

	if fields["sponsor_id"].(string) != expectSponsorID {
		return fmt.Errorf("unexpected sponsor_id '%s'", fields["sponsor_id"])
	}

	if int(fields["client_version"].(float64)) != testClientVersion {
		return fmt.Errorf("unexpected client_version '%s'", fields["client_version"])
	}

	if fields["client_platform"].(string) != testExpectedClientPlatform {
		return fmt.Errorf("unexpected client_platform '%s'", fields["client_platform"])
	}

	clientFeatures := fields["client_features"].([]interface{})
	if len(clientFeatures) != len(testExpectedClientFeatures) {
		return fmt.Errorf("unexpected client_features '%s'", fields["client_features"])
	}
	for i, feature := range testExpectedClientFeatures {
		if clientFeatures[i].(string) != feature {
			return fmt.Errorf("unexpected client_features '%s'", fields["client_features"])
		}
	}

	clientEvents := fields["client_events"].([]interface{})
	if len(clientEvents) != len(testClientEvents) {
		return fmt.Errorf("unexpected client_events '%s'", fields["client_events"])
	}
	for i, testCase := range testClientEvents {
		if clientEvents[i].(string) != testCase.expected {
			return fmt.Errorf("unexpected client_events '%s'", fields["client_events"])
		}
	}
	if fields["light_fallback_proxy_client_events"] != nil {
		return fmt.Errorf("unexpected field 'light_fallback_proxy_client_events'")
	}

	clientTunnelProtocol := runConfig.tunnelProtocol
	if runConfig.clientTunnelProtocol != "" {
		// In cases such as UNFRONTED-HTTPS-OSSH/TLS-OSSH demux,
		// runConfig.tunnelProtocol is the server listening protocol and
		// runConfig.clientTunnelProtocol is the actual tunnel protocol.
		clientTunnelProtocol = runConfig.clientTunnelProtocol
	}

	if fields["relay_protocol"].(string) != clientTunnelProtocol {
		return fmt.Errorf("unexpected relay_protocol '%s'", fields["relay_protocol"])
	}

	if !common.Contains(testSSHClientVersions, fields["ssh_client_version"].(string)) {
		return fmt.Errorf("unexpected ssh_client_version '%s'", fields["ssh_client_version"])
	}

	if fields["network_type"].(string) != testNetworkType {
		return fmt.Errorf("unexpected network_type '%s'", fields["network_type"])
	}

	if !(fields["ssh_protocol_bytes"].(float64) > 0) {
		return fmt.Errorf("unexpected zero ssh_protocol_bytes")
	}

	if !(fields["ssh_protocol_bytes"].(float64) > fields["bytes"].(float64)) {
		return fmt.Errorf("unexpected ssh_protocol_bytes < bytes")
	}

	if fields["server_entry_count"].(float64) != float64(expectServerEntryCount) {
		return fmt.Errorf("unexpected server_entry_count: '%d'",
			int(fields["server_entry_count"].(float64)))
	}

	if runConfig.useLightProxyFallback {
		expected := map[string]interface{}{
			"light_fallback_proxy_id":            expectLightProxyID,
			"light_fallback_proxy_entry_tracker": float64(expectLightProxyEntryTracker),
			"light_fallback_proxy_dial_IPv4":     float64(0),
			"light_fallback_proxy_dial_failed":   float64(0),
			"light_fallback_proxy_dial_canceled": float64(0),
		}
		for name, want := range expected {
			if fields[name] != want {
				return fmt.Errorf("%s: got %v, expected %v", name, fields[name], want)
			}
		}
		if _, ok := fields["light_fallback_proxy_dial_IPv6"]; ok {
			return fmt.Errorf("unexpected field 'light_fallback_proxy_dial_IPv6'")
		}
	} else if _, ok := fields["light_fallback_proxy_id"]; ok {
		return fmt.Errorf("unexpected field 'light_fallback_proxy_id'")
	}

	if (runConfig.usePersonalLightProxyTunnel || runConfig.useCommonLightProxyTunnel) &&
		protocol.TunnelProtocolUsesLight(clientTunnelProtocol) {

		expected := map[string]interface{}{
			"light_proxy_id":                      expectLightProxyID,
			"light_proxy_entry_tracker":           float64(expectLightProxyEntryTracker),
			"light_proxy_platform":                "Windows",
			"light_proxy_version":                 float64(testClientVersion),
			"light_proxy_is_trusted":              runConfig.trustedLightProxy,
			"light_matched_personal_compartments": runConfig.usePersonalLightProxyTunnel,
			"light_sni":                           "light-ingress.example.org",
			"light_proxy_sni":                     "light-ingress.example.org",
			"light_egress_sni":                    "light-egress.example.org",
		}
		booleanFields := []string{"light_dial_is_IPv6"}
		var durationFields, absentFields []string
		var resumeField, proxyResumeField string
		if protocol.TunnelProtocolUsesLightTLSIngress(clientTunnelProtocol) {
			expected["light_tls_profile"] = protocol.TLS_PROFILE_CHROME_133
			expected["light_proxy_tls_profile"] = protocol.TLS_PROFILE_CHROME_133
			expected["light_tls_fragmented"] = true
			expected["light_proxy_tls_fragmented"] = true
			expected["light_tls_padding"] = float64(64)
			expected["light_proxy_tls_padding"] = float64(64)
			booleanFields = append(booleanFields, "light_tls_sent_ticket")
			resumeField, proxyResumeField = "light_tls_did_resume", "light_proxy_tls_did_resume"
			durationFields = []string{"light_tcp_duration", "light_tls_duration"}
			absentFields = []string{
				"light_quic_version", "light_proxy_quic_version", "light_quic_duration",
				"light_quic_disable_client_path_mtu_discovery", "light_seed_transform",
			}
		} else {
			expected["light_quic_version"] = expectLightIngressQUICVersion
			expected["light_proxy_quic_version"] = expectLightIngressQUICVersion
			booleanFields = append(booleanFields, "light_quic_sent_ticket")
			resumeField, proxyResumeField = "light_quic_did_resume", "light_proxy_quic_did_resume"
			durationFields = []string{"light_quic_duration"}
			absentFields = []string{
				"light_tls_profile", "light_proxy_tls_profile", "light_tcp_duration",
				"light_tls_duration", "light_tls_fragmented", "light_tls_padding",
			}
			expected["light_quic_disable_client_path_mtu_discovery"] = true
			if protocol.QUICVersionIsObfuscated(expectLightIngressQUICVersion) {
				expected["light_seed_transform"] = "TEST"
			} else {
				absentFields = append(absentFields, "light_seed_transform")
			}
		}
		booleanFields = append(booleanFields, resumeField, proxyResumeField)
		if fields[resumeField] != fields[proxyResumeField] {
			return fmt.Errorf("client/proxy Light resumption metrics disagree")
		}
		if protocol.TunnelProtocolUsesLightTLSEgress(clientTunnelProtocol) {
			expected["light_egress_tls_profile"] = protocol.TLS_PROFILE_CHROME_133
			expected["light_proxy_egress_tls_profile"] = protocol.TLS_PROFILE_CHROME_133
			expected["light_egress_tls_sni"] = "light-egress.example.org"
			expected["light_egress_tls_fragmented"] = false
			if padding, ok := fields["light_egress_tls_padding"].(float64); !ok || padding < 0 {
				return fmt.Errorf("missing or invalid light_egress_tls_padding")
			}
			booleanFields = append(booleanFields, "light_egress_tls_did_resume")
			absentFields = append(absentFields,
				"light_egress_quic_version", "light_proxy_egress_quic_version",
				"light_egress_quic_sni", "light_egress_quic_did_resume")
		} else {
			expected["light_egress_quic_version"] = expectLightEgressQUICVersion
			expected["light_proxy_egress_quic_version"] = expectLightEgressQUICVersion
			expected["light_egress_quic_sni"] = "light-egress.example.org"
			booleanFields = append(booleanFields, "light_egress_quic_did_resume")
			absentFields = append(absentFields,
				"light_egress_tls_profile", "light_proxy_egress_tls_profile",
				"light_egress_tls_sni", "light_egress_tls_did_resume")
		}
		// The proxy's GeoIP is from its 127.0.0.1 peer address, and the
		// client's is from the ::1 address the proxy reports; see
		// startLightProxy.
		expected["light_proxy_region"] = testGeoIPCountry
		expected["light_proxy_asn"] = testGeoIPASN
		expected["client_region"] = testGeoIPIPv6LoopbackCountry
		expected["client_asn"] = testGeoIPIPv6LoopbackASN
		for _, suffix := range []string{"region", "city", "isp", "asn", "aso"} {
			_, ok := fields["light_proxy_"+suffix].(string)
			if !ok {
				return fmt.Errorf("missing Light proxy GeoIP field %s", suffix)
			}
		}
		if runConfig.trustedLightProxy {
			absentFields = append(absentFields, "is_untrusted_client_geoip")
		} else {
			expected["is_untrusted_client_geoip"] = true
		}
		for name, want := range expected {
			if fields[name] != want {
				return fmt.Errorf("%s: got %v, expected %v", name, fields[name], want)
			}
		}
		for _, name := range booleanFields {
			if _, ok := fields[name].(bool); !ok {
				return fmt.Errorf("missing or invalid boolean %s", name)
			}
		}
		for _, name := range durationFields {
			if value, ok := fields[name].(float64); !ok || value < 0 {
				return fmt.Errorf("missing or invalid duration %s", name)
			}
		}
		if port, ok := fields["light_dial_port_number"].(float64); !ok || port <= 0 || port > 65535 {
			return fmt.Errorf("missing or invalid light_dial_port_number")
		}
		absentFields = append(absentFields,
			"light_fallback_proxy_id",
			"light_fallback_proxy_entry_tracker",
			"light_fallback_proxy_dial_IPv4", "light_fallback_proxy_dial_IPv6",
			"light_fallback_proxy_dial_failed", "light_fallback_proxy_dial_canceled")
		for _, name := range absentFields {
			if _, ok := fields[name]; ok {
				return fmt.Errorf("unexpected Light field %s", name)
			}
		}
	}

	// With interruptions, timeouts, and retries in some tests, there may be
	// more than one dangling accepted_client.

	peakConcurrentProximateAcceptedClients :=
		int(fields["peak_concurrent_proximate_accepted_clients"].(float64))
	if peakConcurrentProximateAcceptedClients < 0 ||
		peakConcurrentProximateAcceptedClients > 10 {
		return fmt.Errorf(
			"unexpected peak_concurrent_proximate_accepted_clients '%v'",
			fields["peak_concurrent_proximate_accepted_clients"])
	}

	// Light omits the peak same-region established-client count when the
	// original client IP reported by the proxy is untrusted.
	peakConcurrentProximateEstablishedClients, present :=
		fields["peak_concurrent_proximate_established_clients"]
	if protocol.TunnelProtocolUsesLight(clientTunnelProtocol) && !runConfig.trustedLightProxy {
		if present {
			return fmt.Errorf("unexpected field 'peak_concurrent_proximate_established_clients'")
		}
	} else if peakConcurrentProximateEstablishedClients != float64(0) {
		return fmt.Errorf(
			"unexpected peak_concurrent_proximate_established_clients '%v'",
			fields["peak_concurrent_proximate_established_clients"])
	}

	// In some negative test cases, no port forwards are attempted, in which
	// case these fields are not logged.

	if expectTCPDataTransfer {

		if fields["peak_tcp_port_forward_failure_rate"] == nil {
			return fmt.Errorf("missing expected field 'peak_tcp_port_forward_failure_rate'")
		}
		if fields["peak_tcp_port_forward_failure_rate"].(float64) != 0.0 {
			return fmt.Errorf(
				"unexpected peak_tcp_port_forward_failure_rate '%v'",
				fields["peak_tcp_port_forward_failure_rate"])
		}

		if fields["peak_tcp_port_forward_failure_rate_sample_size"] == nil {
			return fmt.Errorf("missing expected field 'peak_tcp_port_forward_failure_rate_sample_size'")
		}
		if fields["peak_tcp_port_forward_failure_rate_sample_size"].(float64) <= 0.0 {
			return fmt.Errorf(
				"unexpected peak_tcp_port_forward_failure_rate_sample_size '%v'",
				fields["peak_tcp_port_forward_failure_rate_sample_size"])
		}

	} else {

		if fields["peak_tcp_port_forward_failure_rate"] != nil {
			return fmt.Errorf("unexpected field 'peak_tcp_port_forward_failure_rate'")
		}

		if fields["peak_tcp_port_forward_failure_rate_sample_size"] != nil {
			return fmt.Errorf("unexpected field 'peak_tcp_port_forward_failure_rate_sample_size'")
		}
	}

	if expectUDPDataTransfer || expectDomainPortForward {

		if fields["peak_dns_failure_rate"] == nil {
			return fmt.Errorf("missing expected field 'peak_dns_failure_rate'")
		}
		if fields["peak_dns_failure_rate"].(float64) != 0.0 {
			return fmt.Errorf(
				"unexpected peak_dns_failure_rate '%v'", fields["peak_dns_failure_rate"])
		}

		if fields["peak_dns_failure_rate_sample_size"] == nil {
			return fmt.Errorf("missing expected field 'peak_dns_failure_rate_sample_size'")
		}
		if fields["peak_dns_failure_rate_sample_size"].(float64) <= 0.0 {
			return fmt.Errorf(
				"unexpected peak_dns_failure_rate_sample_size '%v'",
				fields["peak_dns_failure_rate_sample_size"])
		}

	} else {

		if fields["peak_dns_failure_rate"] != nil {
			return fmt.Errorf("unexpected field 'peak_dns_failure_rate'")
		}

		if fields["peak_dns_failure_rate_sample_size"] != nil {
			return fmt.Errorf("unexpected field 'peak_dns_failure_rate_sample_size'")
		}
	}

	// TODO: the following cases should check that fields are not logged when
	// not expected.

	if runConfig.doSplitTunnel {

		if fields["split_tunnel"] == nil {
			return fmt.Errorf("missing expected field 'split_tunnel'")
		}
		if fields["split_tunnel"].(bool) != true {
			return fmt.Errorf("missing split_tunnel value")
		}
	}

	if protocol.TunnelProtocolUsesObfuscatedSSH(clientTunnelProtocol) {

		for _, name := range []string{
			"padding",
			"pad_response",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}
	}

	if protocol.TunnelProtocolUsesMeek(clientTunnelProtocol) {

		for _, name := range []string{
			"user_agent",
			"meek_transformed_host_name",
			"meek_cookie_size",
			"meek_limit_request",
			"meek_underlying_connection_count",
			"meek_server_http_version",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		if !common.Contains(testUserAgents, fields["user_agent"].(string)) {
			return fmt.Errorf("unexpected user_agent '%s'", fields["user_agent"])
		}

		if fields["meek_server_http_version"].(string) != expectMeekHTTPVersion {
			return fmt.Errorf("unexpected meek_server_http_version '%s'", fields["meek_server_http_version"])
		}
	}

	if protocol.TunnelProtocolUsesMeekHTTP(clientTunnelProtocol) {

		for _, name := range []string{
			"meek_host_header",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		hostName := fields["meek_host_header"].(string)
		dialPortNumber := int(fields["dial_port_number"].(float64))
		if dialPortNumber != 80 {
			hostName, _, _ = net.SplitHostPort(hostName)
		}
		if regexp.MustCompile(testCustomHostNameRegex).FindString(hostName) != hostName {
			return fmt.Errorf("unexpected meek_host_header '%s'", fields["meek_host_header"])
		}

		if !protocol.TunnelProtocolUsesFrontedMeek(clientTunnelProtocol) {
			for _, name := range []string{
				"meek_dial_ip_address",
				"meek_resolved_ip_address",
			} {
				if fields[name] != nil {
					return fmt.Errorf("unexpected field '%s'", name)
				}
			}
		}
	}

	if protocol.TunnelProtocolUsesMeekHTTPS(clientTunnelProtocol) {

		for _, name := range []string{
			"meek_tls_padding",
			"meek_sni_server_name",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		hostName := fields["meek_sni_server_name"].(string)
		if regexp.MustCompile(testCustomHostNameRegex).FindString(hostName) != hostName {
			return fmt.Errorf("unexpected meek_sni_server_name '%s'", fields["meek_sni_server_name"])
		}

		if !protocol.TunnelProtocolUsesFrontedMeek(clientTunnelProtocol) {
			for _, name := range []string{
				"meek_dial_ip_address",
				"meek_resolved_ip_address",
				"meek_host_header",
			} {
				if fields[name] != nil {
					return fmt.Errorf("unexpected field '%s'", name)
				}
			}
		}
	}

	name := "first_fronted_meek_candidate"
	if protocol.TunnelProtocolUsesFrontedMeek(clientTunnelProtocol) {
		if fields[name] == nil {
			return fmt.Errorf("missing expected %s", name)
		}
	} else {
		if fields[name] != nil {
			return fmt.Errorf("unexpected %s", name)
		}
	}

	if protocol.TunnelProtocolUsesMeekHTTPS(clientTunnelProtocol) ||
		protocol.TunnelProtocolUsesTLSOSSH(clientTunnelProtocol) {

		for _, name := range []string{
			"tls_profile",
			"tls_version",
			"tls_sent_ticket",
			"tls_did_resume",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		if !common.Contains(protocol.SupportedTLSProfiles, fields["tls_profile"].(string)) {
			return fmt.Errorf("unexpected tls_profile '%s'", fields["tls_profile"])
		}

		tlsVersion := fields["tls_version"].(string)
		if !strings.HasPrefix(tlsVersion, protocol.TLS_VERSION_12) &&
			!strings.HasPrefix(tlsVersion, protocol.TLS_VERSION_13) {
			return fmt.Errorf("unexpected tls_version '%s'", fields["tls_version"])
		}

		// The server must retain its RSA certificate and resume TLS 1.2
		// obfuscated session tickets.
		if runConfig.useECDSACerts &&
			protocol.TunnelProtocolUsesObfuscatedSessionTickets(clientTunnelProtocol) &&
			fmt.Sprintf("%v", fields["tls_did_resume"]) != "true" {
			return fmt.Errorf("unexpected tls_did_resume '%v'", fields["tls_did_resume"])
		}
	}

	if protocol.TunnelProtocolUsesTLSOSSH(clientTunnelProtocol) {
		for _, name := range []string{
			"tls_padding",
			"tls_ossh_sni_server_name",
			"tls_ossh_transformed_host_name",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		hostName := fields["tls_ossh_sni_server_name"].(string)
		if regexp.MustCompile(testCustomHostNameRegex).FindString(hostName) != hostName {
			return fmt.Errorf("unexpected tls_ossh_sni_server_name '%s'", fields["tls_ossh_sni_server_name"])
		}
	}

	if protocol.TunnelProtocolUsesQUICOSSH(clientTunnelProtocol) {

		for _, name := range []string{
			"quic_version",
			"quic_dial_sni_address",
			"quic_dial_early",
			"quic_sent_ticket",
			"quic_did_resume",
			"quic_obfuscated_psk",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		quicVersion := fields["quic_version"].(string)
		if !common.Contains(protocol.SupportedQUICVersions, quicVersion) ||
			(runConfig.limitQUICVersions && quicVersion != expectQUICVersion) {

			return fmt.Errorf("unexpected quic_version '%s'", fields["quic_version"])
		}
	}

	if protocol.TunnelProtocolUsesInproxy(clientTunnelProtocol) {

		for _, name := range []string{

			// Fields sent by the broker and populated via
			// inproxy.ServerBrokerSessions.HandlePacket

			"inproxy_broker_id",
			"inproxy_connection_id",
			"inproxy_proxy_id",
			"inproxy_matched_common_compartments",
			"inproxy_client_nat_type",

			"inproxy_proxy_propagation_channel_id",
			"inproxy_proxy_sponsor_id",
			"inproxy_proxy_client_version",
			"inproxy_proxy_client_platform",
			"inproxy_proxy_client_features",
			"inproxy_proxy_device_region",
			"inproxy_proxy_device_location",
			"inproxy_proxy_network_type",
			"inproxy_proxy_protocol_version",
			"inproxy_proxy_nat_type",
			"inproxy_proxy_max_common_clients",
			"inproxy_proxy_max_personal_clients",
			"inproxy_proxy_max_clients",
			"inproxy_proxy_connecting_clients",
			"inproxy_proxy_connected_clients",
			"inproxy_proxy_limit_upstream_bytes_per_second",
			"inproxy_proxy_limit_downstream_bytes_per_second",
			"inproxy_proxy_peak_upstream_bytes_per_second",
			"inproxy_proxy_peak_downstream_bytes_per_second",
			"inproxy_proxy_is_priority",
			"inproxy_proxy_webrtc_dtls_fingerprint",

			// These ProxyMetrics fields are not populated in this test:
			// "inproxy_proxy_client_build_rev",
			// "inproxy_proxy_port_mapping_types",

			// Fields sent by the client

			"inproxy_broker_is_replay",
			"inproxy_broker_is_reuse",
			"inproxy_broker_candidate_number",
			"inproxy_broker_transport",
			"inproxy_broker_fronting_provider_id",
			"inproxy_broker_dial_address",
			"inproxy_broker_resolved_ip_address",
			"inproxy_webrtc_dtls_fingerprint",
			"inproxy_webrtc_use_media_streams",
			"inproxy_webrtc_padded_messages_sent",
			"inproxy_webrtc_padded_messages_received",
			"inproxy_webrtc_decoy_messages_sent",
			"inproxy_webrtc_decoy_messages_received",

			"inproxy_dial_broker_client_acquire_duration",
			"inproxy_dial_webrtc_ice_gathering_duration",
			"inproxy_dial_broker_offer_duration",
			"inproxy_dial_webrtc_connection_duration",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}

		// The winning tunnel's broker client has established its transport
		// and session, so both are always reported, including when the
		// broker client is reused and they were measured in an earlier dial;
		// in the DSL test cases the DSL fetch creates the broker client
		// before the tunnel dial. When the broker client is not reused, this
		// dial's offer established both, so together they cannot exceed the
		// offer duration; TestInproxyUnfrontedMeekHTTPS, which has no DSL
		// fetch, covers that case.
		isReuse, ok := fields["inproxy_broker_is_reuse"].(bool)
		if !ok {
			return fmt.Errorf("unexpected inproxy_broker_is_reuse '%v'", fields["inproxy_broker_is_reuse"])
		}
		establishmentDuration := 0.0
		for _, name := range []string{
			"inproxy_broker_transport_dial_duration",
			"inproxy_broker_session_handshake_duration",
		} {
			duration, err := strconv.ParseFloat(fmt.Sprintf("%v", fields[name]), 64)
			if fields[name] == nil || err != nil {
				return fmt.Errorf("missing expected field '%s'", name)
			}
			establishmentDuration += duration
		}
		if !isReuse {
			offerDuration, err := strconv.ParseFloat(
				fmt.Sprintf("%v", fields["inproxy_dial_broker_offer_duration"]), 64)
			if err != nil || establishmentDuration > offerDuration {
				return fmt.Errorf("broker client establishment %v exceeds offer duration '%v'",
					establishmentDuration, fields["inproxy_dial_broker_offer_duration"])
			}
		}

		for _, name := range []string{
			"inproxy_proxy_inproxy_broker_is_replay",
			"inproxy_proxy_inproxy_broker_candidate_number",
		} {
			if _, ok := fields[name]; ok {
				return fmt.Errorf("unexpected tunnel metric %s", name)
			}
		}

		if fields["inproxy_broker_id"].(string) != inproxyTestConfig.brokerSessionPublicKeyCurve25519 {
			return fmt.Errorf("unexpected inproxy_broker_id '%s'", fields["inproxy_broker_id"])
		}

		if fields["inproxy_proxy_id"].(string) != inproxyTestConfig.proxySessionPublicKeyCurve25519 {
			return fmt.Errorf("unexpected inproxy_proxy_id '%s'", fields["inproxy_proxy_id"])
		}

		if fields["inproxy_matched_common_compartments"].(bool) != !runConfig.doPersonalPairing {
			return fmt.Errorf("unexpected inproxy_matched_common_compartments '%s'", fields["inproxy_matched_common_compartments"])
		}

		if fields["inproxy_broker_fronting_provider_id"].(string) != inproxyTestConfig.brokerFrontingProviderID {
			return fmt.Errorf("unexpected inproxy_broker_fronting_provider_id '%s'", fields["inproxy_broker_fronting_provider_id"])
		}

		// Check some fields from ProxyMetrics. Since the proxy and client are
		// the same tunnel core instance, fields such as session_id are the
		// same for both the client and the proxy.

		if fields["inproxy_proxy_session_id"].(string) != fields["session_id"].(string) {
			return fmt.Errorf("unexpected inproxy_proxy_session_id '%s'", fields["session_id"])
		}

		if fields["inproxy_proxy_propagation_channel_id"].(string) != expectPropagationChannelID {
			return fmt.Errorf("unexpected inproxy_proxy_propagation_channel_id '%s'", fields["inproxy_proxy_propagation_channel_id"])
		}

		if fields["inproxy_proxy_sponsor_id"].(string) != expectSponsorID {
			return fmt.Errorf("unexpected inproxy_proxy_sponsor_id '%s'", fields["inproxy_proxy_sponsor_id"])
		}

		if int(fields["inproxy_proxy_client_version"].(float64)) != testClientVersion {
			return fmt.Errorf("unexpected inproxy_proxy_client_version '%s'", fields["inproxy_proxy_client_version"])
		}

		if fields["inproxy_proxy_client_platform"].(string) != testExpectedClientPlatform {
			return fmt.Errorf("unexpected inproxy_proxy_client_platform '%s'", fields["inproxy_proxy_client_platform"])
		}

		clientFeatures := fields["inproxy_proxy_client_features"].([]interface{})
		if len(clientFeatures) != len(testExpectedClientFeatures) {
			return fmt.Errorf("unexpected inproxy_proxy_client_features '%s'", fields["inproxy_proxy_client_features"])
		}
		for i, feature := range testExpectedClientFeatures {
			if clientFeatures[i].(string) != feature {
				return fmt.Errorf("unexpected inproxy_proxy_client_features '%s'", fields["inproxy_proxy_client_features"])
			}
		}

		if fields["inproxy_proxy_device_region"].(string) != testDeviceRegion {
			return fmt.Errorf("unexpected inproxy_proxy_device_region '%s'", fields["inproxy_proxy_device_region"])
		}

		if fields["inproxy_proxy_device_location"].(string) != testDeviceLocation {
			return fmt.Errorf("unexpected inproxy_proxy_device_location '%s'", fields["inproxy_proxy_device_location"])
		}

		if fields["inproxy_proxy_network_type"].(string) != testNetworkType {
			return fmt.Errorf("unexpected inproxy_proxy_network_type '%s'", fields["inproxy_proxy_network_type"])
		}

		if fields["inproxy_webrtc_use_media_streams"].(bool) != runConfig.useInproxyMediaStreams {
			return fmt.Errorf("unexpected inproxy_webrtc_use_media_streams '%v'", fields["inproxy_webrtc_use_media_streams"])
		}
	}

	if runConfig.applyPrefix {

		if protocol.TunnelProtocolIsObfuscatedSSH(clientTunnelProtocol) {
			if fields["ossh_prefix"] == nil || fmt.Sprintf("%s", fields["ossh_prefix"]) == "" {
				return fmt.Errorf("missing expected field 'ossh_prefix'")
			}
		} else if protocol.TunnelProtocolUsesShadowsocks(clientTunnelProtocol) {
			if fields["shadowsocks_prefix"] == nil || fmt.Sprintf("%s", fields["shadowsocks_prefix"]) == "" {
				return fmt.Errorf("missing expected field 'shadowsocks_prefix'")
			}
		}
	}

	if runConfig.forceFragmenting {

		for _, name := range []string{
			"upstream_bytes_fragmented",
			"upstream_min_bytes_written",
			"upstream_max_bytes_written",
			"upstream_min_delayed",
			"upstream_max_delayed",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}
	}

	if expectClientBPFField {
		name := "client_bpf"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		} else if fmt.Sprintf("%s", fields[name]) != "test-client-bpf" {
			return fmt.Errorf("unexpected field value %s: '%s'", name, fields[name])
		}
	}

	if expectServerBPFField {
		name := "server_bpf"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		} else if fmt.Sprintf("%s", fields[name]) != "test-server-bpf" {
			return fmt.Errorf("unexpected field value %s: '%s'", name, fields[name])
		}
	}

	if expectServerPacketManipulationField {
		name := "server_packet_manipulation"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		} else if fmt.Sprintf("%s", fields[name]) != "test-packetman-spec" {
			return fmt.Errorf("unexpected field value %s: '%s'", name, fields[name])
		}
	}

	if expectBurstFields {

		// common.TestBurstMonitoredConn covers inclusion of additional fields.
		for _, name := range []string{
			"burst_upstream_first_rate",
			"burst_upstream_last_rate",
			"burst_upstream_min_rate",
			"burst_upstream_max_rate",
			"burst_downstream_first_rate",
			"burst_downstream_last_rate",
			"burst_downstream_min_rate",
			"burst_downstream_max_rate",
		} {
			if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
				return fmt.Errorf("missing expected field '%s'", name)
			}
		}
	}

	var checkTCPMetric func(float64) bool
	if expectTCPPortForwardDial {
		checkTCPMetric = func(f float64) bool { return f > 0 }
	} else {
		checkTCPMetric = func(f float64) bool { return f == 0 }
	}

	for _, name := range []string{
		"peak_concurrent_dialing_port_forward_count_tcp",
	} {
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		}
		if !checkTCPMetric(fields[name].(float64)) {
			return fmt.Errorf("unexpected field value %s: '%v'", name, fields[name])
		}
	}

	if expectTCPDataTransfer {
		checkTCPMetric = func(f float64) bool { return f > 0 }
	} else {
		checkTCPMetric = func(f float64) bool { return f == 0 }
	}

	for _, name := range []string{
		"bytes_up_tcp",
		"bytes_down_tcp",
		"peak_concurrent_port_forward_count_tcp",
		"total_port_forward_count_tcp",
	} {
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		}
		if !checkTCPMetric(fields[name].(float64)) {
			return fmt.Errorf("unexpected field value %s: '%v'", name, fields[name])
		}
	}

	if fields["total_domain_port_forward_count_tcp"] == nil {
		return fmt.Errorf("missing expected field 'total_domain_port_forward_count_tcp'")
	}
	if expectDomainPortForward {
		if fields["total_domain_port_forward_count_tcp"].(float64) <= 0 {
			return fmt.Errorf("unexpected total_domain_port_forward_count_tcp '%v'",
				fields["total_domain_port_forward_count_tcp"])
		}
	} else if fields["total_domain_port_forward_count_tcp"].(float64) != 0 {
		return fmt.Errorf("unexpected total_domain_port_forward_count_tcp '%v'",
			fields["total_domain_port_forward_count_tcp"])
	}

	var checkUDPMetric func(float64) bool
	if expectUDPDataTransfer {
		checkUDPMetric = func(f float64) bool { return f > 0 }
	} else {
		checkUDPMetric = func(f float64) bool { return f == 0 }
	}

	for _, name := range []string{
		"bytes_up_udp",
		"bytes_down_udp",
		"peak_concurrent_port_forward_count_udp",
		"total_port_forward_count_udp",
		"total_udpgw_channel_count",
	} {
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		}
		if !checkUDPMetric(fields[name].(float64)) {
			return fmt.Errorf("unexpected field value %s: '%v'", name, fields[name])
		}
	}

	if expectPassthroughAddress != nil {
		name := "passthrough_address"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		}
		if fields[name] != *expectPassthroughAddress {
			return fmt.Errorf("unexpected field value %s: %v != %v", name, fields[name], *expectPassthroughAddress)
		}
	}

	if runConfig.doLogHostProvider {
		name := "provider"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		} else if fmt.Sprintf("%s", fields[name]) != "example-host-provider" {
			return fmt.Errorf("unexpected field value %s: '%s'", name, fields[name])
		}
	} else {
		name := "provider"
		if fields[name] != nil {
			return fmt.Errorf("unexpected field '%s'", name)
		}
	}

	if runConfig.doSteeringIP {
		name := "relayed_steering_ip"
		if fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)
		}
		if fields[name] != testSteeringIP {
			return fmt.Errorf("unexpected field value %s: %v != %v", name, fields[name], testSteeringIP)
		}
		name = "steering_ip"
		if fields[name] != nil {
			return fmt.Errorf("unexpected field '%s'", name)
		}
	}

	for _, name := range []string{
		"request_check_server_entry_tags",
		"checked_server_entry_tags",
		"invalid_server_entry_tags",
	} {
		if expectCheckServerEntryPruneCount > 0 && fields[name] == nil {
			return fmt.Errorf("missing expected field '%s'", name)

		} else if expectCheckServerEntryPruneCount <= 0 && fields[name] != nil {
			return fmt.Errorf("unexpected field '%s'", name)
		}
	}
	if expectCheckServerEntryPruneCount > 0 {
		name := "request_check_server_entry_tags"
		if fields[name].(float64) < 2 {
			return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
		}
		name = "checked_server_entry_tags"
		if fields[name].(float64) < 1 {
			return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
		}
		// invalid_server_entry_tags may exceed expectCheckServerEntryPruneCount,
		// due to repeated requests and min prune age.
		name = "invalid_server_entry_tags"
		if int(fields[name].(float64)) < expectCheckServerEntryPruneCount {
			return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
		}
	}

	if fields["dsl_prioritized"].(bool) != expectDSLPrioritized {
		return fmt.Errorf("unexpected dsl_prioritized %v", fields["dsl_prioritized"])
	}
	if expectDSLPrioritized {
		name = "dsl_prioritized_reason"
		if fields[name] == nil || fields[name].(string) == "" {
			return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
		}
		name = "dsl_prioritized_tunnel_protocol"
		if fields[name] == nil || fields[name].(string) != expectDSLPrioritizedTunnelProtocol {
			return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
		}
	} else {
		name = "dsl_prioritized_tunnel_protocol"
		if fields[name] != nil {
			return fmt.Errorf("unexpected field '%s'", name)
		}
	}

	if protocol.TunnelProtocolUsesMeek(clientTunnelProtocol) {
		if fields["meek_payload_padding"] != expectMeekPayloadPadding {
			return fmt.Errorf("unexpected meek_payload_padding %v", fields["meek_payload_padding"])
		}
	} else {
		name := "meek_payload_padding"
		if fields[name] != nil {
			return fmt.Errorf("unexpected field '%s'", name)
		}
	}

	if expectAddedProxyProtocolHeader || expectReplacedProxyProtocolHeader {
		for _, name := range []string{
			"proxy_protocol_header_added",
			"proxy_protocol_header_replaced",
			"proxy_protocol_header_failed",
		} {
			if fields[name] == nil {
				return fmt.Errorf("missing expected field '%s'", name)
			}

			if (fields["proxy_protocol_header_added"].(float64) == 0) != expectReplacedProxyProtocolHeader {
				return fmt.Errorf("unexpected proxy_protocol_header_added %v", fields["proxy_protocol_header_added"])
			}

			if (fields["proxy_protocol_header_replaced"].(float64) == 0) != !expectReplacedProxyProtocolHeader {
				return fmt.Errorf("unexpected proxy_protocol_header_replaced %v", fields["proxy_protocol_header_replaced"])
			}

			if fields["proxy_protocol_header_failed"].(float64) != 0 {
				return fmt.Errorf("unexpected proxy_protocol_header_failed %v", fields["proxy_protocol_header_failed"])
			}
		}
	}

	return nil
}

func checkExpectedUniqueUserLogFields(
	runConfig *runServerConfig,
	fields map[string]interface{}) error {

	for _, name := range []string{
		"session_id",
		"last_connected",
		"propagation_channel_id",
		"sponsor_id",
		"client_platform",
		"device_region",
		"device_location",
	} {
		if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
			return fmt.Errorf("missing expected field '%s'", name)
		}
	}

	return nil
}

func checkExpectedASNDestBytesLogFields(
	runConfig *runServerConfig,
	fields map[string]interface{}) error {

	for _, name := range []string{
		"client_asn",
		"client_platform",
		"client_region",
		"device_region",
		"sponsor_id",
		"asn",
		"bytes",
		"bytes_tcp",
		"bytes_udp",
	} {
		if fields[name] == nil || fmt.Sprintf("%s", fields[name]) == "" {
			return fmt.Errorf("missing expected field '%s'", name)
		}

		if name == "asn" {
			if fields[name].(string) != testGeoIPASN {
				return fmt.Errorf("unexpected field value %s: '%v'", name, fields[name])
			}
		}
		for _, name := range []string{"bytes_tcp", "bytes_udp", "bytes"} {
			value := int64(fields[name].(float64))
			if value <= 0 {
				return fmt.Errorf("unexpected field value %s: %v", name, fields[name])
			}
		}
	}

	return nil
}

func checkExpectedDSLPendingPrioritizeDial(
	clientConfig *psiphon.Config,
	networkID string) error {

	// The server entry discovered in the tunneled DSL request should have a
	// DSLPendingPrioritizeDial placeholder.

	dialParams, err := psiphon.GetDialParameters(
		clientConfig, tunneledDSLServerEntryIPAddress, networkID)
	if err != nil {
		return errors.Trace(err)
	}

	if dialParams == nil ||
		dialParams.DSLPendingPrioritizeDialTimestamp.IsZero() ||
		dialParams.DSLPrioritizedDial {

		return errors.TraceNew("unexpected server entry state")
	}
	if dialParams.DSLPrioritizedTunnelProtocol != protocol.TUNNEL_PROTOCOL_SSH {
		return errors.TraceNew("unexpected dsl_prioritized_tunnel_protocol")
	}

	return nil
}

func checkExpectedDiscoveredServer(
	clientConfig *psiphon.Config,
	discoveryServers []*psinet.DiscoveryServer,
	expectDiscovery bool) error {

	discoveredServers := make(map[string]*protocol.ServerEntry)
	ctx := context.Background()

	// Otherwise NewServerEntryIterator only returns TargetServerEntry.
	clientConfig.TargetServerEntry = ""

	_, iterator, err := psiphon.NewServerEntryIterator(ctx, clientConfig)
	if err != nil {
		return errors.Trace(err)
	}
	defer iterator.Close()

	for {
		serverEntry, _, err := iterator.Next(ctx)
		if err != nil {
			return errors.Trace(err)
		}
		if serverEntry == nil {
			break
		}
		discoveredServers[serverEntry.IpAddress] = serverEntry
	}

	foundOne := false
	for _, server := range discoveryServers {

		serverEntry, err := protocol.DecodeServerEntry(server.EncodedServerEntry, "", "")
		if err != nil {
			return errors.Trace(err)
		}

		if v, ok := discoveredServers[serverEntry.IpAddress]; ok {
			if v.Tag == serverEntry.Tag {
				foundOne = true
				break
			}
		}
	}
	if foundOne != expectDiscovery {
		return errors.Tracef(
			"unexpected server discovery: found %t, expected %t",
			foundOne, expectDiscovery)
	}

	return nil
}

func makeTunneledWebRequest(
	doClientProxyProtocolHeader bool,
	localHTTPProxyPort int,
	requestURL string,
	checkResponseBody bool,
	expectedResponseBody string) error {

	roundTripTimeout := 30 * time.Second

	proxiedDialer := func(
		ctx context.Context, network, addr string) (net.Conn, error) {

		proxyUrl := fmt.Sprintf("http://127.0.0.1:%d", localHTTPProxyPort)
		conn, err := psiphon.DialTCP(
			ctx,
			addr,
			&psiphon.DialConfig{
				UpstreamProxyURL: proxyUrl,
				ResolveIP: func(ctx context.Context, hostname string) ([]net.IP, error) {
					IP := net.ParseIP(hostname)
					if IP == nil {
						return nil, errors.TraceNew("not supported")
					}
					return []net.IP{IP}, nil
				},
			})
		if err != nil {
			return nil, errors.Trace(err)
		}

		if doClientProxyProtocolHeader {

			// The client sends its own PROXY header, with invalid addresses
			// that will fail validation if not replaced.
			header := proxyproto.HeaderProxyFromAddrs(
				2,
				&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1},
				&net.TCPAddr{IP: net.ParseIP("10.0.0.2"), Port: 2})
			wireHeader, err := header.Format()
			if err != nil {
				conn.Close()
				return nil, errors.Trace(err)
			}

			_, err = conn.Write(wireHeader)
			if err != nil {
				conn.Close()
				return nil, errors.Trace(err)
			}
		}

		return conn, nil
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: proxiedDialer,
		},
		Timeout: roundTripTimeout,
	}

	response, err := httpClient.Get(requestURL)
	if err != nil {
		return errors.Trace(err)
	}

	body, err := ioutil.ReadAll(response.Body)
	if err != nil {
		return errors.Trace(err)
	}
	response.Body.Close()

	if checkResponseBody && string(body) != expectedResponseBody {
		return errors.Tracef("unexpected proxied HTTP response")
	}

	return nil
}

func makeTunneledNTPRequest(t *testing.T, localSOCKSProxyPort int, udpgwServerAddress string) error {

	timeout := 10 * time.Second
	var err error

	testHostnames := []string{"time.google.com", "time.nist.gov", "pool.ntp.org"}
	indexes := prng.Perm(len(testHostnames))

	for _, index := range indexes {
		testHostname := testHostnames[index]
		err = makeTunneledNTPRequestAttempt(t, testHostname, timeout, localSOCKSProxyPort, udpgwServerAddress)
		if err == nil {
			break
		}
		t.Logf("makeTunneledNTPRequestAttempt failed: %s", err)
	}

	return err
}

var nextUDPProxyPort = 7300

func makeTunneledNTPRequestAttempt(
	t *testing.T, testHostname string, timeout time.Duration, localSOCKSProxyPort int, udpgwServerAddress string) error {

	nextUDPProxyPort++
	localUDPProxyAddress, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", nextUDPProxyPort))
	if err != nil {
		return fmt.Errorf("ResolveUDPAddr failed: %s", err)
	}

	// Note: this proxy is intended for this test only -- it only accepts a single connection,
	// handles it, and then terminates.

	localUDPProxy := func(destinationIP net.IP, destinationPort uint16, waitGroup *sync.WaitGroup) {

		if waitGroup != nil {
			defer waitGroup.Done()
		}

		destination := net.JoinHostPort(destinationIP.String(), strconv.Itoa(int(destinationPort)))

		serverUDPConn, err := net.ListenUDP("udp", localUDPProxyAddress)
		if err != nil {
			t.Logf("ListenUDP for %s failed: %s", destination, err)
			return
		}
		defer serverUDPConn.Close()

		udpgwPreambleSize := 11 // see writeUdpgwPreamble
		buffer := make([]byte, udpgwProtocolMaxMessageSize)
		packetSize, clientAddr, err := serverUDPConn.ReadFromUDP(
			buffer[udpgwPreambleSize:])
		if err != nil {
			t.Logf("serverUDPConn.Read for %s failed: %s", destination, err)
			return
		}

		socksProxyAddress := fmt.Sprintf("127.0.0.1:%d", localSOCKSProxyPort)

		dialer, err := proxy.SOCKS5("tcp", socksProxyAddress, nil, proxy.Direct)
		if err != nil {
			t.Logf("proxy.SOCKS5 for %s failed: %s", destination, err)
			return
		}

		socksTCPConn, err := dialer.Dial("tcp", udpgwServerAddress)
		if err != nil {
			t.Logf("dialer.Dial for %s failed: %s", destination, err)
			return
		}
		defer socksTCPConn.Close()

		flags := uint8(0)
		if destinationPort == 53 {
			flags = udpgwProtocolFlagDNS
		}

		err = writeUdpgwPreamble(
			udpgwPreambleSize,
			flags,
			0,
			destinationIP,
			destinationPort,
			uint16(packetSize),
			buffer)
		if err != nil {
			t.Logf("writeUdpgwPreamble for %s failed: %s", destination, err)
			return
		}

		_, err = socksTCPConn.Write(buffer[0 : udpgwPreambleSize+packetSize])
		if err != nil {
			t.Logf("socksTCPConn.Write for %s failed: %s", destination, err)
			return
		}

		udpgwProtocolMessage, err := readUdpgwMessage(socksTCPConn, buffer)
		if err != nil {
			t.Logf("readUdpgwMessage for %s failed: %s", destination, err)
			return
		}

		_, err = serverUDPConn.WriteToUDP(udpgwProtocolMessage.packet, clientAddr)
		if err != nil {
			t.Logf("serverUDPConn.Write for %s failed: %s", destination, err)
			return
		}
	}

	// Tunneled DNS request

	waitGroup := new(sync.WaitGroup)
	waitGroup.Add(1)
	go localUDPProxy(
		net.IP(make([]byte, 4)), // ignored due to transparent DNS forwarding
		53,
		waitGroup)
	// TODO: properly synchronize with local UDP proxy startup
	time.Sleep(1 * time.Second)

	clientUDPConn, err := net.DialUDP("udp", nil, localUDPProxyAddress)
	if err != nil {
		return fmt.Errorf("DialUDP failed: %s", err)
	}

	clientUDPConn.SetReadDeadline(time.Now().Add(timeout))
	clientUDPConn.SetWriteDeadline(time.Now().Add(timeout))

	addrs, err := resolveIP(testHostname, clientUDPConn)

	clientUDPConn.Close()

	if err == nil && (len(addrs) == 0 || len(addrs[0]) < 4) {
		err = std_errors.New("no address")
	}
	if err != nil {
		return fmt.Errorf("resolveIP failed: %s", err)
	}

	waitGroup.Wait()

	// Tunneled NTP request

	waitGroup = new(sync.WaitGroup)
	waitGroup.Add(1)
	go localUDPProxy(
		addrs[0][len(addrs[0])-4:],
		123,
		waitGroup)
	// TODO: properly synchronize with local UDP proxy startup
	time.Sleep(1 * time.Second)

	clientUDPConn, err = net.DialUDP("udp", nil, localUDPProxyAddress)
	if err != nil {
		return fmt.Errorf("DialUDP failed: %s", err)
	}

	clientUDPConn.SetReadDeadline(time.Now().Add(timeout))
	clientUDPConn.SetWriteDeadline(time.Now().Add(timeout))

	// NTP protocol code from: https://groups.google.com/d/msg/golang-nuts/FlcdMU5fkLQ/CAeoD9eqm-IJ

	ntpData := make([]byte, 48)
	ntpData[0] = 3<<3 | 3

	_, err = clientUDPConn.Write(ntpData)
	if err != nil {
		clientUDPConn.Close()
		return fmt.Errorf("NTP Write failed: %s", err)
	}

	_, err = clientUDPConn.Read(ntpData)
	if err != nil {
		clientUDPConn.Close()
		return fmt.Errorf("NTP Read failed: %s", err)
	}

	clientUDPConn.Close()

	var sec, frac uint64
	sec = uint64(ntpData[43]) | uint64(ntpData[42])<<8 | uint64(ntpData[41])<<16 | uint64(ntpData[40])<<24
	frac = uint64(ntpData[47]) | uint64(ntpData[46])<<8 | uint64(ntpData[45])<<16 | uint64(ntpData[44])<<24

	nsec := sec * 1e9
	nsec += (frac * 1e9) >> 32

	ntpNow := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(nsec)).Local()

	now := time.Now()

	diff := ntpNow.Sub(now)
	if diff < 0 {
		diff = -diff
	}

	if diff > 1*time.Minute {
		return fmt.Errorf("Unexpected NTP time: %s; local time: %s", ntpNow, now)
	}

	waitGroup.Wait()

	return nil
}

func resolveIP(host string, conn net.Conn) (addrs []net.IP, err error) {

	// Send the DNS query (A record only)
	dnsConn := &dns.Conn{Conn: conn}
	defer dnsConn.Close()
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(host), dns.TypeA)
	query.RecursionDesired = true
	dnsConn.WriteMsg(query)

	// Process the response
	response, err := dnsConn.ReadMsg()
	if err == nil && response.MsgHdr.Id != query.MsgHdr.Id {
		err = dns.ErrId
	}
	if err != nil {
		return nil, errors.Trace(err)
	}
	addrs = make([]net.IP, 0)
	for _, answer := range response.Answer {
		if a, ok := answer.(*dns.A); ok {
			addrs = append(addrs, a.A)
		}
	}
	return addrs, nil
}

func pavePsinetDatabaseFile(
	t *testing.T,
	psinetFilename string,
	sponsorID string,
	useDefaultSponsorID bool,
	validServerEntryTags []string,
	discoveryServers []*psinet.DiscoveryServer) (string, string) {

	if sponsorID == "" {
		sponsorID = strings.ToUpper(prng.HexString(8))
	}

	defaultSponsorID := ""
	if useDefaultSponsorID {
		defaultSponsorID = sponsorID
	}

	fakeDomain := prng.HexString(4)
	fakePath := prng.HexString(4)
	expectedHomepageURL := fmt.Sprintf("https://%s.com/%s", fakeDomain, fakePath)

	discoverServersJSON, err := json.Marshal(discoveryServers)
	if err != nil {
		t.Fatalf("json.Marshal failed: %s\n", err)
	}

	psinetJSONFormat := `
    {
        "default_sponsor_id" : "%s",
        "sponsors" : {
            "%s" : {
                "home_pages" : {
                    "None" : [
                        {
                            "region" : null,
                            "url" : "%s"
                        }
                    ]
                }
            }
        },
        "default_alert_action_urls" : {
            "%s" : %s
        },
        "valid_server_entry_tags" : {
            %s
        },
        "discovery_servers" : %s
    }
    `

	actionURLsJSON, _ := json.Marshal(testDisallowedTrafficAlertActionURLs)

	validServerEntryTagsJSON := ""
	for _, serverEntryTag := range validServerEntryTags {
		if len(validServerEntryTagsJSON) > 0 {
			validServerEntryTagsJSON += ", "
		}
		validServerEntryTagsJSON += fmt.Sprintf("\"%s\" : true", serverEntryTag)
	}

	psinetJSON := fmt.Sprintf(
		psinetJSONFormat,
		defaultSponsorID,
		sponsorID,
		expectedHomepageURL,
		protocol.PSIPHON_API_ALERT_DISALLOWED_TRAFFIC,
		actionURLsJSON,
		validServerEntryTagsJSON,
		discoverServersJSON)

	err = ioutil.WriteFile(psinetFilename, []byte(psinetJSON), 0600)
	if err != nil {
		t.Fatalf("error paving psinet database file: %s", err)
	}

	return sponsorID, expectedHomepageURL
}

func paveTrafficRulesFile(
	t *testing.T,
	trafficRulesFilename string,
	propagationChannelID string,
	accessType string,
	authorizationID string,
	requireAuthorization bool,
	deny bool,
	livenessTestSize int) {
	TCPPorts := fmt.Sprintf("443, %s", mockWebServerPort)
	UDPPorts := "53, 123, 10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008, 10009, 10010"

	allowTCPPorts := TCPPorts
	allowUDPPorts := UDPPorts
	disallowTCPPorts := "1"
	disallowUDPPorts := "1"

	if deny {
		allowTCPPorts = "1"
		allowUDPPorts = "1"
		disallowTCPPorts = TCPPorts
		disallowUDPPorts = UDPPorts
	}

	authorizationFilterFormat := `,
                    "AuthorizedAccessTypes" : ["%s"],
                    "ActiveAuthorizationIDs" : ["%s"]
	`

	authorizationFilter := ""
	if requireAuthorization {
		authorizationFilter = fmt.Sprintf(
			authorizationFilterFormat, accessType, authorizationID)
	}

	// Supports two traffic rule test cases:
	//
	// 1. no ports are allowed until after the filtered rule is applied
	// 2. no required ports are allowed (deny = true)

	trafficRulesJSONFormat := `
    {
        "DefaultRules" :  {
            "RateLimits" : {
                "ReadBytesPerSecond": 16384,
                "WriteBytesPerSecond": 16384,
                "ReadUnthrottledBytes": %d,
                "WriteUnthrottledBytes": %d
            },
            "AllowTCPPorts" : [1],
            "AllowUDPPorts" : [1],
            "MeekRateLimiterHistorySize" : 10,
            "MeekRateLimiterThresholdSeconds" : 1,
            "MeekRateLimiterGarbageCollectionTriggerCount" : 1,
            "MeekRateLimiterRegions" : []
        },
        "FilteredRules" : [
            {
                "Filter" : {
                    "ClientFeatures" : ["%s"],
                    "HandshakeParameters" : {
                        "propagation_channel_id" : ["%s"]
                    }%s
                },
                "Rules" : {
                    "RateLimits" : {
                        "ReadBytesPerSecond": 2097152,
                        "WriteBytesPerSecond": 2097152
                    },
                    "AllowTCPPorts" : [%s],
                    "AllowUDPPorts" : [%s],
                    "DisallowTCPPorts" : [%s],
                    "DisallowUDPPorts" : [%s]
                }
            }
        ]
    }
    `

	trafficRulesJSON := fmt.Sprintf(
		trafficRulesJSONFormat,
		livenessTestSize, livenessTestSize,
		testRequiredClientFeature,
		propagationChannelID, authorizationFilter,
		allowTCPPorts, allowUDPPorts, disallowTCPPorts, disallowUDPPorts)

	err := ioutil.WriteFile(trafficRulesFilename, []byte(trafficRulesJSON), 0600)
	if err != nil {
		t.Fatalf("error paving traffic rules file: %s", err)
	}
}

var expectedNumSLOKs = 3

func paveOSLConfigFile(t *testing.T, oslConfigFilename string) string {

	oslConfigJSONFormat := `
    {
      "Schemes" : [
        {
          "Epoch" : "%s",
          "Regions" : [],
          "PropagationChannelIDs" : ["%s"],
          "MasterKey" : "wFuSbqU/pJ/35vRmoM8T9ys1PgDa8uzJps1Y+FNKa5U=",
          "SeedSpecs" : [
            {
              "ID" : "IXHWfVgWFkEKvgqsjmnJuN3FpaGuCzQMETya+DSQvsk=",
              "UpstreamSubnets" : ["0.0.0.0/0"],
              "Targets" :
              {
                  "BytesRead" : 1,
                  "BytesWritten" : 1,
                  "PortForwardDurationNanoseconds" : 1
              }
            },
            {
              "ID" : "qvpIcORLE2Pi5TZmqRtVkEp+OKov0MhfsYPLNV7FYtI=",
              "UpstreamSubnets" : ["0.0.0.0/0"],
              "Targets" :
              {
                  "BytesRead" : 1,
                  "BytesWritten" : 1,
                  "PortForwardDurationNanoseconds" : 1
              }
            }
          ],
          "SeedSpecThreshold" : 2,
          "SeedPeriodNanoseconds" : 2592000000000000,
          "SeedPeriodKeySplits": [
            {
              "Total": 2,
              "Threshold": 2
            }
          ]
        },
        {
          "Epoch" : "%s",
          "Regions" : [],
          "PropagationChannelIDs" : ["%s"],
          "MasterKey" : "HDc/mvd7e+lKDJD0fMpJW66YJ/VW4iqDRjeclEsMnro=",
          "SeedSpecs" : [
            {
              "ID" : "/M0vsT0IjzmI0MvTI9IYe8OVyeQGeaPZN2xGxfLw/UQ=",
              "UpstreamSubnets" : ["0.0.0.0/0"],
              "Targets" :
              {
                  "BytesRead" : 1,
                  "BytesWritten" : 1,
                  "PortForwardDurationNanoseconds" : 1
              }
            }
          ],
          "SeedSpecThreshold" : 1,
          "SeedPeriodNanoseconds" : 2592000000000000,
          "SeedPeriodKeySplits": [
            {
              "Total": 1,
              "Threshold": 1
            }
          ]
        }
      ]
    }
    `

	propagationChannelID := strings.ToUpper(prng.HexString(8))

	now := time.Now().UTC()
	epoch := now.Truncate(720 * time.Hour)
	epochStr := epoch.Format(time.RFC3339Nano)

	oslConfigJSON := fmt.Sprintf(
		oslConfigJSONFormat,
		epochStr, propagationChannelID,
		epochStr, propagationChannelID)

	err := ioutil.WriteFile(oslConfigFilename, []byte(oslConfigJSON), 0600)
	if err != nil {
		t.Fatalf("error paving osl config file: %s", err)
	}

	return propagationChannelID
}

func paveTacticsConfigFile(
	t *testing.T,
	tacticsConfigFilename string,
	tacticsRequestPublicKey string,
	tacticsRequestPrivateKey string,
	tacticsRequestObfuscatedKey string,
	tunnelProtocol string,
	sponsorID string,
	propagationChannelID string,
	livenessTestSize int,
	doBurstMonitor bool,
	doASNDestBytes bool,
	applyOsshPrefix bool,
	enableOsshPrefixFragmenting bool,
	discoveryStategy string,
	enableDSLFetcher string,
	inproxyParametersJSON string,
	doRestrictAllInproxyProviderRegions bool,
	providerID string,
	enableProxyProtocolHeaders bool) {

	// Setting LimitTunnelProtocols passively exercises the
	// server-side LimitTunnelProtocols enforcement.

	tacticsConfigJSONFormat := `
    {
      "RequestPublicKey" : "%s",
      "RequestPrivateKey" : "%s",
      "RequestObfuscatedKey" : "%s",
      "DefaultTactics" : {
        "TTL" : "60s",
        "Probability" : 1.0,
        "Parameters" : {
          %s
          %s
          %s
          %s
          %s
          %s
          "LimitTunnelProtocols" : ["%s"],
          "FragmentorLimitProtocols" : ["%s"],
          "FragmentorProbability" : 1.0,
          "FragmentorMinTotalBytes" : 1000,
          "FragmentorMaxTotalBytes" : 2000,
          "FragmentorMinWriteBytes" : 1,
          "FragmentorMaxWriteBytes" : 100,
          "FragmentorMinDelay" : "1ms",
          "FragmentorMaxDelay" : "10ms",
          "FragmentorDownstreamLimitProtocols" : ["%s"],
          "FragmentorDownstreamProbability" : 1.0,
          "FragmentorDownstreamMinTotalBytes" : 1000,
          "FragmentorDownstreamMaxTotalBytes" : 2000,
          "FragmentorDownstreamMinWriteBytes" : 1,
          "FragmentorDownstreamMaxWriteBytes" : 100,
          "FragmentorDownstreamMinDelay" : "1ms",
          "FragmentorDownstreamMaxDelay" : "10ms",
          "LivenessTestMinUpstreamBytes" : %d,
          "LivenessTestMaxUpstreamBytes" : %d,
          "LivenessTestMinDownstreamBytes" : %d,
          "LivenessTestMaxDownstreamBytes" : %d,
          "BPFServerTCPProgram": {
            "Name" : "test-server-bpf",
              "Instructions" : [
                {"Op": "RetConstant", "Args": {"Val": 65535}}]},
          "BPFServerTCPProbability" : 1.0,
          "BPFClientTCPProgram": {
            "Name" : "test-client-bpf",
              "Instructions" : [
                {"Op": "RetConstant", "Args": {"Val": 65535}}]},
          "BPFClientTCPProbability" : 1.0,
          "ServerPacketManipulationSpecs" : [{"Name": "test-packetman-spec", "PacketSpecs": [["TCP-flags S"]]}],
          "ServerPacketManipulationProbability" : 1.0,
          "ServerProtocolPacketManipulations": {"All" : ["test-packetman-spec"]},
          "ServerDiscoveryStrategy": "%s",
          "EnableDSLFetcher": %s,
          "DSLPrioritizeDialNewServerEntryProbability" : 1.0,
          "DSLPrioritizeDialExistingServerEntryProbability" : 1.0,
          "MeekPayloadPaddingClientOmitProbability" : 0.5,
          "MeekPayloadPaddingServerOmitProbability" : 0.5,
          "EstablishTunnelWorkTime" : "1s"
        }
      },
      "FilteredTactics" : [
        {
          "Filter" : {
            "APIParameters" : {"propagation_channel_id" : ["%s"]},
            "ClientFeatures" : ["%s"],
            "SpeedTestRTTMilliseconds" : {
              "Aggregation" : "Median",
              "AtLeast" : 1
            }
          },
          "Tactics" : {
            "Parameters" : {
              "TunnelConnectTimeout" : "20s",
              "TunnelRateLimits" : {"WriteBytesPerSecond": 1000000},
              "TransformHostNameProbability" : 1.0,
              "PickUserAgentProbability" : 1.0,
              "ApplicationParameters" : {
                "AppFlag1" : true,
                "AppConfig1" : {"Option1" : "A", "Option2" : "B"},
                "AppSwitches1" : [1, 2, 3, 4]
              },
              "CustomHostNameRegexes": ["%s"],
              "CustomHostNameProbability": 1.0,
              "CustomHostNameLimitProtocols": ["%s"]
            }
          }
        }
      ]
    }
    `

	burstParameters := ""
	if doBurstMonitor {
		burstParameters = `
          "ServerBurstUpstreamDeadline" : "100ms",
          "ServerBurstUpstreamTargetBytes" : 1000,
          "ServerBurstDownstreamDeadline" : "100ms",
          "ServerBurstDownstreamTargetBytes" : 100000,
          "ClientBurstUpstreamDeadline" : "100ms",
          "ClientBurstUpstreamTargetBytes" : 1000,
          "ClientBurstDownstreamDeadline" : "100ms",
          "ClientBurstDownstreamTargetBytes" : 100000,
	`
	}

	asnDestBytesParameters := ""
	if doASNDestBytes {
		asnDestBytesParameters = fmt.Sprintf(`
          "DestinationBytesMetricsASNs" : ["%s"],
	`, testGeoIPASN)
	}

	osshPrefix := ""
	if applyOsshPrefix {
		osshPrefix = fmt.Sprintf(`
          "ServerOSSHPrefixSpecs": {
              "TEST": [["", "\\x01{200}"]]
          },
          "OSSHPrefixSplitMinDelay": "30ms",
          "OSSHPrefixSplitMaxDelay": "40ms",
          "OSSHPrefixEnableFragmentor": %s,
	`, strconv.FormatBool(enableOsshPrefixFragmenting))
	}

	restrictInproxyParameters := ""
	if doRestrictAllInproxyProviderRegions {
		restrictInproxyParameters = fmt.Sprintf(`
		"RestrictInproxyProviderRegions": {"%s" : ["%s"]},
		"RestrictInproxyProviderIDsServerProbability": 1.0,
	`, providerID, testServerRegion)
	}

	proxyProtocolHeadersTargets := ""
	if enableProxyProtocolHeaders {
		proxyProtocolHeadersTargets = fmt.Sprintf(`
		"ProxyProtocolHeaderTargetDestinationAddresses":
		  {"%s" : ["127.0.0.1"]},
		`, sponsorID)
	}

	if strings.Contains(inproxyParametersJSON, "%s") {
		inproxyParametersJSON =
			fmt.Sprintf(inproxyParametersJSON, sponsorID)
	}

	tacticsConfigJSON := fmt.Sprintf(
		tacticsConfigJSONFormat,
		tacticsRequestPublicKey,
		tacticsRequestPrivateKey,
		tacticsRequestObfuscatedKey,
		burstParameters,
		asnDestBytesParameters,
		osshPrefix,
		inproxyParametersJSON,
		restrictInproxyParameters,
		proxyProtocolHeadersTargets,
		tunnelProtocol,
		tunnelProtocol,
		tunnelProtocol,
		livenessTestSize,
		livenessTestSize,
		livenessTestSize,
		livenessTestSize,
		discoveryStategy,
		enableDSLFetcher,
		propagationChannelID,
		testRequiredClientFeature,
		strings.ReplaceAll(testCustomHostNameRegex, `\`, `\\`),
		tunnelProtocol)

	err := ioutil.WriteFile(tacticsConfigFilename, []byte(tacticsConfigJSON), 0600)
	if err != nil {
		t.Fatalf("error paving tactics config file: %s", err)
	}
}

func paveBlocklistFile(t *testing.T, blocklistFilename string) {

	blocklistContent :=
		"255.255.255.255,test-source,test-subject\n2001:db8:f75c::0951:58bc:ef22,test-source,test-subject\nexample.org,test-source,test-subject\n"

	err := ioutil.WriteFile(blocklistFilename, []byte(blocklistContent), 0600)
	if err != nil {
		t.Fatalf("error paving blocklist file: %s", err)
	}
}

type inproxyTestConfig struct {
	tacticsParametersJSON string

	addMeekServerForBroker              bool
	brokerIPAddress                     string
	brokerPort                          int
	brokerSessionPublicKey              string
	brokerSessionPublicKeyCurve25519    string
	brokerSessionPrivateKey             string
	brokerObfuscationRootSecret         string
	brokerServerEntrySignaturePublicKey string
	brokerFrontingProviderID            string
	brokerServerCertificate             string
	brokerServerPrivateKey              string
	brokerMeekRequiredHeaders           map[string]string

	proxySessionPublicKey           string
	proxySessionPublicKeyCurve25519 string
	proxySessionPrivateKey          string

	personalCompartmentID string
}

func generateInproxyTestConfig(
	addMeekServerForBroker bool,
	doTargetBrokerSpecs bool,
	brokerIPAddress string,
	brokerPort int,
	serverEntrySignaturePublicKey string,
	useInproxyMediaStreams bool) (*inproxyTestConfig, error) {

	// Generate in-proxy configuration.
	//
	// In this test, a single common compartment ID is issued to all clients;
	// the test client will get it via tactics.
	//
	// Because of singletons in the Psiphon client, there can only be a single
	// Psiphon client instance in this test process, and so it must act as
	// it's own in-proxy proxy.
	//
	// To minimize external dependencies, STUN testing is disabled here; it is
	// exercised in the common/inproxy package tests.
	//
	// InproxyBrokerAllowCommonASNMatching and
	// InproxyBrokerAllowBogonWebRTCConnections must be set to true in the
	// server/broker config, to allow matches with the same local network
	// address. InproxyDisableIPv6ICECandidates is turned on, in tactics,
	// since the test GeoIP database is IPv4-only (see paveGeoIPDatabaseFiles).

	commonCompartmentID, err := inproxy.MakeID()
	if err != nil {
		return nil, errors.Trace(err)
	}
	commonCompartmentIDStr := commonCompartmentID.String()

	personalCompartmentID, err := inproxy.MakeID()
	if err != nil {
		return nil, errors.Trace(err)
	}
	personalCompartmentIDStr := personalCompartmentID.String()

	brokerSessionPrivateKey, err := inproxy.GenerateSessionPrivateKey()
	if err != nil {
		return nil, errors.Trace(err)
	}
	brokerSessionPrivateKeyStr := brokerSessionPrivateKey.String()

	brokerSessionPublicKey, err := brokerSessionPrivateKey.GetPublicKey()
	if err != nil {
		return nil, errors.Trace(err)
	}
	brokerSessionPublicKeyStr := brokerSessionPublicKey.String()

	brokerSessionPublicKeyCurve25519, err := brokerSessionPublicKey.ToCurve25519()
	if err != nil {
		return nil, errors.Trace(err)
	}
	brokerSessionPublicKeyCurve25519Str := brokerSessionPublicKeyCurve25519.String()

	brokerRootObfuscationSecret, err := inproxy.GenerateRootObfuscationSecret()
	if err != nil {
		return nil, errors.Trace(err)
	}
	brokerRootObfuscationSecretStr := brokerRootObfuscationSecret.String()

	brokerFrontingProviderID := strings.ToUpper(prng.HexString(8))

	brokerFrontingHostName := values.GetHostName()

	brokerServerCertificate, brokerServerPrivateKey, brokerVerifyPin, err :=
		common.GenerateWebServerCertificate(brokerFrontingHostName, false)
	if err != nil {
		return nil, errors.Trace(err)
	}

	brokerMeekRequiredHeaders := map[string]string{"X-MeekRequiredHeader": prng.HexString(32)}

	proxySessionPrivateKey, err := inproxy.GenerateSessionPrivateKey()
	if err != nil {
		return nil, errors.Trace(err)
	}
	proxySessionPrivateKeyStr := proxySessionPrivateKey.String()

	proxySessionPublicKey, err := proxySessionPrivateKey.GetPublicKey()
	if err != nil {
		return nil, errors.Trace(err)
	}
	proxySessionPublicKeyStr := proxySessionPublicKey.String()

	proxySessionPublicKeyCurve25519, err := proxySessionPublicKey.ToCurve25519()
	if err != nil {
		return nil, errors.Trace(err)
	}
	proxySessionPublicKeyCurve25519Str := proxySessionPublicKeyCurve25519.String()

	address := net.JoinHostPort(brokerIPAddress, strconv.Itoa(brokerPort))
	addressRegex := strings.ReplaceAll(address, ".", "\\\\.")

	skipVerify := false
	verifyServerName := brokerFrontingHostName
	verifyPins := fmt.Sprintf("[\"%s\"]", brokerVerifyPin)
	if prng.FlipCoin() {
		skipVerify = true
		verifyServerName = ""
		verifyPins = "[]"
	}

	brokerSpecJSONFormat := `
            {
                "BrokerPublicKey": "%s",
                "BrokerRootObfuscationSecret": "%s",
                "BrokerFrontingSpecs": [{
                    "FrontingProviderID": "%s",
                    "Addresses": ["%s"],
                    "DisableSNI": true,
                    "SkipVerify": %v,
                    "VerifyServerName": "%s",
                    "VerifyPins": %s,
                    "Host": "%s"
                }]
            }
    `

	validBrokerSpecJSON := fmt.Sprintf(
		brokerSpecJSONFormat,
		brokerSessionPublicKeyStr,
		brokerRootObfuscationSecretStr,
		brokerFrontingProviderID,
		addressRegex,
		skipVerify,
		verifyServerName,
		verifyPins,
		brokerFrontingHostName)

	otherSessionPrivateKey, _ := inproxy.GenerateSessionPrivateKey()
	otherSessionPublicKey, _ := otherSessionPrivateKey.GetPublicKey()
	otherRootObfuscationSecret, _ := inproxy.GenerateRootObfuscationSecret()

	invalidBrokerSpecJSON := fmt.Sprintf(
		brokerSpecJSONFormat,
		otherSessionPublicKey.String(),
		otherRootObfuscationSecret.String(),
		prng.HexString(16),
		prng.HexString(16),
		false,
		prng.HexString(16),
		fmt.Sprintf("[\"%s\"]", prng.HexString(16)),
		prng.HexString(16))

	validBrokerSpecsJSON := fmt.Sprintf("[%s]", validBrokerSpecJSON)
	invalidBrokerSpecsJSON := fmt.Sprintf("[%s]", invalidBrokerSpecJSON)
	allBrokerSpecsJSON := fmt.Sprintf("[%s, %s]", validBrokerSpecJSON, invalidBrokerSpecJSON)

	var brokerSpecsJSON, proxyBrokerSpecsJSON, clientBrokerSpecsJSON string
	if doTargetBrokerSpecs {
		// invalidBrokerSpecsJSON should be ignored when specific proxy/client
		// broker specs are set.
		brokerSpecsJSON = invalidBrokerSpecsJSON
		proxyBrokerSpecsJSON = validBrokerSpecsJSON
		clientBrokerSpecsJSON = validBrokerSpecsJSON
	} else {
		brokerSpecsJSON = validBrokerSpecsJSON
		proxyBrokerSpecsJSON = "[]"
		clientBrokerSpecsJSON = "[]"
	}

	additionalHeaders := http.Header{}
	for name, value := range brokerMeekRequiredHeaders {
		additionalHeaders[name] = []string{value}
	}
	additionalHeadersJSONBytes, _ := json.Marshal(additionalHeaders)
	additionalHeadersJSON := string(additionalHeadersJSONBytes)

	maxRequestTimeoutsJSON := ""
	if prng.FlipCoin() {
		maxRequestTimeoutsJSONFormat := `
            "InproxyFrontingProviderClientMaxRequestTimeouts": {"%s": "10s"},
            "InproxyFrontingProviderServerMaxRequestTimeouts": {"%s": "5s"},
        `
		maxRequestTimeoutsJSON = fmt.Sprintf(
			maxRequestTimeoutsJSONFormat,
			brokerFrontingProviderID,
			brokerFrontingProviderID)
	}

	allCommonCompartmentIDs := fmt.Sprintf(`["%s"]`, commonCompartmentIDStr)
	sponsorCommonCompartmentIDs := "{}"
	if prng.FlipCoin() {

		// Exercise proxy sponsor ID/common compartment ID association. This
		// configuration requires an addtional non-sponsor common compartment ID.

		nonSponsorCommonCompartmentID, err := inproxy.MakeID()
		if err != nil {
			return nil, errors.Trace(err)
		}
		nonSponsorCommonCompartmentIDStr := nonSponsorCommonCompartmentID.String()

		allCommonCompartmentIDs = fmt.Sprintf(`["%s", "%s"]`,
			commonCompartmentIDStr,
			nonSponsorCommonCompartmentIDStr)

		// The sponsor ID is populated in paveTacticsConfigFile.
		sponsorCommonCompartmentIDs =
			fmt.Sprintf(`{"%%s": "%s"}`, commonCompartmentIDStr)
	}

	tacticsParametersJSONFormat := `
            "InproxyAllowProxy": true,
            "InproxyAllowClient": true,
            "InproxyAllowMatchByRegion": {"%s":["%s"]},
            "InproxyAllowMatchByASN": {"%s":["%s"]},
            "InproxyDisallowMatchByRegion": {"%s":["%s"]},
            "InproxyDisallowMatchByASN": {"%s":["%s"]},
            "InproxyTunnelProtocolSelectionProbability": 1.0,
            "InproxyAllBrokerSpecs": %s,
            "InproxyBrokerSpecs": %s,
            "InproxyProxyBrokerSpecs": %s,
            "InproxyClientBrokerSpecs": %s,
            "InproxyAllCommonCompartmentIDs": %s,
            "InproxySponsorCommonCompartmentID": %s,
            "InproxyCommonCompartmentIDs": ["%s"],
            "InproxyClientDiscoverNATProbability": 0.0,
            "InproxyDisableSTUN": true,
            "InproxyDisablePortMapping": true,
            "InproxyDisableIPv6ICECandidates": true,
            "InproxyWebRTCMediaStreamsProbability": %s,
            "InproxyEnableProxyQuality": true,
            "InproxyProxyQualityTargetUpstreamBytes": 1,
            "InproxyProxyQualityTargetDownstreamBytes": 1,
            "InproxyProxyQualityTargetDuration": "1ns",
            "InproxyProxyQualityReporterTrustedCACertificates": "%s",
            "InproxyProxyQualityReporterAdditionalHeaders": %s,
            "InproxyProxyQualityReporterRequestDelay": 0,
            %s
    `

	mediaStreamsProbability := "0.0"
	if useInproxyMediaStreams {
		mediaStreamsProbability = "1.0"
	}

	tacticsParametersJSON := fmt.Sprintf(
		tacticsParametersJSONFormat,
		testGeoIPCountry, testGeoIPCountry,
		testGeoIPASN, testGeoIPASN,
		testGeoIPCountry, "_"+testGeoIPCountry,
		testGeoIPASN, "_"+testGeoIPASN,
		allBrokerSpecsJSON,
		brokerSpecsJSON,
		proxyBrokerSpecsJSON,
		clientBrokerSpecsJSON,
		allCommonCompartmentIDs,
		sponsorCommonCompartmentIDs,
		commonCompartmentIDStr,
		mediaStreamsProbability,
		strings.ReplaceAll(brokerServerCertificate, "\n", "\\n"),
		additionalHeadersJSON,
		maxRequestTimeoutsJSON)

	config := &inproxyTestConfig{
		tacticsParametersJSON:               tacticsParametersJSON,
		addMeekServerForBroker:              addMeekServerForBroker,
		brokerIPAddress:                     brokerIPAddress,
		brokerPort:                          brokerPort,
		brokerSessionPrivateKey:             brokerSessionPrivateKeyStr,
		brokerSessionPublicKey:              brokerSessionPublicKeyStr,
		brokerSessionPublicKeyCurve25519:    brokerSessionPublicKeyCurve25519Str,
		brokerObfuscationRootSecret:         brokerRootObfuscationSecretStr,
		brokerServerEntrySignaturePublicKey: serverEntrySignaturePublicKey,
		brokerFrontingProviderID:            brokerFrontingProviderID,
		brokerServerCertificate:             brokerServerCertificate,
		brokerServerPrivateKey:              brokerServerPrivateKey,
		brokerMeekRequiredHeaders:           brokerMeekRequiredHeaders,
		proxySessionPublicKey:               proxySessionPublicKeyStr,
		proxySessionPublicKeyCurve25519:     proxySessionPublicKeyCurve25519Str,
		proxySessionPrivateKey:              proxySessionPrivateKeyStr,
		personalCompartmentID:               personalCompartmentIDStr,
	}

	return config, nil
}

type dslTestConfig struct {
	relayTLSConfig               *testutils.TestDSLTLSConfig
	relayCACertificatesFilename  string
	relayHostCertificateFilename string
	relayHostKeyFilename         string
	oslPaveData                  []*osl.PaveData
	clientSLOKs                  []*osl.SLOK
	backend                      *testutils.TestDSLBackend
}

func generateDSLTestConfig() (*dslTestConfig, error) {

	relayTLSConfig, err := testutils.NewTestDSLTLSConfig()
	if err != nil {
		return nil, errors.Trace(err)
	}

	relayCACertificatesFilename,
		relayHostCertificateFilename,
		relayHostKeyFilename,
		err := relayTLSConfig.WriteRelayFiles(testDataDirName)
	if err != nil {
		return nil, errors.Trace(err)
	}

	oslPaveData, _, clientSLOKs, err :=
		testutils.InitializeTestOSLPaveData()
	if err != nil {
		return nil, errors.Trace(err)
	}

	backend, err := testutils.NewTestDSLBackend(
		dsl.NewBackendTestShim(),
		relayTLSConfig,
		"",
		nil,
		testHostID,
		oslPaveData)
	if err != nil {
		return nil, errors.Trace(err)
	}

	config := &dslTestConfig{
		relayTLSConfig:               relayTLSConfig,
		relayCACertificatesFilename:  relayCACertificatesFilename,
		relayHostCertificateFilename: relayHostCertificateFilename,
		relayHostKeyFilename:         relayHostKeyFilename,
		oslPaveData:                  oslPaveData,
		clientSLOKs:                  clientSLOKs,
		backend:                      backend,
	}

	return config, nil
}

type pruneServerEntryTestCase struct {
	IPAddress         string
	ExplicitTag       bool
	ExpectedTag       string
	LocalTimestamp    string
	PsinetValid       bool
	ExpectPrune       bool
	IsEmbedded        bool
	DialPort0         bool
	ServerEntryFields protocol.ServerEntryFields
}

func initializePruneServerEntriesTest(
	t *testing.T,
	runConfig *runServerConfig) ([]*pruneServerEntryTestCase, []string, int) {

	if !runConfig.doPruneServerEntries {
		return nil, nil, 0
	}

	newTimeStamp := time.Now().UTC().Format(time.RFC3339)
	oldTimeStamp := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)

	// Test Cases:
	// - ExplicitTag: server entry includes a tag; vs. generate a derived tag
	// - LocalTimestamp: server entry is sufficiently old to be pruned; vs. not
	// - PsinetValid: server entry is reported valid by psinet; vs. deleted
	// - ExpectPrune: prune outcome based on flags above
	// - IsEmbedded: pruned embedded server entries leave a tombstone and cannot
	//   be reimported
	// - DialPort0: set dial port to 0, a special prune case (see statusAPIRequestHandler)

	pruneServerEntryTestCases := []*pruneServerEntryTestCase{
		{IPAddress: "192.0.2.1", ExplicitTag: true, LocalTimestamp: newTimeStamp, PsinetValid: true, ExpectPrune: false},
		{IPAddress: "192.0.2.2", ExplicitTag: false, LocalTimestamp: newTimeStamp, PsinetValid: true, ExpectPrune: false},
		{IPAddress: "192.0.2.3", ExplicitTag: true, LocalTimestamp: oldTimeStamp, PsinetValid: true, ExpectPrune: false},
		{IPAddress: "192.0.2.4", ExplicitTag: false, LocalTimestamp: oldTimeStamp, PsinetValid: true, ExpectPrune: false},
		{IPAddress: "192.0.2.5", ExplicitTag: true, LocalTimestamp: newTimeStamp, PsinetValid: false, ExpectPrune: false},
		{IPAddress: "192.0.2.6", ExplicitTag: false, LocalTimestamp: newTimeStamp, PsinetValid: false, ExpectPrune: false},
		{IPAddress: "192.0.2.7", ExplicitTag: true, LocalTimestamp: oldTimeStamp, PsinetValid: false, ExpectPrune: true, IsEmbedded: false},
		{IPAddress: "192.0.2.8", ExplicitTag: false, LocalTimestamp: oldTimeStamp, PsinetValid: false, ExpectPrune: true, IsEmbedded: false},
		{IPAddress: "192.0.2.9", ExplicitTag: true, LocalTimestamp: oldTimeStamp, PsinetValid: false, ExpectPrune: true, IsEmbedded: true},
		{IPAddress: "192.0.2.10", ExplicitTag: false, LocalTimestamp: oldTimeStamp, PsinetValid: false, ExpectPrune: true, IsEmbedded: true},
		{IPAddress: "192.0.2.11", ExplicitTag: true, LocalTimestamp: oldTimeStamp, PsinetValid: true, ExpectPrune: true, IsEmbedded: false, DialPort0: true},
		{IPAddress: "192.0.2.12", ExplicitTag: false, LocalTimestamp: oldTimeStamp, PsinetValid: true, ExpectPrune: true, IsEmbedded: true, DialPort0: true},
		{IPAddress: "192.0.2.13", ExplicitTag: true, LocalTimestamp: oldTimeStamp, PsinetValid: true, ExpectPrune: true, IsEmbedded: true, DialPort0: true},
	}

	if runConfig.checkPruneServerEntries {
		// Skip the dial port 0 cases, since the prune check doesn't send the
		// dial port number in its request.
		pruneServerEntryTestCases = pruneServerEntryTestCases[0:10]
	}

	for _, testCase := range pruneServerEntryTestCases {

		dialPort := 4000
		if testCase.DialPort0 {
			dialPort = 0
		}

		_, _, _, _, encodedServerEntry, err := GenerateConfig(
			&GenerateConfigParams{
				ServerIPAddress:     testCase.IPAddress,
				TunnelProtocolPorts: map[string]int{runConfig.tunnelProtocol: dialPort},
			})
		if err != nil {
			t.Fatalf("GenerateConfig failed: %s", err)
		}

		serverEntrySource := protocol.SERVER_ENTRY_SOURCE_REMOTE
		if testCase.IsEmbedded {
			serverEntrySource = protocol.SERVER_ENTRY_SOURCE_EMBEDDED
		}

		serverEntryFields, err := protocol.DecodeServerEntryFields(
			string(encodedServerEntry),
			testCase.LocalTimestamp,
			serverEntrySource)
		if err != nil {
			t.Fatalf("DecodeServerEntryFields failed: %s", err)
		}

		// GenerateConfig now generates an explict tag for each server entry.
		// To test the legacy case with no tag, delete it here.
		delete(serverEntryFields, "tag")

		if testCase.ExplicitTag {
			testCase.ExpectedTag = prng.Base64String(32)
			serverEntryFields.SetTag(testCase.ExpectedTag)
		} else {
			testCase.ExpectedTag = protocol.GenerateServerEntryTag(
				serverEntryFields.GetIPAddress(),
				serverEntryFields.GetWebServerSecret())
		}

		testCase.ServerEntryFields = serverEntryFields
	}

	psinetValidServerEntryTags := make([]string, 0)
	expectedNumPruneNotices := 0

	for _, testCase := range pruneServerEntryTestCases {

		if testCase.PsinetValid {
			psinetValidServerEntryTags = append(
				psinetValidServerEntryTags, testCase.ExpectedTag)
		}

		if testCase.ExpectPrune {
			expectedNumPruneNotices += 1
		}
	}

	return pruneServerEntryTestCases,
		psinetValidServerEntryTags,
		expectedNumPruneNotices
}

func storePruneServerEntriesTest(
	t *testing.T,
	runConfig *runServerConfig,
	testDataDirName string,
	pruneServerEntryTestCases []*pruneServerEntryTestCase) {

	if !runConfig.doPruneServerEntries {
		return
	}

	for _, testCase := range pruneServerEntryTestCases {

		err := psiphon.StoreServerEntry(testCase.ServerEntryFields, true)
		if err != nil {
			t.Fatalf("StoreServerEntry failed: %s", err)
		}
	}

	if runConfig.checkPruneServerEntries {
		// The prune check case doesn't create failed_tunnel records.
		return
	}

	clientConfig := &psiphon.Config{
		SponsorId:            "0000000000000000",
		PropagationChannelId: "0000000000000000",

		// DataRootDirectory must be set to avoid creating data files in the
		// current working directory.
		DataRootDirectory: testDataDirName,
	}
	err := clientConfig.Commit(false)
	if err != nil {
		t.Fatalf("Commit failed: %s", err)
	}

	resolver := psiphon.NewResolver(clientConfig, nil)
	defer resolver.Stop()
	clientConfig.SetResolver(resolver)

	applyParameters := make(map[string]interface{})
	applyParameters[parameters.RecordFailedTunnelPersistentStatsProbability] = 1.0

	// In order to reach the server-side status request failed_tunnel dial
	// port 0 handling, disable ServerEntryPruneDialPortNumberZero so that
	// the following MakeDialParameters will ignore the dial port 0 and not
	// try to immediately prune the server entry.
	applyParameters[parameters.ServerEntryPruneDialPortNumberZero] = false

	err = clientConfig.SetParameters("", true, applyParameters)
	if err != nil {
		t.Fatalf("SetParameters failed: %s", err)
	}

	verifyTestCasesStored := make(verifyTestCasesStoredLookup)
	for _, testCase := range pruneServerEntryTestCases {
		verifyTestCasesStored.mustBeStored(testCase.IPAddress)
	}

	scanServerEntries(t, clientConfig, pruneServerEntryTestCases, func(
		t *testing.T,
		testCase *pruneServerEntryTestCase,
		serverEntry *protocol.ServerEntry) {

		verifyTestCasesStored.isStored(testCase.IPAddress)

		// Check that random tag was retained or derived tag was calculated as
		// expected

		if serverEntry.Tag != testCase.ExpectedTag {
			t.Fatalf("unexpected tag for %s got %s expected %s",
				testCase.IPAddress, serverEntry.Tag, testCase.ExpectedTag)
		}

		// Create failed tunnel event records to exercise pruning

		dialParams, err := psiphon.MakeDialParameters(
			clientConfig,
			nil,
			nil,
			nil,
			nil,
			nil,
			func(_ *protocol.ServerEntry, _ string) bool { return true },
			func(serverEntry *protocol.ServerEntry, _ bool, _ string) (string, bool) {
				return runConfig.tunnelProtocol, true
			},
			nil,
			serverEntry,
			nil,
			nil,
			false,
			0)
		if err != nil {
			t.Fatalf("MakeDialParameters failed: %s", err)
		}

		err = psiphon.RecordFailedTunnelStat(
			clientConfig, dialParams, nil, 0, 0, std_errors.New("test error"))
		if err != nil {
			t.Fatalf("RecordFailedTunnelStat failed: %s", err)
		}
	})

	verifyTestCasesStored.checkStored(
		t, "missing prune test case server entries")
}

func checkPruneServerEntriesTest(
	t *testing.T,
	runConfig *runServerConfig,
	testDataDirName string,
	pruneServerEntryTestCases []*pruneServerEntryTestCase) {

	if !runConfig.doPruneServerEntries {
		return
	}

	clientConfig := &psiphon.Config{
		SponsorId:            "0",
		PropagationChannelId: "0",

		// DataRootDirectory must be set to avoid creating data files in the
		// current working directory.
		DataRootDirectory: testDataDirName,
	}
	err := clientConfig.Commit(false)
	if err != nil {
		t.Fatalf("Commit failed: %s", err)
	}

	// Check that server entries remain or are pruned as expected

	verifyTestCasesStored := make(verifyTestCasesStoredLookup)
	for _, testCase := range pruneServerEntryTestCases {
		if !testCase.ExpectPrune {
			verifyTestCasesStored.mustBeStored(testCase.IPAddress)
		}
	}

	scanServerEntries(t, clientConfig, pruneServerEntryTestCases, func(
		t *testing.T,
		testCase *pruneServerEntryTestCase,
		serverEntry *protocol.ServerEntry) {

		if testCase.ExpectPrune {
			t.Fatalf("expected prune for %s", testCase.IPAddress)
		} else {
			verifyTestCasesStored.isStored(testCase.IPAddress)
		}
	})

	verifyTestCasesStored.checkStored(
		t, "missing prune test case server entries")

	// Check that pruned server entries reimport or not, as expected

	for _, testCase := range pruneServerEntryTestCases {

		err := psiphon.StoreServerEntry(testCase.ServerEntryFields, true)
		if err != nil {
			t.Fatalf("StoreServerEntry failed: %s", err)
		}
	}

	verifyTestCasesStored = make(verifyTestCasesStoredLookup)
	for _, testCase := range pruneServerEntryTestCases {
		if !testCase.ExpectPrune || !testCase.IsEmbedded {
			verifyTestCasesStored.mustBeStored(testCase.IPAddress)
		}
	}

	scanServerEntries(t, clientConfig, pruneServerEntryTestCases, func(
		t *testing.T,
		testCase *pruneServerEntryTestCase,
		serverEntry *protocol.ServerEntry) {

		if testCase.ExpectPrune && testCase.IsEmbedded {
			t.Fatalf("expected tombstone for %s", testCase.IPAddress)
		} else {
			verifyTestCasesStored.isStored(testCase.IPAddress)
		}
	})

	verifyTestCasesStored.checkStored(
		t, "missing reimported prune test case server entries")

	// Non-embedded server entries with tombstones _can_ be reimported

	for _, testCase := range pruneServerEntryTestCases {

		testCase.ServerEntryFields.SetLocalSource(protocol.SERVER_ENTRY_SOURCE_REMOTE)

		err := psiphon.StoreServerEntry(testCase.ServerEntryFields, true)
		if err != nil {
			t.Fatalf("StoreServerEntry failed: %s", err)
		}
	}

	verifyTestCasesStored = make(verifyTestCasesStoredLookup)
	for _, testCase := range pruneServerEntryTestCases {
		verifyTestCasesStored.mustBeStored(testCase.IPAddress)
	}

	scanServerEntries(t, clientConfig, pruneServerEntryTestCases, func(
		t *testing.T,
		testCase *pruneServerEntryTestCase,
		serverEntry *protocol.ServerEntry) {

		verifyTestCasesStored.isStored(testCase.IPAddress)
	})

	verifyTestCasesStored.checkStored(
		t, "missing non-embedded reimported prune test case server entries")
}

func scanServerEntries(
	t *testing.T,
	clientConfig *psiphon.Config,
	pruneServerEntryTestCases []*pruneServerEntryTestCase,
	scanner func(
		t *testing.T,
		testCase *pruneServerEntryTestCase,
		serverEntry *protocol.ServerEntry)) {

	ctx := context.Background()

	_, iterator, err := psiphon.NewServerEntryIterator(ctx, clientConfig)
	if err != nil {
		t.Fatalf("NewServerEntryIterator failed: %s", err)
	}
	defer iterator.Close()

	for {

		serverEntry, _, err := iterator.Next(ctx)
		if err != nil {
			t.Fatalf("ServerIterator.Next failed: %s", err)
		}
		if serverEntry == nil {
			break
		}

		for _, testCase := range pruneServerEntryTestCases {
			if testCase.IPAddress == serverEntry.IpAddress {
				scanner(t, testCase, serverEntry)
				break
			}
		}
	}
}

type verifyTestCasesStoredLookup map[string]bool

func (v verifyTestCasesStoredLookup) mustBeStored(s string) {
	v[s] = true
}

func (v verifyTestCasesStoredLookup) isStored(s string) {
	delete(v, s)
}

func (v verifyTestCasesStoredLookup) checkStored(t *testing.T, errMessage string) {
	if len(v) != 0 {
		t.Fatalf("%s: %+v", errMessage, v)
	}
}

type Number interface {
	int64 | float64
}

// testSampleInUniformRange returns true if sample is in the range [a, b],
// or within 2 standard deviations of the range.
func testSampleInUniformRange[V Number](sample, a, b, stddev V) bool {
	if sample >= a && sample <= b {
		return true
	}
	lower := math.Abs(float64(sample-a) / float64(stddev))
	higher := math.Abs(float64(sample-b) / float64(stddev))
	return lower <= 2.0 || higher <= 2.0
}

func findLengthPrefixedStructure(t *testing.T, stream []byte, minimumRecords int) bool {
	t.Helper()

	const (
		maximumRecordLength = 256 * 1024
		recordAlignment     = 8
	)

	// This test covers cipher/hash constructs with plaintext 4-byte length
	// headers, block sizes that are a multiple of 8, and a selection of
	// trailing values, typically authentication tags.
	//
	// As a potential future enhancement, consider a general entropy test.

	trailerLengths := []int{0, 8, 12, 16, 20, 32, 64}

	for start := 0; start+4 <= len(stream); start++ {
		for _, trailerLength := range trailerLengths {
			offset := start
			var lengths []uint32
			for offset+4 <= len(stream) {
				recordLength := binary.BigEndian.Uint32(stream[offset : offset+4])
				if recordLength < recordAlignment ||
					recordLength > maximumRecordLength ||
					recordLength%recordAlignment != 0 {
					break
				}

				nextOffset := offset + 4 + int(recordLength) + trailerLength
				if nextOffset > len(stream) {
					break
				}

				lengths = append(lengths, recordLength)
				if len(lengths) >= minimumRecords {
					t.Logf(
						"found length-prefixed structure: offset=%d trailerLength=%d lengths=%v",
						start,
						trailerLength,
						lengths)
					return true
				}
				offset = nextOffset
			}
		}
	}

	return false
}

type flowInspectorProxy struct {
	listener *socks.SocksListener
	ch       chan []*flows
}

func newFlowInspectorProxy() (*flowInspectorProxy, error) {
	listener, err := socks.ListenSocks("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("socks.ListenSocks failed: %s\n", err)
		return nil, err
	}
	return &flowInspectorProxy{
		listener: listener,
		ch:       make(chan []*flows, 1),
	}, nil
}

func (f *flowInspectorProxy) start() {

	go func() {
		for {
			localConn, err := f.listener.AcceptSocks()
			if err != nil {
				return
			}
			go func() {
				defer localConn.Close()
				remoteConn, err := net.Dial("tcp", localConn.Req.Target)
				if err != nil {
					fmt.Printf("net.Dial failed: %s\n", err)
					return
				}
				defer remoteConn.Close()
				err = localConn.Grant(&net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0})
				if err != nil {
					fmt.Printf("localConn.Grant failed: %s\n", err)
					return
				}

				waitGroup := new(sync.WaitGroup)
				waitGroup.Add(1)
				serverFlowWriter := newFlowWriter(true)
				clientFlowWriter := newFlowWriter(false)
				go func() {
					defer waitGroup.Done()

					// Copy from remote to local, and tee to serverFlowWriter.
					io.Copy(localConn, io.TeeReader(remoteConn, serverFlowWriter))

					// fmt.Printf("Server Flows:\n%s\n\n", serverFlowWriter.String())

					localConn.Close()
					remoteConn.Close()
				}()

				// Copy from local to remote, and tee to clientFlowWriter.
				io.Copy(remoteConn, io.TeeReader(localConn, clientFlowWriter))

				// fmt.Printf("Client Flows:\n%s\n\n", clientFlowWriter.String())

				localConn.Close()
				remoteConn.Close()
				waitGroup.Wait()

				// clientFlowWriter and serverFlowWriter are synchronized by waitGroup.
				f.ch <- []*flows{serverFlowWriter, clientFlowWriter}
			}()
		}
	}()
}

func (f *flowInspectorProxy) close() error {
	return f.listener.Close()
}

type flow struct {
	// timeDelta is the time elapsed since the last flow
	timeDelta time.Duration
	data      []byte
}

type flows struct {
	lastTime   time.Time
	server     bool
	streamDump *bytes.Buffer
	flows      []flow
}

func newFlowWriter(server bool) *flows {
	return &flows{
		lastTime:   time.Now(),
		streamDump: new(bytes.Buffer),
		server:     server,
	}
}

// String returns a string representation of the first 10 flows.
func (f *flows) String() string {
	var sb strings.Builder
	for i, flow := range f.flows[:10] {
		sb.WriteString(fmt.Sprintf("Flow %d: %.5f ms: %s\n",
			i, flow.timeDelta.Seconds()*1000, hex.EncodeToString(flow.data)))
	}
	if len(f.flows) > 10 {
		sb.WriteString("...\n")
	}
	return sb.String()
}

func (f *flows) Write(p []byte) (n int, err error) {
	curTime := time.Now()

	_, err = f.streamDump.Write(p)
	if err != nil {
		return 0, err
	}

	data := make([]byte, len(p))
	n = copy(data, p)
	if n < len(p) {
		return n, io.ErrShortWrite
	}

	f.flows = append(f.flows, flow{
		timeDelta: time.Since(f.lastTime),
		data:      data,
	})

	f.lastTime = curTime

	return n, err
}

// newDiscoveryServers returns len(ipAddresses) discovery servers with the
// given IP addresses and randomly generated tags.
func newDiscoveryServers(ipAddresses []string) ([]*psinet.DiscoveryServer, error) {

	servers := make([]*psinet.DiscoveryServer, len(ipAddresses))

	for i, ipAddress := range ipAddresses {

		encodedServer, err := protocol.EncodeServerEntry(&protocol.ServerEntry{
			IpAddress:        ipAddress,
			Tag:              prng.HexString(16),
			SshObfuscatedKey: prng.HexString(32),
		})
		if err != nil {
			return nil, errors.Trace(err)
		}

		servers[i] = &psinet.DiscoveryServer{
			DiscoveryDateRange: []time.Time{
				time.Now().Add(-time.Hour).UTC(),
				time.Now().Add(time.Hour).UTC(),
			},
			EncodedServerEntry: encodedServer,
		}
	}
	return servers, nil
}

// Won't conflict with initializePruneServerEntriesTest
var tunneledDSLServerEntryIPAddress = "192.0.3.1"

func configureDSLTestServerEntries(
	dslTestConfig *dslTestConfig,
	encodedServerEntry string,
	tunnelProtocol string,
	serverEntrySignaturePublicKey string,
	serverEntrySignaturePrivateKey string) error {

	// In the DSL test case, the client must get the full tunnel protocol
	// server entry from an untunneled DSL fetch; a tactics-only copy of
	// the server entry is stored locally to be used to bootstrap tactics
	// and get the broker spec required for the untunneled RSL fetch.

	// This sequence requires a low EstablishTunnelWorkTime, set to 1s, since
	// the triggerFetches condition in Controller establishCandidateGenerator
	// isn't triggered via candidateServerEntryCount.

	// Store mock SLOKs, which are used to reassemble the OSL key required to
	// access the DSL server entries.

	for _, slok := range dslTestConfig.clientSLOKs {
		_, err := psiphon.SetSLOK(slok.ID, slok.Key)
		if err != nil {
			return errors.Trace(err)
		}
	}

	// Store the full tunnel protocol server entry in the mock DSL backend.

	// TODO: also exercise prioritizeDial = false and prioritizeTunnelProtocol = ""?

	isTunneled := false
	prioritizeDial := true
	dslTestConfig.backend.SetServerEntries(
		isTunneled,
		prioritizeDial,
		tunnelProtocol,
		[]string{encodedServerEntry})

	// Add an EMBEDDED tactics-only server entry to the client's datastore.

	serverEntryFields, err := protocol.DecodeServerEntryFields(
		encodedServerEntry, "", "")
	if err != nil {
		return errors.Trace(err)
	}

	// Strip non-tactics capabilities. Assumes addMeekServerForBroker has
	// added UNFRONTED-MEEK-HTTPS-OSSH for tactics, and only for tactics.
	serverEntryFields["capabilities"] = []string{
		"UNFRONTED-MEEK-HTTPS", "UNFRONTED-MEEK-HTTPS-TACTICS"}

	err = serverEntryFields.AddSignature(
		serverEntrySignaturePublicKey,
		serverEntrySignaturePrivateKey)
	if err != nil {
		return errors.Trace(err)
	}

	serverEntryFields.SetLocalSource(protocol.SERVER_ENTRY_SOURCE_EMBEDDED)
	serverEntryFields.SetLocalTimestamp(
		common.TruncateTimestampToHour(common.GetCurrentTimestamp()))

	err = psiphon.StoreServerEntry(serverEntryFields, true)
	if err != nil {
		return errors.Trace(err)
	}

	// Prepare one additional server entry for the tunneled DSL request.

	dialPort := 4000
	_, _, _, _, encodedServerEntryBytes, err := GenerateConfig(
		&GenerateConfigParams{
			ServerEntrySignaturePublicKey:  serverEntrySignaturePublicKey,
			ServerEntrySignaturePrivateKey: serverEntrySignaturePrivateKey,
			ServerIPAddress:                tunneledDSLServerEntryIPAddress,
			TunnelProtocolPorts:            map[string]int{protocol.TUNNEL_PROTOCOL_SSH: dialPort},
		})

	isTunneled = true
	dslTestConfig.backend.SetServerEntries(
		isTunneled,
		prioritizeDial,
		protocol.TUNNEL_PROTOCOL_SSH,
		[]string{string(encodedServerEntryBytes)})

	return nil
}

func startLightProxy(
	dataRootDirectory string,
	allowedDestination string,
	tunnelDialAuthorizationPublicKey string,
	tunnelProtocol string,
	personalPairing bool,
	proxyPrivateKey inproxy.SessionPrivateKey,
	trustedProxyAuthorization []byte) ([]byte, string, func(), error) {

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	proxyPort := proxyListener.Addr().(*net.TCPAddr).Port

	err = proxyListener.Close()
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}

	ingressProtocol := light.LIGHT_PROTOCOL_TLS
	if protocol.TunnelProtocolUsesLightQUICIngress(tunnelProtocol) {
		ingressProtocol = light.LIGHT_PROTOCOL_QUIC
	}

	proxyID, err := light.GetTunnelProxyID(proxyPrivateKey)
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	personalCompartmentID := ""
	if personalPairing {
		personalCompartmentID = base64.RawStdEncoding.EncodeToString(prng.Bytes(32))
	}
	proxyConfig, proxyEntry, err := light.Generate(
		prng.HexString(8),
		nil,
		// The client reaches the proxy only at ::1, while the proxy reaches
		// the server from 127.0.0.1. The test GeoIP database resolves these
		// differently, so the server tunnel log checks can tell the client's
		// GeoIP from the proxy's; see testGeoIPIPv6LoopbackCountry. Dials to
		// a proxy with both IPv4 and IPv6 addresses are covered by
		// TestLightProxy in the light package.
		[]light.ProxyAddress{
			{IPAddress: "::1", Port: proxyPort, Protocol: ingressProtocol},
		},
		"example.org",
		"",
		0.5,
		protocol.TLS_PROFILE_CHROME_133,
		0.5,
		0,
		0,
		0,
		0,
		time.Hour,
		[]string{allowedDestination},
		nil,
		nil,
		nil,
		allowedDestination,
		personalCompartmentID,
		proxyID)
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}

	maxClients := 10
	config := &psiphon.Config{
		DataRootDirectory:                    dataRootDirectory,
		PropagationChannelId:                 "0000000000000000",
		SponsorId:                            "0000000000000000",
		ClientPlatform:                       "Windows",
		ClientVersion:                        strconv.Itoa(testClientVersion),
		DisableTunnels:                       true,
		DisableTactics:                       true,
		DisableRemoteServerListFetcher:       true,
		DisableDSLFetcher:                    true,
		EnableRunningLightProxy:              true,
		ProxyMaxCommonClients:                &maxClients,
		ProxySessionPrivateKey:               proxyPrivateKey.String(),
		ProxyPersonalCompartmentID:           proxyConfig.PersonalCompartmentID,
		LightProxyTrustedProxyAuthorization:  base64.StdEncoding.EncodeToString(trustedProxyAuthorization),
		LightProxyDialAddresses:              proxyConfig.DialAddresses,
		LightProxyListenAddresses:            proxyConfig.ListenAddresses,
		LightProxyObfuscationKey:             proxyConfig.ObfuscationKey,
		LightProxyTLSCertificate:             string(proxyConfig.TLSCertificate),
		LightProxyTLSPrivateKey:              string(proxyConfig.TLSPrivateKey),
		LightProxyPassthroughAddress:         proxyConfig.PassthroughAddress,
		LightProxyDialAuthorizationPublicKey: tunnelDialAuthorizationPublicKey,
		LightProxyAllowBogons:                true,
	}
	if config.ProxyPersonalCompartmentID != "" {
		config.ProxyMaxPersonalClients = &maxClients
	}
	if err := config.Commit(false); err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	controller, err := psiphon.NewController(config)
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	controllerProxyID, err := controller.GetLightProxyID()
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	if controllerProxyID != proxyID {
		return nil, "", nil, errors.TraceNew("Controller proxy ID does not match entry")
	}

	// StartLightProxy requires Controller.Run; the LightProxyStartReady notice
	// reports when it may be called.
	//
	// Limitation: this Controller runs alongside the client Controller and
	// shares process-wide state with it, such as the notice writer and the
	// datastore. It runs with tunnels, tactics and fetchers disabled, and
	// its distinct client platform lets the server logs for the proxy and
	// the client be told apart.

	startReady := make(chan struct{}, 1)
	err = psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(
		func(notice []byte) {
			noticeType, _, err := psiphon.GetNotice(notice)
			if err == nil && noticeType == "LightProxyStartReady" {
				select {
				case startReady <- struct{}{}:
				default:
				}
			}
		}))
	if err != nil {
		return nil, "", nil, errors.Trace(err)
	}
	defer psiphon.ResetNoticeWriter()

	runCtx, stopRunning := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		controller.Run(runCtx)
	}()

	// Controller.Run stops the Light proxy when it exits.
	stopProxy := func() {
		stopRunning()
		<-runDone
	}

	select {
	case <-startReady:
	case <-runDone:
		stopProxy()
		return nil, "", nil, errors.TraceNew("unexpected Controller.Run exit")
	case <-time.After(5 * time.Second):
		stopProxy()
		return nil, "", nil, errors.TraceNew("timeout awaiting LightProxyStartReady")
	}

	if err := controller.StartLightProxy(nil); err != nil {
		stopProxy()
		return nil, "", nil, errors.Trace(err)
	}

	return proxyEntry, proxyID, stopProxy, nil
}

// generateUnreachablePersonalLightProxyEntry generates a personal tunnel
// entry for a TLS proxy that is not running.
func generateUnreachablePersonalLightProxyEntry(
	t *testing.T, passthroughAddress string) []byte {

	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	proxyPrivateKey, err := inproxy.GenerateSessionPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	proxyID, err := light.GetTunnelProxyID(proxyPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, proxyEntry, err := light.Generate(
		prng.HexString(8),
		nil,
		[]light.ProxyAddress{
			{IPAddress: "127.0.0.1", Port: port, Protocol: light.LIGHT_PROTOCOL_TLS},
		},
		"example.org", "", 0.5, protocol.TLS_PROFILE_CHROME_133, 0.5, 0, 0, 0, 0,
		time.Hour, nil, nil, nil, nil,
		passthroughAddress,
		base64.RawStdEncoding.EncodeToString(prng.Bytes(32)),
		proxyID)
	if err != nil {
		t.Fatal(err)
	}
	return proxyEntry
}
