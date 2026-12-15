//go:build !js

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

// This file is part of a hard fork of Tailscale's net/portmapper; see the
// package documentation in portmapper.go. Copied from tailscale v1.98.5:
//
//	https://github.com/tailscale/tailscale/blob/v1.98.5/net/portmapper/igd_test.go
//
// The original Tailscale code is licensed as follows:
//
//	Copyright (c) Tailscale Inc & contributors
//	SPDX-License-Identifier: BSD-3-Clause

package portmapper

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
)

// TestIGD is an IGD (Internet Gateway Device) for testing. It supports fake
// implementations of NAT-PMP, PCP, and/or UPnP to test clients against.
type TestIGD struct {
	upnpConn net.PacketConn // for UPnP discovery
	pxpConn  net.PacketConn // for NAT-PMP and/or PCP
	ts       *httptest.Server
	logf     logf
	closed   atomic.Bool

	// lastMapLifetimeSec is the lifetime that the last NAT-PMP or PCP
	// mapping request asked for.
	lastMapLifetimeSec atomic.Uint32

	// do* will log which packets are sent, but will not reply to unexpected packets.

	opts   TestIGDOptions
	doPMP  bool
	doPCP  bool
	doUPnP bool

	mu       sync.Mutex // guards below
	upnpHTTP http.Handler
	counters igdCounters
	// onPxP, if set, is called when a NAT-PMP or PCP request arrives, before
	// it is handled; tests use it to act while the client's PMP/PCP read is
	// pending.
	onPxP func()
	// dropMapRequests is the number of NAT-PMP or PCP mapping requests
	// still to be ignored, as if they were lost.
	dropMapRequests int
}

// TestIGDOptions are options
type TestIGDOptions struct {
	PMP  bool
	PCP  bool
	UPnP bool // TODO: more options for 3 flavors of UPnP services

	// PMPRefuses and PCPRefuses make the service answer every request with
	// a not-authorized result instead of granting it.
	PMPRefuses bool
	PCPRefuses bool

	// PCPAnnounceResult, if non-zero, is the result code of the PCP
	// service's replies to discovery.
	PCPAnnounceResult pcpResultCode

	// StrictVersions makes a gateway that speaks only one of NAT-PMP and
	// PCP answer a request for the other with an unsupported-version
	// result, as RFC 6886 and RFC 6887 require, instead of staying silent.
	StrictVersions bool
}

type igdCounters struct {
	numUPnPDiscoRecv     int32
	numUPnPOtherUDPRecv  int32
	numPMPRecv           int32
	numPCPRecv           int32
	numPCPDiscoRecv      int32
	numPCPMapRecv        int32
	numPCPOtherRecv      int32
	numPMPPublicAddrRecv int32
	numPMPMapRecv        int32
	numPMPBogusRecv      int32

	numFailedWrites  int32
	invalidPCPMapPkt int32
}

func NewTestIGD(tb testing.TB, t TestIGDOptions) (*TestIGD, error) {
	logf := whileTestRunningLogf(tb)
	d := &TestIGD{
		doPMP:  t.PMP,
		doPCP:  t.PCP,
		doUPnP: t.UPnP,
		opts:   t,
	}
	d.logf = func(msg string, args ...any) {
		// Don't log after the device has closed;
		// stray trailing logging angers testing.T.Logf.
		if d.closed.Load() {
			return
		}
		logf(msg, args...)
	}
	var err error
	if d.upnpConn, err = testListenUDP(); err != nil {
		return nil, err
	}
	if d.pxpConn, err = testListenUDP(); err != nil {
		d.upnpConn.Close()
		return nil, err
	}
	d.ts = httptest.NewServer(http.HandlerFunc(d.serveUPnPHTTP))
	go d.serveUPnPDiscovery()
	go d.servePxP()
	return d, nil
}

func testListenUDP() (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func (d *TestIGD) TestPxPPort() uint16 {
	return uint16(d.pxpConn.LocalAddr().(*net.UDPAddr).Port)
}

func (d *TestIGD) TestUPnPPort() uint16 {
	return uint16(d.upnpConn.LocalAddr().(*net.UDPAddr).Port)
}

func testIPAndGateway() (gw, ip netip.Addr, ok bool) {
	return netaddrIPv4(127, 0, 0, 1), netaddrIPv4(1, 2, 3, 4), true
}

func (d *TestIGD) Close() error {
	d.closed.Store(true)
	d.ts.Close()
	d.upnpConn.Close()
	d.pxpConn.Close()
	return nil
}

func (d *TestIGD) inc(p *int32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	(*p)++
}

func (d *TestIGD) stats() igdCounters {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counters
}

// SetPxPHook sets a callback invoked on each NAT-PMP or PCP request.
func (d *TestIGD) SetPxPHook(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onPxP = fn
}

// noteMapLifetime records the lifetime a NAT-PMP or PCP mapping request
// asked for. A request to delete a mapping, which asks for none, is not
// recorded.
func (d *TestIGD) noteMapLifetime(lifetimeSec uint32) {
	if lifetimeSec != 0 {
		d.lastMapLifetimeSec.Store(lifetimeSec)
	}
}

// SetDropMapRequests makes the gateway ignore the next n NAT-PMP or PCP
// mapping requests, as if they were lost on the way.
func (d *TestIGD) SetDropMapRequests(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropMapRequests = n
}

// dropMapRequest reports whether a mapping request is to be ignored.
func (d *TestIGD) dropMapRequest() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dropMapRequests == 0 {
		return false
	}
	d.dropMapRequests--
	return true
}

func (d *TestIGD) SetUPnPHandler(h http.Handler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.upnpHTTP = h
}

func (d *TestIGD) serveUPnPHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	handler := d.upnpHTTP
	d.mu.Unlock()
	if handler != nil {
		handler.ServeHTTP(w, r)
		return
	}

	http.NotFound(w, r)
}

func (d *TestIGD) serveUPnPDiscovery() {
	buf := make([]byte, 1500)
	for {
		n, src, err := d.upnpConn.ReadFrom(buf)
		if err != nil {
			if !d.closed.Load() {
				d.logf("serveUPnP failed: %v", err)
			}
			return
		}
		pkt := buf[:n]
		if bytes.Equal(pkt, uPnPPacket) { // a super lazy "parse"
			d.inc(&d.counters.numUPnPDiscoRecv)
			resPkt := fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:bee7052b-49e8-3597-b545-55a1e38ac11::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nEXT:\r\nSERVER: Tailscale-Test/1.0 UPnP/1.1 MiniUPnPd/2.2.1\r\nLOCATION: %s\r\nOPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n01-NLS: 1627958564\r\nBOOTID.UPNP.ORG: 1627958564\r\nCONFIGID.UPNP.ORG: 1337\r\n\r\n", d.ts.URL+"/rootDesc.xml")
			if d.doUPnP {
				_, err = d.upnpConn.WriteTo(resPkt, src)
				if err != nil {
					d.inc(&d.counters.numFailedWrites)
				}
			}
		} else {
			d.inc(&d.counters.numUPnPOtherUDPRecv)
		}
	}
}

// servePxP serves NAT-PMP and PCP, which share a port number.
func (d *TestIGD) servePxP() {
	buf := make([]byte, 1500)
	for {
		n, a, err := d.pxpConn.ReadFrom(buf)
		if err != nil {
			if !d.closed.Load() {
				d.logf("servePxP failed: %v", err)
			}
			return
		}
		src := netaddrUnmap(a.(*net.UDPAddr).AddrPort())
		if !src.IsValid() {
			panic("bogus addr")
		}
		pkt := buf[:n]
		if len(pkt) < 2 {
			continue
		}
		ver := pkt[0]
		d.mu.Lock()
		onPxP := d.onPxP
		d.mu.Unlock()
		switch ver {
		default:
			continue
		case pmpVersion:
			if onPxP != nil {
				onPxP()
			}
			d.handlePMPQuery(pkt, src)
		case pcpVersion:
			if onPxP != nil {
				onPxP()
			}
			d.handlePCPQuery(pkt, src)
		}
	}
}

func (d *TestIGD) handlePMPQuery(pkt []byte, src netip.AddrPort) {
	d.inc(&d.counters.numPMPRecv)
	if len(pkt) < 2 {
		return
	}
	op := pkt[1]
	if op == pmpOpMapPublicAddr {
		if len(pkt) != 2 {
			d.inc(&d.counters.numPMPBogusRecv)
			return
		}
		d.inc(&d.counters.numPMPPublicAddrRecv)
	} else {
		d.inc(&d.counters.numPMPMapRecv)
	}
	reply := func(out []byte) {
		if _, err := d.pxpConn.WriteTo(out, net.UDPAddrFromAddrPort(src)); err != nil {
			d.inc(&d.counters.numFailedWrites)
		}
	}

	if !d.doPMP {
		if d.doPCP && d.opts.StrictVersions {
			// A PCP-only gateway answers in the PCP format.
			out := make([]byte, 24)
			out[0] = pcpVersion
			out[1] = op | pcpOpReply
			out[3] = byte(pcpCodeUnsupportedVersion)
			reply(out)
		}
		return
	}

	result := pmpCodeOK
	if d.opts.PMPRefuses {
		result = pmpCodeNotAuthorized
	}
	switch op {
	case pmpOpMapPublicAddr:
		out := make([]byte, 12)
		out[1] = pmpOpReply | pmpOpMapPublicAddr
		binary.BigEndian.PutUint16(out[2:], uint16(result))
		if result == pmpCodeOK {
			copy(out[8:], []byte{123, 123, 123, 123})
		}
		reply(out)
	case pmpOpMapUDP, pmpOpMapTCP:
		if len(pkt) != 12 {
			d.inc(&d.counters.numPMPBogusRecv)
			return
		}
		if d.dropMapRequest() {
			return
		}
		d.noteMapLifetime(binary.BigEndian.Uint32(pkt[8:12]))
		out := make([]byte, 16)
		out[1] = pmpOpReply | op
		binary.BigEndian.PutUint16(out[2:], uint16(result))
		copy(out[8:10], pkt[4:6]) // internal port
		if result == pmpCodeOK {
			binary.BigEndian.PutUint16(out[10:], 4242) // external port
			copy(out[12:16], pkt[8:12])                // lifetime
		}
		reply(out)
	}
}

func (d *TestIGD) handlePCPQuery(pkt []byte, src netip.AddrPort) {
	d.inc(&d.counters.numPCPRecv)
	if len(pkt) < 24 {
		return
	}
	op := pkt[1]
	pktSrcBytes := [16]byte{}
	copy(pktSrcBytes[:], pkt[8:24])
	pktSrc := netip.AddrFrom16(pktSrcBytes).Unmap()
	if pktSrc != src.Addr() {
		// TODO this error isn't fatal but should be rejected by server.
		// Since it's a test it's difficult to get them the same though.
		d.logf("mismatch of packet source and source IP: got %v, expected %v", pktSrc, src.Addr())
	}
	if !d.doPCP && d.doPMP && d.opts.StrictVersions {
		// A NAT-PMP-only gateway answers with a NAT-PMP error.
		out := make([]byte, 8)
		out[1] = op | pmpOpReply
		binary.BigEndian.PutUint16(out[2:], uint16(pmpCodeUnsupportedVersion))
		d.pxpConn.WriteTo(out, net.UDPAddrFromAddrPort(src))
	}
	switch op {
	case pcpOpAnnounce:
		d.inc(&d.counters.numPCPDiscoRecv)
		if !d.doPCP {
			return
		}
		resp := buildPCPDiscoResponse(pkt)
		if d.opts.PCPRefuses {
			resp[3] = byte(pcpCodeNotAuthorized)
		}
		if d.opts.PCPAnnounceResult != 0 {
			resp[3] = byte(d.opts.PCPAnnounceResult)
		}
		if _, err := d.pxpConn.WriteTo(resp, net.UDPAddrFromAddrPort(src)); err != nil {
			d.inc(&d.counters.numFailedWrites)
		}
	case pcpOpMap:
		if len(pkt) < 60 {
			d.logf("got too short packet for pcp op map: %v", pkt)
			d.inc(&d.counters.invalidPCPMapPkt)
			return
		}
		d.inc(&d.counters.numPCPMapRecv)
		if !d.doPCP || d.dropMapRequest() {
			return
		}
		d.noteMapLifetime(binary.BigEndian.Uint32(pkt[4:8]))
		resp := buildPCPMapResponse(pkt)
		if d.opts.PCPRefuses {
			resp[3] = byte(pcpCodeNotAuthorized)
		}
		d.pxpConn.WriteTo(resp, net.UDPAddrFromAddrPort(src))
	default:
		// unknown op code, ignore it for now.
		d.inc(&d.counters.numPCPOtherRecv)
		return
	}
}

// newTestClient configures a new test client connected to igd for mapping updates.
// A cleanup for the resulting client is added to t.
// currentGeneration returns the client's current mapping generation, for
// tests that call getUPnPPortMapping directly.
func (c *Client) currentGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mappingGeneration
}

func newTestClient(t *testing.T, igd *TestIGD) *Client {
	var c *Client
	c = NewClient(Config{
		Logf: whileTestRunningLogf(t),
		OnChange: func() {
			t.Logf("port map changed; have mapping: %v", c.HaveMapping())
		},
	})
	c.testPxPPort = igd.TestPxPPort()
	c.testUPnPPort = igd.TestUPnPPort()
	c.SetGatewayLookupFunc(testIPAndGateway)
	t.Cleanup(func() { c.Close() })
	return c
}
