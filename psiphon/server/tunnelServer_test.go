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
	"net"
	"testing"
)

func TestPortForwardBogons(t *testing.T) {

	// isPortForwardPermitted rejects bogons and the server's IP address
	// before its other checks. The sshClient has only the state that
	// isPortForwardPermitted uses for a permitted TCP port forward: an
	// empty blocklist, a completed handshake, and traffic rules that allow
	// all TCP ports. The server IP address is not a bogon, so that it is
	// rejected by the server IP address check; it is not dialed. The last
	// address is neither, and is permitted.

	client := &sshClient{
		sshServer: &sshServer{
			support: &SupportServices{
				Config:    &Config{ServerIPAddress: "1.1.1.1"},
				Blocklist: &Blocklist{},
			},
		},
		handshakeState: handshakeState{completed: true},
	}

	for _, testCase := range []struct {
		IP        string
		permitted bool
	}{
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"10.0.0.1", false},
		{"::ffff:127.0.0.1", false},
		{"1.1.1.1", false},
		{"64:ff9b::7f00:1", false},
		{"64:ff9b::a9fe:a9fe", false},
		{"64:ff9b:1::808:808", false},
		{"::127.0.0.1", false},
		{"8.8.8.8", true},
	} {
		permitted := client.isPortForwardPermitted(
			portForwardTypeTCP, net.ParseIP(testCase.IP), 443)
		if permitted != testCase.permitted {
			t.Errorf("unexpected result for port forward to %s", testCase.IP)
		}
	}
}
