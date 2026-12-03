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
	std_errors "errors"
	"strings"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/tun"
)

func TestPacketTunnelServerError(t *testing.T) {

	hint := "set PacketTunnelDisableHostSubnetDiscovery to start without discovery"

	discoveryErr := errors.Tracef(
		"10.0.0.0/8 is also routed through another interface: %w",
		tun.ErrHostSubnetDiscovery)
	err := packetTunnelServerError(discoveryErr)
	if !strings.Contains(err.Error(), hint) ||
		!std_errors.Is(err, tun.ErrHostSubnetDiscovery) {
		t.Errorf("discovery error: got %v, want it wrapped with the hint", err)
	}

	otherErr := errors.TraceNew("open tun device failed")
	err = packetTunnelServerError(otherErr)
	if strings.Contains(err.Error(), hint) || !std_errors.Is(err, otherErr) {
		t.Errorf("other error: got %v, want it without the hint", err)
	}
}
