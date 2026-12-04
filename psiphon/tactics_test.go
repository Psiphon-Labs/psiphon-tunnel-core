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

package psiphon

import (
	"context"
	"encoding/json"
	"io/ioutil"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/tactics"
	utls "github.com/Psiphon-Labs/utls"
)

func TestStandAloneGetTactics(t *testing.T) {

	testDataDirName, err := ioutil.TempDir("", "psiphon-tactics-test")
	if err != nil {
		t.Fatalf("TempDir failed: %s\n", err)
	}
	defer os.RemoveAll(testDataDirName)

	configJSON, err := ioutil.ReadFile("controller_test.config")
	if err != nil {
		// Skip, don't fail, if config file is not present
		t.Skipf("error loading configuration file: %s", err)
	}

	var modifyConfig map[string]interface{}
	err = json.Unmarshal(configJSON, &modifyConfig)
	if err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	modifyConfig["DataRootDirectory"] = testDataDirName

	configJSON, _ = json.Marshal(modifyConfig)

	config, err := LoadConfig(configJSON)
	if err != nil {
		t.Fatalf("error processing configuration file: %s", err)
	}

	if config.ClientPlatform == "" {
		config.ClientPlatform = testClientPlatform
	}

	err = config.Commit(false)
	if err != nil {
		t.Fatalf("error committing configuration file: %s", err)
	}

	resolver := NewResolver(config, config.deviceBinder())
	defer resolver.Stop()
	config.SetResolver(resolver)

	gotTactics := int32(0)

	err = SetNoticeWriter(NewNoticeReceiver(
		func(notice []byte) {
			noticeType, _, err := GetNotice(notice)
			if err != nil {
				return
			}
			switch noticeType {
			case "RequestedTactics":
				atomic.StoreInt32(&gotTactics, 1)
			}
		}))
	if err != nil {
		t.Fatalf("error setting notice writer: %s", err)
	}
	defer ResetNoticeWriter()

	err = OpenDataStore(config)
	if err != nil {
		t.Fatalf("error committing initializing datastore: %s", err)
	}

	untunneledDialConfig := &DialConfig{
		ResolveIP: func(ctx context.Context, hostname string) ([]net.IP, error) {
			IPs, err := UntunneledResolveIP(
				ctx, config, resolver, hostname, "")
			if err != nil {
				return nil, errors.Trace(err)
			}
			return IPs, nil
		},
		UpstreamProxyURL: config.UpstreamProxyURL,
	}

	tlsCache := utls.NewLRUClientSessionCache(0)

	const retryCount = 3
	for attempt := 0; attempt < retryCount; attempt++ {
		fetchCtx, cancelFunc := context.WithTimeout(context.Background(), 30*time.Second)
		err = FetchCommonRemoteServerList(fetchCtx, config, attempt, nil, untunneledDialConfig, tlsCache)
		cancelFunc()
		if err == nil || attempt == retryCount-1 {
			break
		}
		t.Logf("retrying remote server list fetch: %s", err)
	}
	if err != nil {
		t.Fatalf("error fetching remote server list: %s", err)
	}

	// Close the datastore to exercise the OpenDatastore/CloseDatastore
	// operations in GetTactics.
	CloseDataStore()

	tacticsCtx, cancelFunc := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelFunc()

	GetTactics(tacticsCtx, config, true)

	if atomic.LoadInt32(&gotTactics) != 1 {
		t.Fatalf("failed to get tactics")
	}
}

// testChangingNetworkState reports no network connectivity and the network
// ID "UNKNOWN" until HasNetworkConnectivity has been called once, and then
// network connectivity and networkID. The first HasNetworkConnectivity call
// is made when GetTactics, after its initial stored tactics check, waits for
// network connectivity.
type testChangingNetworkState struct {
	networkID    string
	networkUp    atomic.Bool
	unknownCount atomic.Int32
}

func (s *testChangingNetworkState) GetNetworkID() string {
	if !s.networkUp.Load() {
		s.unknownCount.Add(1)
		return "UNKNOWN"
	}
	return s.networkID
}

func (s *testChangingNetworkState) HasNetworkConnectivity() int {
	if !s.networkUp.Swap(true) {
		return 0
	}
	return 1
}

// TestGetTacticsNetworkIDChange checks that GetTactics uses stored tactics
// for the current network ID when the network ID changes after the initial
// stored tactics check.
func TestGetTacticsNetworkIDChange(t *testing.T) {

	testDataDirName, err := ioutil.TempDir("", "psiphon-tactics-test")
	if err != nil {
		t.Fatalf("TempDir failed: %s\n", err)
	}
	defer os.RemoveAll(testDataDirName)

	networkState := &testChangingNetworkState{networkID: "WIFI-test"}

	// The network ID cache is left enabled, with a TTL longer than the test
	// run, so that a cached "UNKNOWN" network ID would still be returned
	// after the network ID changes.
	networkIDCacheTTLMilliseconds := 60000

	config := &Config{
		PropagationChannelId:          "0",
		SponsorId:                     "0",
		DataRootDirectory:             testDataDirName,
		NetworkIDGetter:               networkState,
		NetworkConnectivityChecker:    networkState,
		NetworkIDCacheTTLMilliseconds: &networkIDCacheTTLMilliseconds,
	}

	err = config.Commit(false)
	if err != nil {
		t.Fatalf("error committing configuration file: %s", err)
	}

	// Store unexpired tactics for the network ID that is reported after the
	// network ID change. There are no stored tactics for "UNKNOWN" and no
	// server entries, so no tactics request can succeed.

	storedTag := "stored-tactics-tag"

	record, err := json.Marshal(&tactics.Record{
		Tag:    storedTag,
		Expiry: time.Now().UTC().Add(1 * time.Hour),
		Tactics: tactics.Tactics{
			TTL:         "1h",
			Probability: 1.0,
			Parameters: map[string]interface{}{
				"NetworkLatencyMultiplier": 2.0,
			},
		},
	})
	if err != nil {
		t.Fatalf("json.Marshal failed: %s", err)
	}

	err = GetTacticsStorer(config).SetTacticsRecord(networkState.networkID, record)
	if err != nil {
		t.Fatalf("SetTacticsRecord failed: %s", err)
	}

	networkState.unknownCount.Store(0)

	tacticsCtx, cancelFunc := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelFunc()

	fetched := GetTactics(tacticsCtx, config, true)

	if fetched {
		t.Fatalf("unexpected tactics fetch")
	}

	if networkState.unknownCount.Load() == 0 {
		t.Fatalf("initial stored tactics check did not use the unknown network ID")
	}

	tag := config.GetParameters().Get().Tag()
	if tag != storedTag {
		t.Fatalf("unexpected tactics tag: %q", tag)
	}
}
