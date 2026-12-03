/*
 * Copyright (c) 2025, Psiphon Inc.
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
	"fmt"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/internal/testutils"
)

func TestProxyQualityState(t *testing.T) {
	err := runTestProxyQualityState()
	if err != nil {
		t.Error(errors.Trace(err).Error())
	}
}

func TestProxyQualityReporter(t *testing.T) {
	err := runTestProxyQualityReporter()
	if err != nil {
		t.Error(errors.Trace(err).Error())
	}
}

func TestProxyQualityMatchPreservesDeadline(t *testing.T) {
	q := NewProxyQuality()
	proxyID, err := MakeID()
	if err != nil {
		t.Fatal(err)
	}
	proxyASN := "65537"
	proxyKey := MakeProxyQualityKey(proxyID, proxyASN)
	q.AddQuality(proxyKey, ProxyQualityASNCounts{"65538": 1})
	q.Matched(proxyID, proxyASN)
	original := testPendingFailedMatchDeadline(t, q, proxyKey)
	if original == 0 {
		t.Fatal("missing pending match deadline")
	}
	q.SetParameters(time.Hour, time.Hour, 1)
	q.Matched(proxyID, proxyASN)
	if testPendingFailedMatchDeadline(t, q, proxyKey) != original {
		t.Fatal("matching again changed the pending deadline")
	}
	q.AddQuality(proxyKey, ProxyQualityASNCounts{"65538": 1})
	if testPendingFailedMatchDeadline(t, q, proxyKey) != 0 {
		t.Fatal("quality did not cancel the pending failure")
	}
}

// testPendingFailedMatchDeadline returns the pending failed match deadline
// for the proxy, which must have a quality entry.
func testPendingFailedMatchDeadline(
	t *testing.T, q *ProxyQualityState, proxyKey ProxyQualityKey) int64 {

	t.Helper()
	q.mutex.Lock()
	defer q.mutex.Unlock()
	entry, ok := q.entries.Get(string(proxyKey[:]))
	if !ok {
		t.Fatal("missing quality entry")
	}
	return entry.pendingFailedMatchDeadline
}

func TestProxyQualityFrequentMatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		// A proxy with quality stops producing quality tunnels, and is
		// matched again soon after each failed match deadline passes, with
		// no other calls in between. Each match is counted as failed, and
		// quality is removed once the threshold is reached.

		const failedMatchThreshold = 10
		pendingFailedMatchDeadline := 5 * time.Minute

		q := NewProxyQuality()
		q.SetParameters(
			24*time.Hour, pendingFailedMatchDeadline, failedMatchThreshold)

		proxyID, err := MakeID()
		if err != nil {
			t.Fatal(err)
		}
		proxyASN := "65537"
		proxyKey := MakeProxyQualityKey(proxyID, proxyASN)
		q.AddQuality(proxyKey, ProxyQualityASNCounts{"65538": 1})

		for i := range failedMatchThreshold {
			if !q.HasQuality(proxyID, proxyASN, "") {
				t.Fatalf("quality removed after %d failed matches", i)
			}
			q.Matched(proxyID, proxyASN)

			// More matches before the deadline are not counted separately.
			time.Sleep(pendingFailedMatchDeadline / 2)
			q.Matched(proxyID, proxyASN)
			time.Sleep(pendingFailedMatchDeadline/2 + time.Second)
		}

		// The last deadline is counted by the next call for the proxy.
		q.Matched(proxyID, proxyASN)
		if q.HasQuality(proxyID, proxyASN, "") {
			t.Fatal("quality not removed at failed match threshold")
		}
	})
}

func TestProxyQualityPendingFailedMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		const failedMatchThreshold = 2
		pendingFailedMatchDeadline := 5 * time.Minute

		q := NewProxyQuality()
		q.SetParameters(
			24*time.Hour, pendingFailedMatchDeadline, failedMatchThreshold)

		proxyID, err := MakeID()
		if err != nil {
			t.Fatal(err)
		}
		proxyASN := "65537"
		clientASN1 := "65538"
		clientASN2 := "65539"
		proxyKey := MakeProxyQualityKey(proxyID, proxyASN)

		failedMatchCount := func() int {
			t.Helper()
			q.mutex.Lock()
			defer q.mutex.Unlock()
			entry, ok := q.entries.Get(string(proxyKey[:]))
			if !ok {
				t.Fatal("missing quality entry")
			}
			return entry.failedMatchCount
		}

		// Matched for a proxy with no quality entry does nothing.

		q.Matched(proxyID, proxyASN)
		if q.HasQuality(proxyID, proxyASN, "") {
			t.Fatal("unexpected quality")
		}

		// A deadline that has not passed is not counted.

		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN1: 1})
		q.Matched(proxyID, proxyASN)
		time.Sleep(pendingFailedMatchDeadline - time.Second)
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 0 {
			t.Fatal("failed match counted before deadline")
		}

		// A deadline that has passed is counted once, by HasQuality.

		time.Sleep(2 * time.Second)
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 1 {
			t.Fatal("failed match not counted after deadline")
		}
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 1 {
			t.Fatal("failed match counted twice")
		}

		// AddQuality before the deadline resets the count and clears the
		// pending failed match.

		q.Matched(proxyID, proxyASN)
		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN1: 1})
		time.Sleep(2 * pendingFailedMatchDeadline)
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 0 {
			t.Fatal("quality did not cancel the pending failed match")
		}

		// AddQuality after a deadline that reaches the threshold starts a
		// new quality entry, without the earlier client ASN counts.

		for range failedMatchThreshold - 1 {
			q.Matched(proxyID, proxyASN)
			time.Sleep(pendingFailedMatchDeadline + time.Second)
		}
		q.Matched(proxyID, proxyASN)
		if failedMatchCount() != failedMatchThreshold-1 {
			t.Fatal("unexpected failed match count")
		}
		time.Sleep(pendingFailedMatchDeadline + time.Second)
		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN2: 1})
		if !q.HasQuality(proxyID, proxyASN, clientASN2) ||
			q.HasQuality(proxyID, proxyASN, clientASN1) ||
			failedMatchCount() != 0 {
			t.Fatal("unexpected quality after threshold and new quality")
		}

		// With a zero deadline, matches are not counted as failed. A
		// pending failed match started before the deadline was set to zero
		// is still counted.

		q.Matched(proxyID, proxyASN)
		q.SetParameters(24*time.Hour, 0, failedMatchThreshold)
		time.Sleep(pendingFailedMatchDeadline + time.Second)
		for range 10 * failedMatchThreshold {
			q.Matched(proxyID, proxyASN)
			time.Sleep(time.Hour)
			if !q.HasQuality(proxyID, proxyASN, "") {
				t.Fatal("failed match counted with zero deadline")
			}
		}
		if failedMatchCount() != 1 ||
			testPendingFailedMatchDeadline(t, q, proxyKey) != 0 {
			t.Fatal("unexpected state with zero deadline")
		}

		// Counting starts again once the deadline is set.

		q.SetParameters(
			24*time.Hour, pendingFailedMatchDeadline, failedMatchThreshold)
		q.Matched(proxyID, proxyASN)
		time.Sleep(pendingFailedMatchDeadline + time.Second)
		if q.HasQuality(proxyID, proxyASN, "") {
			t.Fatal("failed match not counted after deadline was set")
		}
		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN1: 1})

		// A very large deadline does not overflow, and is not counted.

		q.SetParameters(
			24*time.Hour, time.Duration(math.MaxInt64), failedMatchThreshold)
		q.Matched(proxyID, proxyASN)
		time.Sleep(time.Hour)
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 0 {
			t.Fatal("failed match counted with very large deadline")
		}
		q.SetParameters(
			24*time.Hour, pendingFailedMatchDeadline, failedMatchThreshold)
		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN1: 1})

		// Flush clears pending failed matches along with quality.

		q.Matched(proxyID, proxyASN)
		q.Flush()
		q.AddQuality(proxyKey, ProxyQualityASNCounts{clientASN1: 1})
		time.Sleep(2 * pendingFailedMatchDeadline)
		if !q.HasQuality(proxyID, proxyASN, "") || failedMatchCount() != 0 {
			t.Fatal("pending failed match not cleared by Flush")
		}
	})
}

func runTestProxyQualityState() error {

	qualityTTL := 100 * time.Millisecond
	pendingFailedMatchDeadline := 100 * time.Millisecond
	failedMatchThreshold := 3

	q := NewProxyQuality()

	q.SetParameters(
		qualityTTL, pendingFailedMatchDeadline, failedMatchThreshold)

	testProxyASN := "65537"
	testClientASN1 := "65538"
	testClientASN2 := "65539"
	testClientASN3 := "65540"

	proxyID, err := MakeID()
	if err != nil {
		return errors.Trace(err)
	}

	proxyKey := MakeProxyQualityKey(proxyID, testProxyASN)

	q.AddQuality(proxyKey, ProxyQualityASNCounts{testClientASN1: 1, testClientASN2: 2})

	// Test: HasQuality for any client ASN

	if !q.HasQuality(proxyID, testProxyASN, "") {
		return errors.TraceNew("unexpected HasQuality")
	}

	// Test: HasQuality for specific client ASN

	if !q.HasQuality(proxyID, testProxyASN, testClientASN1) {
		return errors.TraceNew("unexpected HasQuality")
	}

	if q.HasQuality(proxyID, testProxyASN, testClientASN3) {
		return errors.TraceNew("unexpected HasQuality")
	}

	// Test: TTL expires

	time.Sleep(qualityTTL + 1*time.Millisecond)

	if q.HasQuality(proxyID, testProxyASN, "") {
		return errors.TraceNew("unexpected HasQuality")
	}

	// Test: flush

	qualityTTL = proxyQualityTTL

	q.SetParameters(
		qualityTTL, pendingFailedMatchDeadline, failedMatchThreshold)

	q.AddQuality(proxyKey, ProxyQualityASNCounts{testClientASN1: 1, testClientASN2: 2})

	q.Flush()

	if q.HasQuality(proxyID, testProxyASN, "") {
		return errors.TraceNew("unexpected HasQuality")
	}

	// Test: quality removed once failed match threshold reached

	q.AddQuality(proxyKey, ProxyQualityASNCounts{testClientASN1: 1, testClientASN2: 2})

	for i := 0; i < failedMatchThreshold; i++ {

		q.Matched(proxyID, testProxyASN)

		time.Sleep(pendingFailedMatchDeadline + 1*time.Millisecond)

		expectQuality := i < failedMatchThreshold-1

		if q.HasQuality(proxyID, testProxyASN, "") != expectQuality {
			return errors.TraceNew("unexpected HasQuality")
		}
	}

	return nil
}

func runTestProxyQualityReporter() error {

	// This unit test exercises the report queue state, but not the report
	// requests. ProxyQualityReporter.requestScheduler/sendToBrokers are
	// exercised in TestInproxy.

	r, err := NewProxyQualityReporter(
		testutils.NewTestLogger(),
		nil,
		SessionPrivateKey{},
		nil,
		nil,
		nil,
		nil)
	if err != nil {
		return errors.Trace(err)
	}

	maxEntries := 10
	expectedRequestCount := 2

	r.SetRequestParameters(maxEntries, 0, 0, 0)

	var proxyKeys []ProxyQualityKey
	testProxyASN := "65537"

	for i := 0; i < 20; i++ {
		proxyID, err := MakeID()
		if err != nil {
			return errors.Trace(err)
		}
		proxyKey := MakeProxyQualityKey(proxyID, testProxyASN)
		for j := 0; j < 10; j++ {
			testClientASN := fmt.Sprintf("%d", 65538+j)
			for k := 0; k <= i; k++ {
				r.ReportQuality(
					proxyID, testProxyASN, testClientASN)
			}
		}
		proxyKeys = append(proxyKeys, proxyKey)
	}

	if r.reportQueue.Len() != len(proxyKeys) {
		return errors.TraceNew("unexpected queue size")

	}

	for count := 0; count < expectedRequestCount; count++ {

		requestCounts := r.prepareNextRequest()

		if len(requestCounts) == 0 {
			return errors.TraceNew("unexpected requestCounts")
		}

		for i := count * 10; i < count*10+10; i++ {
			counts, ok := requestCounts[proxyKeys[i]]
			if !ok {
				return errors.TraceNew("missing proxyID")
			}
			for j := 0; j < 10; j++ {
				testClientASN := fmt.Sprintf("%d", 65538+j)
				count, ok := counts[testClientASN]
				if !ok {
					return errors.TraceNew("missing client ASN")
				}
				if count != i+1 {
					return errors.Tracef("unexpected count")
				}
			}
		}

	}

	if len(r.prepareNextRequest()) != 0 {
		return errors.TraceNew("unexpected prepareNextRequest")
	}

	return nil
}
