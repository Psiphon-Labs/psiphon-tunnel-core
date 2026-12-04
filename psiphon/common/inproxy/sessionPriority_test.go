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

package inproxy

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
)

// testPriorityRoundTripper relays session packets to a ResponderSessions
// and counts the round trips: one for a request in an established session,
// and more when a handshake is required.
type testPriorityRoundTripper struct {
	sessions   *ResponderSessions
	roundTrips int

	// abortAfter, when not 0, fails the round trip after that many packets
	// have been handled, leaving a pending session.
	abortAfter int
}

func (r *testPriorityRoundTripper) RoundTrip(
	_ context.Context,
	_ time.Duration,
	_ time.Duration,
	requestPayload []byte) ([]byte, error) {

	r.roundTrips += 1
	responsePayload, err := r.sessions.HandlePacket(
		requestPayload,
		func(_ ID, request []byte) ([]byte, error) {
			return request, nil
		})
	if err != nil && responsePayload == nil {
		return nil, errors.Trace(err)
	}
	if r.abortAfter != 0 && r.roundTrips >= r.abortAfter {
		return nil, errors.TraceNew("aborted")
	}
	return responsePayload, nil
}

func (r *testPriorityRoundTripper) Close() error {
	return nil
}

// testPriorityInitiator is one initiator with its own key.
type testPriorityInitiator struct {
	t                  *testing.T
	sessions           *ResponderSessions
	responderPublicKey SessionPublicKey
	rootSecret         ObfuscationSecret
	initiatorSessions  *InitiatorSessions
}

// roundTrip sends request and returns the number of transport round trips
// used, or an error.
func (i *testPriorityInitiator) roundTrip(
	request string, abortAfter int) (int, error) {

	roundTripper := &testPriorityRoundTripper{
		sessions: i.sessions, abortAfter: abortAfter}
	response, err := i.initiatorSessions.RoundTrip(
		context.Background(),
		roundTripper,
		i.responderPublicKey,
		i.rootSecret,
		false,
		time.Second,
		0,
		time.Second,
		[]byte(request))
	if err != nil {
		return roundTripper.roundTrips, errors.Trace(err)
	}
	if string(response) != request {
		return roundTripper.roundTrips, errors.TraceNew("unexpected response")
	}
	return roundTripper.roundTrips, nil
}

type testPrioritySessions struct {
	t                  *testing.T
	sessions           *ResponderSessions
	responderPublicKey SessionPublicKey
	rootSecret         ObfuscationSecret
}

const (
	testPriorityHighRequest    = "high"
	testPriorityDefaultRequest = "default"
)

func newTestPrioritySessions(
	t *testing.T,
	classify bool,
	limits *ResponderSessionsLimits) *testPrioritySessions {

	privateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.GetPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rootSecret, err := GenerateRootObfuscationSecret()
	if err != nil {
		t.Fatal(err)
	}
	var classifySession ClassifySession
	if classify {
		classifySession = func(_ ID, firstRequest []byte) SessionPriority {
			if string(firstRequest) == testPriorityHighRequest {
				return SessionPriorityHigh
			}
			return SessionPriorityDefault
		}
	}
	sessions, err := NewPrioritizedResponderSessions(
		privateKey, rootSecret, 0, classifySession, limits)
	if err != nil {
		t.Fatal(err)
	}
	return &testPrioritySessions{
		t:                  t,
		sessions:           sessions,
		responderPublicKey: publicKey,
		rootSecret:         rootSecret,
	}
}

func (s *testPrioritySessions) newInitiator() *testPriorityInitiator {
	privateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		s.t.Fatal(err)
	}
	return &testPriorityInitiator{
		t:                  s.t,
		sessions:           s.sessions,
		responderPublicKey: s.responderPublicKey,
		rootSecret:         s.rootSecret,
		initiatorSessions:  NewInitiatorSessions(privateKey),
	}
}

// checkSizes checks the number of sessions in each cache, and that no
// session is in more than one cache.
func (s *testPrioritySessions) checkSizes(pending, standard, priority int) {
	s.t.Helper()
	s.sessions.mutex.Lock()
	defer s.sessions.mutex.Unlock()
	actual := fmt.Sprintf("%d, %d, %d",
		s.sessions.pendingSessions.EstimatedSize(),
		s.sessions.sessions.EstimatedSize(),
		s.sessions.prioritySessions.EstimatedSize())
	expected := fmt.Sprintf("%d, %d, %d", pending, standard, priority)
	if actual != expected {
		s.t.Fatalf("unexpected cache sizes: %s, expected %s", actual, expected)
	}
	seen := make(map[string]bool)
	for _, cache := range s.sessions.caches() {
		for sessionID, session := range cache.All() {
			if seen[sessionID] {
				s.t.Fatal("session is in more than one cache")
			}
			seen[sessionID] = true
			if session.cache != cache {
				s.t.Fatal("session is not in its assigned cache")
			}
		}
	}
}

func TestResponderSessionsPriority(t *testing.T) {

	const (
		pendingMaxSize  = 10
		maxSize         = 5
		priorityMaxSize = 5
	)

	s := newTestPrioritySessions(t, true, &ResponderSessionsLimits{
		PendingMaxSize:  pendingMaxSize,
		MaxSize:         maxSize,
		PriorityMaxSize: priorityMaxSize,
	})

	// Establish high priority sessions. A new session takes more than one
	// round trip.

	var highInitiators []*testPriorityInitiator
	for range 3 {
		initiator := s.newInitiator()
		roundTrips, err := initiator.roundTrip(testPriorityHighRequest, 0)
		if err != nil || roundTrips < 2 {
			t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
		}
		highInitiators = append(highInitiators, initiator)
	}
	s.checkSizes(0, 0, 3)

	// checkHighSessions checks that each high priority session is still
	// established: a request takes one round trip.
	checkHighSessions := func(request string) {
		t.Helper()
		for _, initiator := range highInitiators {
			roundTrips, err := initiator.roundTrip(request, 0)
			if err != nil || roundTrips != 1 {
				t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
			}
		}
	}

	// Many more default priority sessions than the default cache holds do
	// not evict high priority sessions.

	var defaultInitiators []*testPriorityInitiator
	for range 10 * maxSize {
		initiator := s.newInitiator()
		_, err := initiator.roundTrip(testPriorityDefaultRequest, 0)
		if err != nil {
			t.Fatal(err)
		}
		defaultInitiators = append(defaultInitiators, initiator)
	}
	s.checkSizes(0, maxSize, 3)
	checkHighSessions(testPriorityHighRequest)

	// The most recent default priority sessions are established, and the
	// oldest were evicted.

	last := defaultInitiators[len(defaultInitiators)-1]
	roundTrips, err := last.roundTrip(testPriorityDefaultRequest, 0)
	if err != nil || roundTrips != 1 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}
	roundTrips, err = defaultInitiators[0].roundTrip(testPriorityDefaultRequest, 0)
	if err != nil || roundTrips < 2 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}
	s.checkSizes(0, maxSize, 3)

	// Many more handshakes than the pending cache holds do not evict
	// established sessions of either priority.

	for range 10 * pendingMaxSize {
		initiator := s.newInitiator()
		_, err := initiator.roundTrip(testPriorityDefaultRequest, 1)
		if err == nil {
			t.Fatal("unexpected round trip success")
		}
	}
	s.checkSizes(pendingMaxSize, maxSize, 3)
	checkHighSessions(testPriorityHighRequest)
	roundTrips, err = last.roundTrip(testPriorityDefaultRequest, 0)
	if err != nil || roundTrips != 1 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}

	// The priority is set by the first request. Later requests that would
	// be classified differently are handled, and do not move the session.

	checkHighSessions(testPriorityDefaultRequest)
	roundTrips, err = last.roundTrip(testPriorityHighRequest, 0)
	if err != nil || roundTrips != 1 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}
	s.checkSizes(pendingMaxSize, maxSize, 3)

	// More high priority sessions than the high priority cache holds evict
	// only high priority sessions.

	for range 2 * priorityMaxSize {
		_, err := s.newInitiator().roundTrip(testPriorityHighRequest, 0)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Each new session was first added to the full pending cache, which
	// evicted one abandoned handshake.
	s.checkSizes(pendingMaxSize-1, maxSize, priorityMaxSize)
	roundTrips, err = last.roundTrip(testPriorityDefaultRequest, 0)
	if err != nil || roundTrips != 1 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}
}

func TestResponderSessionsNoClassifier(t *testing.T) {

	// Without a ClassifySession callback, all established sessions have
	// default priority, and are still separate from pending sessions.

	s := newTestPrioritySessions(t, false, &ResponderSessionsLimits{
		PendingMaxSize: 4,
		MaxSize:        4,
	})
	initiator := s.newInitiator()
	_, err := initiator.roundTrip(testPriorityHighRequest, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		_, err := s.newInitiator().roundTrip(testPriorityHighRequest, 1)
		if err == nil {
			t.Fatal("unexpected round trip success")
		}
	}
	s.checkSizes(4, 1, 0)
	roundTrips, err := initiator.roundTrip(testPriorityHighRequest, 0)
	if err != nil || roundTrips != 1 {
		t.Fatalf("unexpected round trip: %d, %v", roundTrips, err)
	}
}

func TestResponderSessionsConcurrentPromotion(t *testing.T) {

	// Sessions are established and used concurrently. A packet that did
	// not find its session while the session was moved between caches
	// would fail its round trip.

	const (
		initiators = 64
		requests   = 20
	)

	s := newTestPrioritySessions(t, true, nil)

	var wait sync.WaitGroup
	for i := range initiators {
		initiator := s.newInitiator()
		request := testPriorityDefaultRequest
		if i%2 == 0 {
			request = testPriorityHighRequest
		}
		wait.Go(func() {

			// The first request establishes the session, and the rest
			// share it, concurrently.
			_, err := initiator.roundTrip(request, 0)
			if err != nil {
				t.Error(err)
				return
			}
			var requestsWait sync.WaitGroup
			for range requests {
				requestsWait.Go(func() {
					roundTrips, err := initiator.roundTrip(request, 0)
					if err != nil || roundTrips != 1 {
						t.Errorf("unexpected round trip: %d, %v",
							roundTrips, err)
					}
				})
			}
			requestsWait.Wait()
		})
	}
	wait.Wait()

	s.checkSizes(0, initiators/2, initiators/2)
}

func TestBrokerClassifySession(t *testing.T) {

	// classifySession uses only knownServerInitiatorIDs, so a full Broker
	// is not required.
	b := &Broker{}

	knownServerID, err := MakeID()
	if err != nil {
		t.Fatal(err)
	}
	unknownServerID, err := MakeID()
	if err != nil {
		t.Fatal(err)
	}
	b.knownServerInitiatorIDs.Store(knownServerID, "server")

	testCases := []struct {
		description string
		recordType  int
		initiatorID ID
		expected    SessionPriority
	}{
		{"proxy announce", recordTypeAPIProxyAnnounceRequest,
			unknownServerID, SessionPriorityHigh},
		{"proxy answer", recordTypeAPIProxyAnswerRequest,
			unknownServerID, SessionPriorityHigh},
		{"known server", recordTypeAPIServerProxyQualityRequest,
			knownServerID, SessionPriorityHigh},
		{"unknown server", recordTypeAPIServerProxyQualityRequest,
			unknownServerID, SessionPriorityDefault},
		{"client offer", recordTypeAPIClientOfferRequest,
			unknownServerID, SessionPriorityDefault},
		{"client offer from known server ID", recordTypeAPIClientOfferRequest,
			knownServerID, SessionPriorityDefault},
		{"client relayed packet", recordTypeAPIClientRelayedPacketRequest,
			unknownServerID, SessionPriorityDefault},
		{"client DSL", recordTypeAPIClientDSLRequest,
			unknownServerID, SessionPriorityDefault},
	}
	for _, testCase := range testCases {
		request, err := marshalRecord(struct{}{}, testCase.recordType)
		if err != nil {
			t.Fatal(err)
		}
		priority := b.classifySession(testCase.initiatorID, request)
		if priority != testCase.expected {
			t.Errorf("%s: unexpected priority", testCase.description)
		}
	}

	if b.classifySession(knownServerID, []byte{}) != SessionPriorityDefault ||
		b.classifySession(knownServerID, nil) != SessionPriorityDefault {
		t.Error("unexpected priority for invalid request")
	}
}
