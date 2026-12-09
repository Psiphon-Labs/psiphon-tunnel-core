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
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/flynn/noise"
	"golang.zx2c4.com/wireguard/replay"
)

func TestSessions(t *testing.T) {
	err := runTestSessions()
	if err != nil {
		t.Error(errors.Trace(err).Error())
	}
}

func runTestSessions() error {

	// Test: basic round trip succeeds

	responderPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}

	responderPublicKey, err := responderPrivateKey.GetPublicKey()
	if err != nil {
		return errors.Trace(err)
	}

	responderRootObfuscationSecret, err := GenerateRootObfuscationSecret()
	if err != nil {
		return errors.Trace(err)
	}

	responderSessions, err := NewResponderSessions(
		responderPrivateKey, responderRootObfuscationSecret, 0)
	if err != nil {
		return errors.Trace(err)
	}

	initiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}

	initiatorPublicKey, err := initiatorPrivateKey.GetPublicKey()
	if err != nil {
		return errors.Trace(err)
	}

	initiatorSessions := NewInitiatorSessions(initiatorPrivateKey)

	waitToShareSession := true

	sessionHandshakeTimeout := 100 * time.Millisecond
	requestDelay := 1 * time.Microsecond
	requestTimeout := 200 * time.Millisecond

	roundTripper := newTestSessionRoundTripper(
		responderSessions,
		&initiatorPublicKey,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout)

	roundTripper.checkSessionExpiration = true

	request := roundTripper.MakeRequest()

	response, err := initiatorSessions.RoundTrip(
		context.Background(),
		roundTripper,
		responderPublicKey,
		responderRootObfuscationSecret,
		waitToShareSession,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout,
		request)
	if err != nil {
		return errors.Trace(err)
	}

	if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
		return errors.TraceNew("unexpected response")
	}

	// Test: session expires; new one negotiated
	//
	// sessionStateResponder_XK_recv_e_es_send_e_ee case, when Nonce = 0

	responderSessions.sessions.Flush()

	request = roundTripper.MakeRequest()

	response, err = initiatorSessions.RoundTrip(
		context.Background(),
		roundTripper,
		responderPublicKey,
		responderRootObfuscationSecret,
		waitToShareSession,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout,
		request)
	if err != nil {
		return errors.Trace(err)
	}

	if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
		return errors.TraceNew("unexpected response")
	}

	// Test: session expires; new one negotiated
	//
	// "unexpected nonce" case, when Nonce > 0

	for i := 0; i < 10; i++ {
		_, err = initiatorSessions.RoundTrip(
			context.Background(),
			roundTripper,
			responderPublicKey,
			responderRootObfuscationSecret,
			waitToShareSession,
			sessionHandshakeTimeout,
			requestDelay,
			requestTimeout,
			roundTripper.MakeRequest())
		if err != nil {
			return errors.Trace(err)
		}
	}

	responderSessions.sessions.Flush()

	request = roundTripper.MakeRequest()

	response, err = initiatorSessions.RoundTrip(
		context.Background(),
		roundTripper,
		responderPublicKey,
		responderRootObfuscationSecret,
		waitToShareSession,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout,
		request)
	if err != nil {
		return errors.Trace(err)
	}

	if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
		return errors.TraceNew("unexpected response")
	}

	// Test: RoundTrips with waitToShareSession are interrupted when session
	// fails

	responderSessions.sessions.Flush()

	initiatorSessions = NewInitiatorSessions(initiatorPrivateKey)

	failingRoundTripper := newTestSessionRoundTripper(
		nil,
		&initiatorPublicKey,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout)

	roundTripCount := 100

	results := make(chan error, roundTripCount)

	for i := 0; i < roundTripCount; i++ {
		go func() {
			time.Sleep(prng.DefaultPRNG().Period(0, 10*time.Millisecond))
			waitToShareSession := true
			_, err := initiatorSessions.RoundTrip(
				context.Background(),
				failingRoundTripper,
				responderPublicKey,
				responderRootObfuscationSecret,
				waitToShareSession,
				sessionHandshakeTimeout,
				requestDelay,
				requestTimeout,
				roundTripper.MakeRequest())
			results <- err
		}()
	}

	waitToShareSessionFailed := false
	for i := 0; i < roundTripCount; i++ {
		err := <-results
		if err == nil {
			return errors.TraceNew("unexpected success")
		}
		if strings.HasSuffix(err.Error(), "waitToShareSession failed") {
			waitToShareSessionFailed = true
		}
	}
	if !waitToShareSessionFailed {
		return errors.TraceNew("missing waitToShareSession failed error")
	}

	// Test: expected known initiator public key

	initiatorSessions = NewInitiatorSessions(initiatorPrivateKey)

	responderSessions, err = NewResponderSessionsForKnownInitiators(
		responderPrivateKey,
		responderRootObfuscationSecret,
		[]SessionPublicKey{initiatorPublicKey}, 0)
	if err != nil {
		return errors.Trace(err)
	}

	roundTripper = newTestSessionRoundTripper(
		responderSessions,
		&initiatorPublicKey,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout)

	roundTripper.checkSessionExpiration = true

	// Reject forged packets without disrupting the next legitimate request.
	for i := 0; i < 2; i++ {
		request = roundTripper.MakeRequest()

		response, err = initiatorSessions.RoundTrip(
			context.Background(),
			roundTripper,
			responderPublicKey,
			responderRootObfuscationSecret,
			waitToShareSession,
			sessionHandshakeTimeout,
			requestDelay,
			requestTimeout,
			request)
		if err != nil {
			return errors.Trace(err)
		}

		if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
			return errors.TraceNew("unexpected response")
		}

		for sessionID, cachedSession := range responderSessions.sessions.All() {
			packet, err := wrapSessionPacket(
				responderSessions.receiveObfuscationSecret, true,
				&SessionPacket{SessionID: cachedSession.sessionID, Payload: []byte{0}})
			if err != nil {
				return errors.Trace(err)
			}
			_, err = responderSessions.HandlePacket(packet, nil)
			if err == nil {
				return errors.TraceNew("unexpected forged packet success")
			}

			entry, ok := responderSessions.sessions.Get(sessionID)
			if !ok || entry != cachedSession {
				return errors.TraceNew("forged packet removed established session")
			}
		}
	}

	// Test: expected known initiator public key using SetKnownInitiatorPublicKeys

	initiatorSessions = NewInitiatorSessions(initiatorPrivateKey)

	responderSessions, err = NewResponderSessionsForKnownInitiators(
		responderPrivateKey,
		responderRootObfuscationSecret,
		[]SessionPublicKey{}, 0)
	if err != nil {
		return errors.Trace(err)
	}

	responderSessions.SetKnownInitiatorPublicKeys([]SessionPublicKey{initiatorPublicKey})

	roundTripper = newTestSessionRoundTripper(
		responderSessions,
		&initiatorPublicKey,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout)

	request = roundTripper.MakeRequest()

	response, err = initiatorSessions.RoundTrip(
		context.Background(),
		roundTripper,
		responderPublicKey,
		responderRootObfuscationSecret,
		waitToShareSession,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout,
		request)
	if err != nil {
		return errors.Trace(err)
	}

	if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
		return errors.TraceNew("unexpected response")
	}

	// The existing session should not be dropped as the original key remains valid.
	responderSessions.SetKnownInitiatorPublicKeys([]SessionPublicKey{initiatorPublicKey})

	if responderSessions.sessions.EstimatedSize() != 1 {
		return errors.TraceNew("unexpected session cache state")
	}

	otherKnownInitiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}
	otherKnownInitiatorPublicKey, err := otherKnownInitiatorPrivateKey.GetPublicKey()
	if err != nil {
		return errors.Trace(err)
	}

	// The existing session should be dropped as the original key is not longer valid.
	responderSessions.SetKnownInitiatorPublicKeys([]SessionPublicKey{otherKnownInitiatorPublicKey})

	if responderSessions.sessions.EstimatedSize() != 0 {
		return errors.TraceNew("unexpected session cache state")
	}

	// Test: wrong known initiator public key

	unknownInitiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}

	unknownInitiatorSessions := NewInitiatorSessions(unknownInitiatorPrivateKey)

	ctx, cancelFunc := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancelFunc()

	request = roundTripper.MakeRequest()

	_, err = unknownInitiatorSessions.RoundTrip(
		ctx,
		roundTripper,
		responderPublicKey,
		responderRootObfuscationSecret,
		waitToShareSession,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout,
		request)
	if err == nil || !strings.HasSuffix(err.Error(), "unexpected initiator public key") {
		return errors.Tracef("unexpected result: %v", err)
	}

	// Test: many concurrent sessions

	responderSessions, err = NewResponderSessions(
		responderPrivateKey, responderRootObfuscationSecret, 0)
	if err != nil {
		return errors.Trace(err)
	}

	roundTripper = newTestSessionRoundTripper(
		responderSessions,
		nil,
		sessionHandshakeTimeout,
		requestDelay,
		requestTimeout)

	clientCount := 10000
	requestCount := 100
	concurrentRequestCount := 5

	if common.IsRaceDetectorEnabled {
		// Workaround for very high memory usage and OOM that occurs only with
		// the race detector enabled.
		clientCount = 100
	}

	resultChan := make(chan error, clientCount)

	for i := 0; i < clientCount; i++ {

		// Run clients concurrently

		go func() {

			initiatorPrivateKey, err := GenerateSessionPrivateKey()
			if err != nil {
				resultChan <- errors.Trace(err)
				return
			}

			initiatorSessions := NewInitiatorSessions(initiatorPrivateKey)

			for i := 0; i < requestCount; i += concurrentRequestCount {

				requestResultChan := make(chan error, concurrentRequestCount)

				for j := 0; j < concurrentRequestCount; j++ {

					// Run some of each client's requests concurrently, to
					// exercise waitToShareSession

					go func(waitToShareSession bool) {

						request := roundTripper.MakeRequest()

						response, err := initiatorSessions.RoundTrip(
							context.Background(),
							roundTripper,
							responderPublicKey,
							responderRootObfuscationSecret,
							waitToShareSession,
							sessionHandshakeTimeout,
							requestDelay,
							requestTimeout,
							request)
						if err != nil {
							requestResultChan <- errors.Trace(err)
							return
						}

						if !bytes.Equal(response, roundTripper.ExpectedResponse(request)) {
							requestResultChan <- errors.TraceNew("unexpected response")
							return
						}

						requestResultChan <- nil
					}(i%2 == 0)
				}

				for i := 0; i < concurrentRequestCount; i++ {
					err = <-requestResultChan
					if err != nil {
						resultChan <- errors.Trace(err)
						return
					}
				}
			}

			resultChan <- nil
		}()
	}

	for i := 0; i < clientCount; i++ {
		err = <-resultChan
		if err != nil {
			return errors.Trace(err)
		}
	}

	return nil
}

type testSessionRoundTripper struct {
	sessions                        *ResponderSessions
	expectedPeerPublicKey           *SessionPublicKey
	expectedSessionHandshakeTimeout time.Duration
	expectedRequestDelay            time.Duration
	expectedRequestTimeout          time.Duration
	checkSessionExpiration          bool
}

func newTestSessionRoundTripper(
	sessions *ResponderSessions,
	expectedPeerPublicKey *SessionPublicKey,
	expectedSessionHandshakeTimeout time.Duration,
	expectedRequestDelay time.Duration,
	expectedRequestTimeout time.Duration) *testSessionRoundTripper {

	return &testSessionRoundTripper{
		sessions:                        sessions,
		expectedPeerPublicKey:           expectedPeerPublicKey,
		expectedSessionHandshakeTimeout: expectedSessionHandshakeTimeout,
		expectedRequestDelay:            expectedRequestDelay,
		expectedRequestTimeout:          expectedRequestTimeout,
	}
}

func (t *testSessionRoundTripper) MakeRequest() []byte {
	return prng.Bytes(prng.Range(100, 1000))
}

func (t *testSessionRoundTripper) ExpectedResponse(requestPayload []byte) []byte {
	l := len(requestPayload)
	responsePayload := make([]byte, l)
	for i, b := range requestPayload {
		responsePayload[l-i-1] = b
	}
	return responsePayload
}

func (t *testSessionRoundTripper) RoundTrip(
	ctx context.Context,
	roundTripDelay time.Duration,
	roundTripTimeout time.Duration,
	requestPayload []byte) ([]byte, error) {

	err := ctx.Err()
	if err != nil {
		return nil, errors.Trace(err)
	}

	if t.sessions == nil {
		return nil, errors.TraceNew("closed")
	}

	if roundTripDelay > 0 {
		common.SleepWithContext(ctx, roundTripDelay)
	}

	_, requestCancelFunc := context.WithTimeout(ctx, roundTripTimeout)
	defer requestCancelFunc()

	isRequestRoundTrip := false

	unwrappedRequestHandler := func(initiatorID ID, unwrappedRequest []byte) ([]byte, error) {

		if t.expectedPeerPublicKey != nil {

			curve25519, err := (*t.expectedPeerPublicKey).ToCurve25519()
			if err != nil {
				return nil, errors.Trace(err)
			}

			if !bytes.Equal(initiatorID[:], curve25519[:]) {
				return nil, errors.TraceNew("unexpected initiator ID")
			}
		}

		isRequestRoundTrip = true

		return t.ExpectedResponse(unwrappedRequest), nil
	}

	responsePayload, err := t.sessions.HandlePacket(requestPayload, unwrappedRequestHandler)
	if err != nil {
		if responsePayload == nil {
			return nil, errors.Trace(err)
		} else {
			fmt.Printf("HandlePacket returned packet and error: %v\n", err)
			// Continue to relay packets
		}
	} else {

		if t.checkSessionExpiration {

			// The session is in the pending cache until it is established,
			// and then in only the default priority cache.
			cache := t.sessions.pendingSessions
			if isRequestRoundTrip {
				cache = t.sessions.sessions
			}
			total := 0
			for _, cache := range t.sessions.caches() {
				total += cache.EstimatedSize()
			}
			if cache.EstimatedSize() != 1 || total != 1 {
				return nil, errors.TraceNew("unexpected session cache state")
			}
			for sessionID := range cache.All() {
				_, expiration, ok := cache.GetWithExpiration(sessionID)
				if !ok {
					return nil, errors.TraceNew("missing session")
				}
				if expiration.IsZero() != (isRequestRoundTrip && !t.sessions.applyTTL) {
					return nil, errors.TraceNew("unexpected session expiration")
				}
				if !isRequestRoundTrip && expiration.After(time.Now().Add(pendingSessionsTTL)) {
					return nil, errors.TraceNew("unexpected pending session expiration")
				}
			}
		}

		// Handshake round trips and request payload round trips should have the
		// appropriate delays/timeouts.
		if isRequestRoundTrip {
			if roundTripDelay != t.expectedRequestDelay {
				return nil, errors.TraceNew("unexpected round trip delay")
			}
			if roundTripTimeout != t.expectedRequestTimeout {
				return nil, errors.TraceNew("unexpected round trip timeout")
			}
		} else {
			if roundTripDelay != time.Duration(0) {
				return nil, errors.TraceNew("unexpected round trip delay")
			}
			if roundTripTimeout != t.expectedSessionHandshakeTimeout {
				return nil, errors.TraceNew("unexpected round trip timeout")
			}
		}
	}

	return responsePayload, nil
}

func (t *testSessionRoundTripper) Close() error {
	t.sessions = nil
	return nil
}

func TestNoise(t *testing.T) {
	err := runTestNoise()
	if err != nil {
		t.Error(errors.Trace(err).Error())
	}
}

func runTestNoise() error {

	prologue := []byte("psiphon-inproxy-session")

	initiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}
	initiatorPublicKey, err := initiatorPrivateKey.GetPublicKey()
	if err != nil {
		return errors.Trace(err)
	}
	curve25519InitiatorPublicKey, err := initiatorPublicKey.ToCurve25519()
	if err != nil {
		return errors.Trace(err)
	}
	initiatorKeys := noise.DHKey{
		Public:  curve25519InitiatorPublicKey[:],
		Private: initiatorPrivateKey.ToCurve25519()[:],
	}

	responderPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		return errors.Trace(err)
	}
	responderPublicKey, err := responderPrivateKey.GetPublicKey()
	if err != nil {
		return errors.Trace(err)
	}
	curve25519ResponderPublicKey, err := responderPublicKey.ToCurve25519()
	if err != nil {
		return errors.Trace(err)
	}
	responderKeys := noise.DHKey{
		Public:  curve25519ResponderPublicKey[:],
		Private: responderPrivateKey.ToCurve25519()[:],
	}

	initiatorHandshake, err := noise.NewHandshakeState(
		noise.Config{
			CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b),
			Pattern:       noise.HandshakeXK,
			Initiator:     true,
			Prologue:      prologue,
			StaticKeypair: initiatorKeys,
			PeerStatic:    responderKeys.Public,
		})
	if err != nil {
		return errors.Trace(err)
	}

	responderHandshake, err := noise.NewHandshakeState(
		noise.Config{
			CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b),
			Pattern:       noise.HandshakeXK,
			Initiator:     false,
			Prologue:      prologue,
			StaticKeypair: responderKeys,
		})
	if err != nil {
		return errors.Trace(err)
	}

	// Noise XK: -> e, es

	var initiatorMsg []byte
	initiatorMsg, _, _, err = initiatorHandshake.WriteMessage(initiatorMsg, nil)
	if err != nil {
		return errors.Trace(err)
	}

	var receivedPayload []byte
	receivedPayload, _, _, err = responderHandshake.ReadMessage(nil, initiatorMsg)
	if err != nil {
		return errors.Trace(err)
	}
	if len(receivedPayload) > 0 {
		return errors.TraceNew("unexpected payload")
	}

	// Noise XK: <- e, ee

	var responderMsg []byte
	responderMsg, _, _, err = responderHandshake.WriteMessage(responderMsg, nil)
	if err != nil {
		return errors.Trace(err)
	}

	receivedPayload, _, _, err = initiatorHandshake.ReadMessage(nil, responderMsg)
	if err != nil {
		return errors.Trace(err)
	}
	if len(receivedPayload) > 0 {
		return errors.TraceNew("unexpected payload")
	}

	// Noise XK: -> s, se + payload

	sendPayload := prng.Bytes(1000)

	var initiatorSend, initiatorReceive *noise.CipherState
	var initiatorReplay replay.Filter

	initiatorMsg = nil
	initiatorMsg, initiatorSend, initiatorReceive, err = initiatorHandshake.WriteMessage(initiatorMsg, sendPayload)
	if err != nil {
		return errors.Trace(err)
	}
	if initiatorSend == nil || initiatorReceive == nil {
		return errors.Tracef("unexpected incomplete handshake")
	}

	var responderSend, responderReceive *noise.CipherState
	var responderReplay replay.Filter

	receivedPayload = nil
	receivedPayload, responderReceive, responderSend, err = responderHandshake.ReadMessage(receivedPayload, initiatorMsg)
	if err != nil {
		return errors.Trace(err)
	}
	if responderReceive == nil || responderSend == nil {
		return errors.TraceNew("unexpected incomplete handshake")
	}
	if receivedPayload == nil {
		return errors.TraceNew("missing payload")
	}
	if !bytes.Equal(sendPayload, receivedPayload) {
		return errors.TraceNew("incorrect payload")
	}

	if !bytes.Equal(responderHandshake.PeerStatic(), initiatorKeys.Public) {
		return errors.TraceNew("unexpected initiator static public key")
	}

	// post-handshake initiator <- responder

	nonce := responderSend.Nonce()
	responderMsg = nil
	responderMsg, err = responderSend.Encrypt(responderMsg, nil, receivedPayload)
	if err != nil {
		return errors.Trace(err)
	}

	initiatorReceive.SetNonce(nonce)
	receivedPayload = nil
	receivedPayload, err = initiatorReceive.Decrypt(receivedPayload, nil, responderMsg)
	if err != nil {
		return errors.Trace(err)
	}
	if !initiatorReplay.ValidateCounter(nonce, math.MaxUint64) {
		return errors.TraceNew("replay detected")
	}
	if !bytes.Equal(sendPayload, receivedPayload) {
		return errors.TraceNew("incorrect payload")
	}

	for i := 0; i < 100; i++ {

		// post-handshake initiator -> responder

		sendPayload = prng.Bytes(1000)

		nonce = initiatorSend.Nonce()
		initiatorMsg = nil
		initiatorMsg, err = initiatorSend.Encrypt(initiatorMsg, nil, sendPayload)
		if err != nil {
			return errors.Trace(err)
		}

		responderReceive.SetNonce(nonce)
		receivedPayload = nil
		receivedPayload, err = responderReceive.Decrypt(receivedPayload, nil, initiatorMsg)
		if err != nil {
			return errors.Trace(err)
		}
		if !responderReplay.ValidateCounter(nonce, math.MaxUint64) {
			return errors.TraceNew("replay detected")
		}
		if !bytes.Equal(sendPayload, receivedPayload) {
			return errors.TraceNew("incorrect payload")
		}

		// post-handshake initiator <- responder

		nonce = responderSend.Nonce()
		responderMsg = nil
		responderMsg, err = responderSend.Encrypt(responderMsg, nil, receivedPayload)
		if err != nil {
			return errors.Trace(err)
		}

		responderReceive.SetNonce(nonce)
		receivedPayload = nil
		receivedPayload, err = initiatorReceive.Decrypt(receivedPayload, nil, responderMsg)
		if err != nil {
			return errors.Trace(err)
		}
		if !initiatorReplay.ValidateCounter(nonce, math.MaxUint64) {
			return errors.TraceNew("replay detected")
		}
		if !bytes.Equal(sendPayload, receivedPayload) {
			return errors.TraceNew("incorrect payload")
		}
	}

	return nil
}

// TestSessionUnexpectedStateError checks that the unexpected state error
// paths, which are reached while session.mutex is held, return an error
// and don't self-deadlock on the session mutex. A hung session would also
// block ResponderSessions, since touchSession and removeFailedSession lock
// each session while holding the ResponderSessions lock.
func TestSessionUnexpectedStateError(t *testing.T) {

	testCases := []struct {
		description string
		call        func(s *session) error
	}{
		{
			// A handshake packet arriving after the session is established,
			// such as when two packets for one pending session are handled
			// concurrently and the other packet completes the handshake.
			"handshake packet after established",
			func(s *session) error {
				_, _, _, err := s.nextUnmarshaledHandshakePacket(nil)
				return err
			},
		},
		{
			"send without cipher state",
			func(s *session) error {
				_, err := s.sendPacket(nil)
				return err
			},
		},
		{
			"receive without cipher state",
			func(s *session) error {
				_, err := s.receiveUnmarshaledPacket(&SessionPacket{})
				return err
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.description, func(t *testing.T) {

			s := &session{state: sessionStateResponder_XK_established}

			result := make(chan error, 1)
			go func() {
				result <- testCase.call(s)
			}()

			select {
			case err := <-result:
				if err == nil || !strings.Contains(err.Error(), "unexpected state") {
					t.Fatalf("unexpected result: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("deadlock")
			}

			if !s.mutex.TryLock() {
				t.Fatalf("session mutex not released")
			}
			s.mutex.Unlock()
		})
	}
}

// TestSessionConcurrentPacketsForUnknownSession checks that when packets for
// the same session arrive concurrently at a responder that has no session
// with that ID, every round trip receives a reset session token and then
// establishes a new session.
//
// Note: the packets are handled in parallel only when GOMAXPROCS is at least
// 2. With a single CPU, each HandlePacket call completes before the next
// starts, and this test passes without exercising the concurrent case.
func TestSessionConcurrentPacketsForUnknownSession(t *testing.T) {

	responderPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		t.Fatalf("GenerateSessionPrivateKey failed: %v", err)
	}
	responderPublicKey, err := responderPrivateKey.GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey failed: %v", err)
	}
	responderRootObfuscationSecret, err := GenerateRootObfuscationSecret()
	if err != nil {
		t.Fatalf("GenerateRootObfuscationSecret failed: %v", err)
	}
	initiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		t.Fatalf("GenerateSessionPrivateKey failed: %v", err)
	}
	initiatorPublicKey, err := initiatorPrivateKey.GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey failed: %v", err)
	}

	newResponderSessions := func(
		t *testing.T, knownInitiators bool) *ResponderSessions {

		var responderSessions *ResponderSessions
		var err error
		if knownInitiators {
			responderSessions, err = NewResponderSessionsForKnownInitiators(
				responderPrivateKey,
				responderRootObfuscationSecret,
				[]SessionPublicKey{initiatorPublicKey},
				-1)
		} else {
			responderSessions, err = NewResponderSessions(
				responderPrivateKey,
				responderRootObfuscationSecret,
				-1)
		}
		if err != nil {
			t.Fatalf("new responder sessions failed: %v", err)
		}
		return responderSessions
	}

	handleRequest := func(ID, []byte) ([]byte, error) {
		return nil, nil
	}

	newRoundTrip := func(
		t *testing.T,
		initiatorSessions *InitiatorSessions) *InitiatorRoundTrip {

		roundTrip, err := initiatorSessions.NewRoundTrip(
			responderPublicKey,
			responderRootObfuscationSecret,
			false,
			[]byte("request"))
		if err != nil {
			t.Fatalf("NewRoundTrip failed: %v", err)
		}
		roundTrip.SetShareSessionOptimistically()
		return roundTrip
	}

	// beginHandshake completes the initiator's side of a new session
	// handshake and returns the last handshake message, which is not yet
	// delivered.
	beginHandshake := func(
		t *testing.T,
		responderSessions *ResponderSessions,
		roundTrip *InitiatorRoundTrip) []byte {

		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil || isRequestPacket {
			t.Fatalf("unexpected first packet: %v %v", isRequestPacket, err)
		}
		receivedPacket, err := responderSessions.HandlePacket(
			sendPacket, handleRequest)
		if err != nil {
			t.Fatalf("HandlePacket failed: %v", err)
		}
		lastHandshakePacket, isEstablished, err := roundTrip.Next(
			nil, receivedPacket)
		if err != nil || !isEstablished {
			t.Fatalf("unexpected handshake state: %v %v", isEstablished, err)
		}
		return lastHandshakePacket
	}

	shareSession := func(
		t *testing.T,
		initiatorSessions *InitiatorSessions) (*InitiatorRoundTrip, []byte) {

		roundTrip := newRoundTrip(t, initiatorSessions)
		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil || !isRequestPacket {
			t.Fatalf("unexpected first packet: %v %v", isRequestPacket, err)
		}
		return roundTrip, sendPacket
	}

	// handlePacketsConcurrently delivers the packets to the responder at the
	// same time, and checks that each round trip receives a reset session
	// token and then establishes a new session.
	handlePacketsConcurrently := func(
		t *testing.T,
		responderSessions *ResponderSessions,
		roundTrips []*InitiatorRoundTrip,
		packets [][]byte) {

		outPackets := make([][]byte, len(packets))
		start := make(chan struct{})
		var waitGroup sync.WaitGroup
		for i := range packets {
			waitGroup.Add(1)
			go func(i int) {
				defer waitGroup.Done()
				<-start
				outPackets[i], _ = responderSessions.HandlePacket(
					packets[i], handleRequest)
			}(i)
		}
		close(start)
		waitGroup.Wait()

		for i, roundTrip := range roundTrips {
			if outPackets[i] == nil {
				t.Fatalf("unexpected nil packet")
			}
			sendPacket, _, err := roundTrip.Next(nil, outPackets[i])
			if err != nil {
				t.Fatalf("Next failed: %v", err)
			}
			if !roundTrip.DidResetSession() {
				t.Fatalf("unexpected session not reset")
			}
			receivedPacket, err := responderSessions.HandlePacket(
				sendPacket, handleRequest)
			if err != nil {
				t.Fatalf("HandlePacket failed: %v", err)
			}
			sendPacket, _, err = roundTrip.Next(nil, receivedPacket)
			if err != nil {
				t.Fatalf("Next failed: %v", err)
			}
			receivedPacket, err = responderSessions.HandlePacket(
				sendPacket, handleRequest)
			if err != nil || receivedPacket != nil {
				t.Fatalf("unexpected HandlePacket result: %v", err)
			}
		}
	}

	// Each case is repeated, as the packets race to create the session.
	repeats := 50

	for _, knownInitiators := range []bool{true, false} {

		t.Run(fmt.Sprintf("round trips sharing a session: known initiators %v",
			knownInitiators), func(t *testing.T) {

			for i := 0; i < repeats; i++ {

				// A session is established with one responder, and round
				// trips share it. The packets are then delivered to a new
				// responder, which has no session with that ID.

				responderSessions := newResponderSessions(t, knownInitiators)
				initiatorSessions := NewInitiatorSessions(initiatorPrivateKey)

				lastHandshakePacket := beginHandshake(
					t, responderSessions, newRoundTrip(t, initiatorSessions))
				receivedPacket, err := responderSessions.HandlePacket(
					lastHandshakePacket, handleRequest)
				if err != nil || receivedPacket != nil {
					t.Fatalf("unexpected HandlePacket result: %v", err)
				}

				var roundTrips []*InitiatorRoundTrip
				var packets [][]byte
				for j := 0; j < 8; j++ {
					roundTrip, sendPacket := shareSession(t, initiatorSessions)
					roundTrips = append(roundTrips, roundTrip)
					packets = append(packets, sendPacket)
				}

				handlePacketsConcurrently(
					t,
					newResponderSessions(t, knownInitiators),
					roundTrips,
					packets)
			}
		})
	}

	t.Run("last handshake message and round trip sharing a session", func(t *testing.T) {

		for i := 0; i < repeats; i++ {

			// The initiator's side of the handshake completes with one
			// responder, and a round trip shares the session. The last
			// handshake message and the round trip's packet are then
			// delivered to a new responder, which has no session with that
			// ID.

			responderSessions := newResponderSessions(t, true)
			initiatorSessions := NewInitiatorSessions(initiatorPrivateKey)

			ownerRoundTrip := newRoundTrip(t, initiatorSessions)
			lastHandshakePacket := beginHandshake(
				t, responderSessions, ownerRoundTrip)

			roundTrip, sendPacket := shareSession(t, initiatorSessions)

			handlePacketsConcurrently(
				t,
				newResponderSessions(t, true),
				[]*InitiatorRoundTrip{ownerRoundTrip, roundTrip},
				[][]byte{lastHandshakePacket, sendPacket})
		}
	})
}

func TestSessionShareOptimistically(t *testing.T) {

	responderPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		t.Fatalf("GenerateSessionPrivateKey failed: %v", err)
	}
	responderPublicKey, err := responderPrivateKey.GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey failed: %v", err)
	}
	responderRootObfuscationSecret, err := GenerateRootObfuscationSecret()
	if err != nil {
		t.Fatalf("GenerateRootObfuscationSecret failed: %v", err)
	}
	initiatorPrivateKey, err := GenerateSessionPrivateKey()
	if err != nil {
		t.Fatalf("GenerateSessionPrivateKey failed: %v", err)
	}
	initiatorPublicKey, err := initiatorPrivateKey.GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey failed: %v", err)
	}

	// Each test case starts with new initiator and responder sessions. The
	// request handler returns no response, as for a one-way request.

	type testState struct {
		initiatorSessions *InitiatorSessions
		responderSessions *ResponderSessions
		handledRequests   int
	}

	newTestState := func(t *testing.T) *testState {
		responderSessions, err := NewResponderSessionsForKnownInitiators(
			responderPrivateKey,
			responderRootObfuscationSecret,
			[]SessionPublicKey{initiatorPublicKey},
			-1)
		if err != nil {
			t.Fatalf("NewResponderSessionsForKnownInitiators failed: %v", err)
		}
		return &testState{
			initiatorSessions: NewInitiatorSessions(initiatorPrivateKey),
			responderSessions: responderSessions,
		}
	}

	handlePacket := func(state *testState, packet []byte) ([]byte, error) {
		return state.responderSessions.HandlePacket(
			packet,
			func(ID, []byte) ([]byte, error) {
				state.handledRequests += 1
				return nil, nil
			})
	}

	newRoundTrip := func(
		t *testing.T, state *testState, optimistic bool) *InitiatorRoundTrip {

		roundTrip, err := state.initiatorSessions.NewRoundTrip(
			responderPublicKey,
			responderRootObfuscationSecret,
			false,
			[]byte("request"))
		if err != nil {
			t.Fatalf("NewRoundTrip failed: %v", err)
		}
		if optimistic {
			roundTrip.SetShareSessionOptimistically()
		}
		return roundTrip
	}

	// runRoundTrip relays packets between the round trip and the responder,
	// starting with the specified packet to send to the responder, until the
	// responder returns no packet. It returns the number of packets relayed
	// from the responder to the initiator and whether a session was reset.
	runRoundTrip := func(
		t *testing.T,
		state *testState,
		roundTrip *InitiatorRoundTrip,
		sendPacket []byte) (int, bool) {

		relays := 0
		didReset := false
		for {
			receivedPacket, err := handlePacket(state, sendPacket)
			if err != nil && receivedPacket == nil {
				t.Fatalf("HandlePacket failed: %v", err)
			}
			if receivedPacket == nil {
				return relays, didReset
			}
			relays += 1
			sendPacket, _, err = roundTrip.Next(nil, receivedPacket)
			if err != nil {
				t.Fatalf("Next failed: %v", err)
			}
			if roundTrip.DidResetSession() {
				didReset = true
			}
		}
	}

	// startHandshake starts a new session handshake for the round trip and
	// returns the first handshake message.
	startHandshake := func(
		t *testing.T,
		roundTrip *InitiatorRoundTrip) []byte {

		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if isRequestPacket {
			t.Fatalf("unexpected shared session")
		}
		return sendPacket
	}

	// completeHandshake continues the handshake up to but not including
	// delivery of the last handshake message, which is returned.
	completeHandshake := func(
		t *testing.T,
		state *testState,
		roundTrip *InitiatorRoundTrip,
		sendPacket []byte) []byte {

		receivedPacket, err := handlePacket(state, sendPacket)
		if err != nil {
			t.Fatalf("HandlePacket failed: %v", err)
		}
		lastHandshakePacket, isEstablished, err := roundTrip.Next(nil, receivedPacket)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !isEstablished {
			t.Fatalf("unexpected unestablished session")
		}
		return lastHandshakePacket
	}

	beginHandshake := func(
		t *testing.T,
		state *testState,
		roundTrip *InitiatorRoundTrip) []byte {

		return completeHandshake(
			t, state, roundTrip, startHandshake(t, roundTrip))
	}

	// shareSession starts a new round trip that shares the cached session
	// and returns the round trip and its request packet.
	shareSession := func(
		t *testing.T,
		state *testState) (*InitiatorRoundTrip, []byte) {

		roundTrip := newRoundTrip(t, state, true)
		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !isRequestPacket {
			t.Fatalf("unexpected unshared session")
		}
		return roundTrip, sendPacket
	}

	// resetAndBeginHandshake delivers the packet to the responder, which
	// returns a reset session token. The round trip then starts a new
	// session handshake, which continues as in completeHandshake.
	resetAndBeginHandshake := func(
		t *testing.T,
		state *testState,
		roundTrip *InitiatorRoundTrip,
		sendPacket []byte) []byte {

		resetPacket, _ := handlePacket(state, sendPacket)
		if resetPacket == nil {
			t.Fatalf("unexpected nil packet")
		}
		sendPacket, isRequestPacket, err := roundTrip.Next(nil, resetPacket)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !roundTrip.DidResetSession() {
			t.Fatalf("unexpected session not reset")
		}
		if isRequestPacket {
			t.Fatalf("unexpected shared session after reset")
		}
		return completeHandshake(t, state, roundTrip, sendPacket)
	}

	t.Run("share session", func(t *testing.T) {

		state := newTestState(t)

		roundTrip := newRoundTrip(t, state, true)
		lastHandshakePacket := beginHandshake(t, state, roundTrip)

		// The first packet sent on the shared session has nonce 1.

		session := state.initiatorSessions.sessions[responderPublicKey]
		if !session.isReadyToShare(nil) {
			t.Fatalf("unexpected session not ready to share")
		}
		if session.send.Nonce() != 1 {
			t.Fatalf("unexpected nonce: %d", session.send.Nonce())
		}

		relays, _ := runRoundTrip(t, state, roundTrip, lastHandshakePacket)
		if relays != 0 || state.handledRequests != 1 {
			t.Fatalf("unexpected round trip: %d %d", relays, state.handledRequests)
		}

		for i := 0; i < 3; i++ {

			roundTrip := newRoundTrip(t, state, true)
			sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
			if err != nil {
				t.Fatalf("Next failed: %v", err)
			}
			if !isRequestPacket {
				t.Fatalf("unexpected unshared session")
			}
			relays, didReset := runRoundTrip(t, state, roundTrip, sendPacket)
			if relays != 0 || didReset || state.handledRequests != i+2 {
				t.Fatalf("unexpected round trip: %d %v %d",
					relays, didReset, state.handledRequests)
			}
		}
	})

	t.Run("last handshake message not delivered", func(t *testing.T) {

		state := newTestState(t)

		// The initiator's handshake completes, but the last handshake
		// message is not delivered to the responder.

		_ = beginHandshake(t, state, newRoundTrip(t, state, true))

		// The next round trip shares the session, receives a reset session
		// token, establishes a new session, and succeeds.

		roundTrip := newRoundTrip(t, state, true)
		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !isRequestPacket {
			t.Fatalf("unexpected unshared session")
		}
		relays, didReset := runRoundTrip(t, state, roundTrip, sendPacket)
		if relays != 2 || !didReset || state.handledRequests != 1 {
			t.Fatalf("unexpected round trip: %d %v %d",
				relays, didReset, state.handledRequests)
		}

		// The new session is shared.

		roundTrip = newRoundTrip(t, state, true)
		sendPacket, isRequestPacket, err = roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !isRequestPacket {
			t.Fatalf("unexpected unshared session")
		}
		relays, didReset = runRoundTrip(t, state, roundTrip, sendPacket)
		if relays != 0 || didReset || state.handledRequests != 2 {
			t.Fatalf("unexpected round trip: %d %v %d",
				relays, didReset, state.handledRequests)
		}
	})

	t.Run("last handshake message delivered late", func(t *testing.T) {

		state := newTestState(t)

		ownerRoundTrip := newRoundTrip(t, state, true)
		lastHandshakePacket := beginHandshake(t, state, ownerRoundTrip)

		// A round trip sharing the session reaches the responder before the
		// last handshake message. Both round trips succeed.

		roundTrip := newRoundTrip(t, state, true)
		sendPacket, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if !isRequestPacket {
			t.Fatalf("unexpected unshared session")
		}
		relays, didReset := runRoundTrip(t, state, roundTrip, sendPacket)
		if relays != 2 || !didReset || state.handledRequests != 1 {
			t.Fatalf("unexpected round trip: %d %v %d",
				relays, didReset, state.handledRequests)
		}

		relays, didReset = runRoundTrip(
			t, state, ownerRoundTrip, lastHandshakePacket)
		if !didReset || state.handledRequests != 2 {
			t.Fatalf("unexpected round trip: %d %v %d",
				relays, didReset, state.handledRequests)
		}
	})

	t.Run("new session after reset", func(t *testing.T) {

		state := newTestState(t)

		// The initiator's handshake completes, but the last handshake
		// message is not delivered to the responder. Two round trips then
		// share the session.

		_ = beginHandshake(t, state, newRoundTrip(t, state, true))

		firstRoundTrip, firstPacket := shareSession(t, state)
		secondRoundTrip, secondPacket := shareSession(t, state)

		// Each round trip receives a reset session token and starts a new
		// session handshake. The first round trip's new session is ready to
		// share before the second round trip is reset, but the second
		// round trip does not share it, as the first round trip's last
		// handshake message is not yet delivered.

		firstLastHandshakePacket := resetAndBeginHandshake(
			t, state, firstRoundTrip, firstPacket)

		if !state.initiatorSessions.sessions[responderPublicKey].isReadyToShare(nil) {
			t.Fatalf("unexpected session not ready to share")
		}

		secondLastHandshakePacket := resetAndBeginHandshake(
			t, state, secondRoundTrip, secondPacket)

		_, _ = runRoundTrip(t, state, firstRoundTrip, firstLastHandshakePacket)
		_, _ = runRoundTrip(t, state, secondRoundTrip, secondLastHandshakePacket)
		if state.handledRequests != 2 {
			t.Fatalf("unexpected handled requests: %d", state.handledRequests)
		}
	})

	t.Run("ready to share only once", func(t *testing.T) {

		state := newTestState(t)

		// The initiator's handshake completes, but the last handshake
		// message is not delivered to the responder.

		_ = beginHandshake(t, state, newRoundTrip(t, state, true))

		// The first round trip shares the session, receives a reset session
		// token, and establishes a new session, which is set as ready to
		// share.

		firstRoundTrip, firstPacket := shareSession(t, state)
		lastHandshakePacket := resetAndBeginHandshake(
			t, state, firstRoundTrip, firstPacket)

		if !state.initiatorSessions.sessions[responderPublicKey].isReadyToShare(nil) {
			t.Fatalf("unexpected session not ready to share")
		}

		// A second round trip shares the new session and reaches the
		// responder before the first round trip's last handshake message.
		// The first round trip receives another reset session token and
		// establishes another session.

		_, secondPacket := shareSession(t, state)
		resetPacket, _ := handlePacket(state, secondPacket)
		if resetPacket == nil {
			t.Fatalf("unexpected nil packet")
		}

		lastHandshakePacket = resetAndBeginHandshake(
			t, state, firstRoundTrip, lastHandshakePacket)

		// The first round trip has already set a session as ready to share,
		// so this session is not set as ready to share, and no other round
		// trip shares it.

		if state.initiatorSessions.sessions[responderPublicKey].isReadyToShare(nil) {
			t.Fatalf("unexpected session ready to share")
		}

		relays, _ := runRoundTrip(t, state, firstRoundTrip, lastHandshakePacket)
		if relays != 0 || state.handledRequests != 1 {
			t.Fatalf("unexpected round trip: %d %d", relays, state.handledRequests)
		}

		_ = startHandshake(t, newRoundTrip(t, state, true))
	})

	t.Run("different root obfuscation secret", func(t *testing.T) {

		state := newTestState(t)

		roundTrip := newRoundTrip(t, state, true)
		_, _ = runRoundTrip(
			t, state, roundTrip, beginHandshake(t, state, roundTrip))

		// A round trip for the same responder public key and a different
		// responder root obfuscation secret does not share the session.

		otherRootObfuscationSecret, err := GenerateRootObfuscationSecret()
		if err != nil {
			t.Fatalf("GenerateRootObfuscationSecret failed: %v", err)
		}

		roundTrip, err = state.initiatorSessions.NewRoundTrip(
			responderPublicKey,
			otherRootObfuscationSecret,
			false,
			[]byte("request"))
		if err != nil {
			t.Fatalf("NewRoundTrip failed: %v", err)
		}
		roundTrip.SetShareSessionOptimistically()

		_, isRequestPacket, err := roundTrip.Next(nil, nil)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if isRequestPacket {
			t.Fatalf("unexpected shared session")
		}
	})

	for _, optimistic := range []bool{true, false} {

		t.Run(fmt.Sprintf("replace cached session: optimistic %v", optimistic), func(t *testing.T) {

			state := newTestState(t)

			// Two round trips concurrently establish new sessions. The
			// second handshake completes after the first.

			firstRoundTrip := newRoundTrip(t, state, optimistic)
			firstPacket := startHandshake(t, firstRoundTrip)

			secondRoundTrip := newRoundTrip(t, state, optimistic)
			secondPacket := startHandshake(t, secondRoundTrip)

			firstLastHandshakePacket := completeHandshake(
				t, state, firstRoundTrip, firstPacket)
			firstSession := state.initiatorSessions.sessions[responderPublicKey]

			secondLastHandshakePacket := completeHandshake(
				t, state, secondRoundTrip, secondPacket)
			cachedSession := state.initiatorSessions.sessions[responderPublicKey]

			// With optimistic sharing, the first session is ready to share
			// and is not replaced. Otherwise, the most recently established
			// session is cached.

			if optimistic != (cachedSession == firstSession) {
				t.Fatalf("unexpected cached session")
			}

			_, _ = runRoundTrip(t, state, firstRoundTrip, firstLastHandshakePacket)
			_, _ = runRoundTrip(t, state, secondRoundTrip, secondLastHandshakePacket)
			if state.handledRequests != 2 {
				t.Fatalf("unexpected handled requests: %d", state.handledRequests)
			}
		})
	}
}
