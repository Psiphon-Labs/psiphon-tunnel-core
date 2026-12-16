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
	"testing"
	"time"

	lrucache "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/cache"
	"golang.org/x/time/rate"
)

// TestBrokerRateLimitExpiry checks that an IP which keeps making requests
// remains limited to the configured rate, and is not given a new burst each
// interval.
func TestBrokerRateLimitExpiry(t *testing.T) {

	quantity := 10
	interval := 500 * time.Millisecond
	intervals := 4

	rateLimiters := lrucache.NewLRUCache(
		lrucache.LRUCacheConfig[string, *rate.Limiter]{MaxEntries: 100})

	allowed := 0
	start := time.Now()
	for time.Since(start) < time.Duration(intervals)*interval {
		err := brokerRateLimit(rateLimiters, "192.0.2.1", quantity, interval)
		if err == nil {
			allowed += 1
		}
		time.Sleep(1 * time.Millisecond)
	}

	// The limit is an initial burst of quantity, and then quantity per
	// interval. If the rate limiter were replaced each interval, with a new
	// burst, nearly twice this number would be allowed.
	limit := quantity + intervals*quantity
	if allowed < limit-quantity || allowed > limit+quantity/2 {
		t.Fatalf("unexpected allowed count: %d, limit %d", allowed, limit)
	}
}

// TestBrokerRateLimitChange checks that a changed rate limit is applied to
// the existing rate limiter for an IP, which retains its state.
func TestBrokerRateLimitChange(t *testing.T) {

	rateLimiters := lrucache.NewLRUCache(
		lrucache.LRUCacheConfig[string, *rate.Limiter]{MaxEntries: 100})

	limitIP := "192.0.2.1"

	// With a long interval, no significant burst is restored during the
	// test.
	interval := 1 * time.Hour

	// Use up the burst.

	quantity := 5
	for i := 0; i < quantity; i++ {
		err := brokerRateLimit(rateLimiters, limitIP, quantity, interval)
		if err != nil {
			t.Fatalf("unexpected rate limit: %v", err)
		}
	}
	err := brokerRateLimit(rateLimiters, limitIP, quantity, interval)
	if err == nil {
		t.Fatal("unexpected no rate limit")
	}

	// A changed rate limit is applied to the same rate limiter, which is
	// not given a new burst.

	original, _ := rateLimiters.Get(limitIP)

	for _, testCase := range []struct {
		quantity int
		interval time.Duration
	}{
		{10, 1 * time.Hour},
		{2, 1 * time.Hour},
		{2, 2 * time.Hour},
	} {
		err := brokerRateLimit(
			rateLimiters, limitIP, testCase.quantity, testCase.interval)
		if err == nil {
			t.Fatal("unexpected no rate limit")
		}
		rateLimiter, ok := rateLimiters.Get(limitIP)
		if !ok || rateLimiter != original {
			t.Fatal("unexpected rate limiter")
		}
		limit := rate.Limit(
			float64(testCase.quantity) / testCase.interval.Seconds())
		if rateLimiter.Limit() != limit ||
			rateLimiter.Burst() != testCase.quantity {
			t.Fatalf("unexpected rate limit: %v, %d",
				rateLimiter.Limit(), rateLimiter.Burst())
		}
	}
}
