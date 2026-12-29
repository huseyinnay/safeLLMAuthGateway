package ratelimit

import (
	"testing"
	"time"
)

func TestSlidingWindowLimiterAndBounds(t *testing.T) {
	lim := New(Config{
		MaxAttempts: 3,
		Window:      time.Minute,
		MaxKeys:     5,
	})
	t0 := time.Now()

	for i := 0; i < 3; i++ {
		ok, _ := lim.Allow("ip:127.0.0.1", t0.Add(time.Duration(i)*time.Second))
		if !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}

	ok, retry := lim.Allow("ip:127.0.0.1", t0.Add(10*time.Second))
	if ok || retry <= 0 {
		t.Fatalf("4th attempt should be blocked with positive retryAfter, got ok=%v retry=%v", ok, retry)
	}

	// After window expires, requests are allowed again
	ok, _ = lim.Allow("ip:127.0.0.1", t0.Add(61*time.Second))
	if !ok {
		t.Fatal("expected attempt after window expiry to succeed")
	}

	// Reset clears failures immediately
	lim.RecordFailure("user:ali", t0)
	lim.RecordFailure("user:ali", t0)
	lim.RecordFailure("user:ali", t0)
	if ok, _ := lim.Check("user:ali", t0); ok {
		t.Fatal("expected user:ali to be blocked after 3 failures")
	}
	lim.Reset("user:ali")
	if ok, _ := lim.Check("user:ali", t0); !ok {
		t.Fatal("expected user:ali to be unblocked after Reset")
	}

	// MaxKeys memory cap enforcement
	for i := 0; i < 20; i++ {
		lim.Allow(time.Duration(i).String(), t0)
	}
	lim.mu.Lock()
	nKeys := len(lim.buckets)
	lim.mu.Unlock()
	if nKeys > 5 {
		t.Fatalf("expected buckets capped at 5, got %d", nKeys)
	}
}
