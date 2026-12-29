package ratelimit

import (
	"sync"
	"time"
)

// Config configures a bounded, zero-dependency sliding-window rate limiter.
type Config struct {
	MaxAttempts int           // Maximum allowed hits within Window (default 10)
	Window      time.Duration // Rate limit window duration (default 1 minute)
	MaxKeys     int           // Upper bound on tracked keys to prevent memory exhaustion (default 10000)
}

type bucket struct {
	hits []time.Time
}

// Limiter enforces per-key (IP / username) request limits in pure Go stdlib.
type Limiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	maxKeys     int
	buckets     map[string]*bucket
}

// New creates a new bounded sliding-window rate limiter.
func New(cfg Config) *Limiter {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 10
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 10_000
	}
	return &Limiter{
		maxAttempts: cfg.MaxAttempts,
		window:      cfg.Window,
		maxKeys:     cfg.MaxKeys,
		buckets:     make(map[string]*bucket),
	}
}

// Check returns whether key is currently under the rate limit WITHOUT recording a new hit.
func (l *Limiter) Check(key string, now time.Time) (allowed bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		return true, 0
	}
	l.pruneBucket(b, now)
	if len(b.hits) == 0 {
		delete(l.buckets, key)
		return true, 0
	}
	if len(b.hits) >= l.maxAttempts {
		retry := b.hits[0].Add(l.window).Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	return true, 0
}

// Allow checks whether key is allowed and records a hit if allowed.
func (l *Limiter) Allow(key string, now time.Time) (allowed bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if ok {
		l.pruneBucket(b, now)
		if len(b.hits) >= l.maxAttempts {
			retry := b.hits[0].Add(l.window).Sub(now)
			if retry < time.Second {
				retry = time.Second
			}
			return false, retry
		}
		b.hits = append(b.hits, now)
		return true, 0
	}

	if len(l.buckets) >= l.maxKeys {
		l.evictExpiredLocked(now)
		if len(l.buckets) >= l.maxKeys {
			// Evict one arbitrary stale key to strictly cap RAM usage under DoS.
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
	}

	l.buckets[key] = &bucket{hits: []time.Time{now}}
	return true, 0
}

// RecordFailure explicitly records a failed attempt for key (used after failed password verification).
func (l *Limiter) RecordFailure(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if ok {
		l.pruneBucket(b, now)
		if len(b.hits) < l.maxAttempts*2 {
			b.hits = append(b.hits, now)
		}
		return
	}
	if len(l.buckets) >= l.maxKeys {
		l.evictExpiredLocked(now)
		if len(l.buckets) >= l.maxKeys {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
	}
	l.buckets[key] = &bucket{hits: []time.Time{now}}
}

// Reset clears any recorded failures for key (e.g. username key after a valid login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

func (l *Limiter) pruneBucket(b *bucket, now time.Time) {
	cutoff := now.Add(-l.window)
	keep := 0
	for _, ts := range b.hits {
		if ts.After(cutoff) {
			b.hits[keep] = ts
			keep++
		}
	}
	b.hits = b.hits[:keep]
}

func (l *Limiter) evictExpiredLocked(now time.Time) {
	for k, b := range l.buckets {
		l.pruneBucket(b, now)
		if len(b.hits) == 0 {
			delete(l.buckets, k)
		}
	}
}
