// Package keypool rotates upstream API keys round-robin and tracks per-key cooldowns. It is
// shared by the decision-model (ADR 0008) and embeddings (ADR 0011) passthrough routes.
package keypool

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRateLimitCooldown applies to a 429 without a usable Retry-After.
	DefaultRateLimitCooldown = 60 * time.Second
	// MaxRateLimitCooldown caps Retry-After.
	MaxRateLimitCooldown = time.Hour
	// AuthFailureCooldown applies to 401/403.
	AuthFailureCooldown = 10 * time.Minute
)

// Pool rotates keys per scope (a vendor or provider name) and tracks cooldowns by key hash.
type Pool struct {
	mu       sync.Mutex
	now      func() time.Time
	next     map[string]int
	cooldown map[string]time.Time
}

// New returns an empty pool. now is the clock (nil = time.Now); tests pass a fake clock.
func New(now func() time.Time) *Pool {
	if now == nil {
		now = time.Now
	}
	return &Pool{now: now, next: map[string]int{}, cooldown: map[string]time.Time{}}
}

// KeyHash is a short, stable, non-reversible id for a key (cooldown state, usage auth ids).
func KeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:12]
}

// Order returns the indexes of keys that are not cooling down, starting at the scope's
// round-robin cursor, and the earliest cooldown end when none is available.
func (p *Pool) Order(scope string, keys []string) ([]int, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(keys) == 0 {
		return nil, time.Time{}
	}
	now := p.now()
	start := p.next[scope] % len(keys)
	p.next[scope] = start + 1
	var out []int
	var earliest time.Time
	for i := 0; i < len(keys); i++ {
		idx := (start + i) % len(keys)
		id := scope + ":" + KeyHash(keys[idx])
		if until, ok := p.cooldown[id]; ok {
			if now.Before(until) {
				if earliest.IsZero() || until.Before(earliest) {
					earliest = until
				}
				continue
			}
			delete(p.cooldown, id)
		}
		out = append(out, idx)
	}
	return out, earliest
}

// Cool marks key unusable in scope until the given time.
func (p *Pool) Cool(scope, key string, until time.Time) {
	p.mu.Lock()
	p.cooldown[scope+":"+KeyHash(key)] = until
	p.mu.Unlock()
}

// CoolFor applies the standard cooldown for an upstream status: Retry-After for 429 and
// AuthFailureCooldown for 401/403. It reports whether the key was cooled.
func (p *Pool) CoolFor(scope, key string, status int, header http.Header) bool {
	now := p.now()
	switch status {
	case http.StatusTooManyRequests:
		p.Cool(scope, key, now.Add(RetryAfter(header, now)))
	case http.StatusUnauthorized, http.StatusForbidden:
		p.Cool(scope, key, now.Add(AuthFailureCooldown))
	default:
		return false
	}
	return true
}

// Now returns the pool's clock reading.
func (p *Pool) Now() time.Time { return p.now() }

// RetryAfter parses a Retry-After header in seconds (or HTTP date), bounded to [1s, 1h].
func RetryAfter(h http.Header, now time.Time) time.Duration {
	value := strings.TrimSpace(h.Get("Retry-After"))
	if value == "" {
		return DefaultRateLimitCooldown
	}
	d := DefaultRateLimitCooldown
	if secs, err := strconv.ParseFloat(value, 64); err == nil {
		d = time.Duration(secs * float64(time.Second))
	} else if t, errDate := http.ParseTime(value); errDate == nil {
		d = t.Sub(now)
	}
	if d < time.Second {
		d = time.Second
	}
	if d > MaxRateLimitCooldown {
		d = MaxRateLimitCooldown
	}
	return d
}

// Retryable reports whether a status should move on to the next key without a cooldown.
func Retryable(status int) bool {
	switch status {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
