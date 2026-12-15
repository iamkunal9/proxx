package keypool

import (
	"net/http"
	"testing"
	"time"
)

func TestCoolForStatuses(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := New(func() time.Time { return now })
	keys := []string{"a", "b", "c"}
	if !p.CoolFor("s", "a", http.StatusTooManyRequests, http.Header{"Retry-After": {"30"}}) {
		t.Fatal("429 not cooled")
	}
	if !p.CoolFor("s", "b", http.StatusUnauthorized, nil) {
		t.Fatal("401 not cooled")
	}
	if p.CoolFor("s", "c", http.StatusBadRequest, nil) {
		t.Fatal("400 cooled")
	}
	got, _ := p.Order("s", keys)
	if len(got) != 1 || keys[got[0]] != "c" {
		t.Fatalf("order = %v", got)
	}
	// Scopes are independent.
	if got, _ := p.Order("other", keys); len(got) != 3 {
		t.Fatalf("other scope = %v", got)
	}
	now = now.Add(31 * time.Second)
	got, _ = p.Order("s", keys)
	if len(got) != 2 {
		t.Fatalf("after 429 cooldown = %v", got)
	}
	now = now.Add(AuthFailureCooldown)
	if got, _ := p.Order("s", keys); len(got) != 3 {
		t.Fatalf("after auth cooldown = %v", got)
	}
}

func TestRetryAfterBounds(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"":      DefaultRateLimitCooldown,
		"0":     time.Second,
		"5":     5 * time.Second,
		"99999": MaxRateLimitCooldown,
		now.Add(2 * time.Minute).Format(http.TimeFormat): 2 * time.Minute,
	}
	for in, want := range cases {
		h := http.Header{}
		if in != "" {
			h.Set("Retry-After", in)
		}
		if got := RetryAfter(h, now); got != want {
			t.Fatalf("RetryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}
