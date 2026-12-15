package management

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/cfaccess"
)

type cfAccessFixture struct {
	key *rsa.PrivateKey
	now time.Time
}

func newCFAccessFixture(t *testing.T) *cfAccessFixture {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &cfAccessFixture{key: k, now: time.Unix(1_800_000_000, 0)}
	certs, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "kid-1", "kty": "RSA",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
	}}})
	restore := cfaccess.SetDefault(cfaccess.NewVerifierWith(
		func() time.Time { return f.now },
		func(context.Context, string) ([]byte, error) { return certs, nil },
	))
	t.Cleanup(restore)
	return f
}

func (f *cfAccessFixture) token(t *testing.T, email string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "kid-1"})
	c, _ := json.Marshal(map[string]any{
		"aud": []string{"aud-1"}, "iss": "https://team.cloudflareaccess.com", "type": "app",
		"exp": f.now.Add(time.Hour).Unix(), "email": email,
	})
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func cfAccessHandler(enabled, allowRemote bool) *Handler {
	cfg := &config.Config{}
	cfg.RemoteManagement.AllowRemote = allowRemote
	cfg.Proxx.CloudflareAccess = config.ProxxCloudflareAccessConfig{
		Enabled: enabled, TeamDomain: "team", Audience: []string{"aud-1"},
		AllowedEmails: []string{"kunal@example.com"},
	}
	return &Handler{cfg: cfg, failedAttempts: make(map[string]*attemptInfo), envSecret: "test-secret"}
}

func serveCFAccess(h *Handler, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	engine := gin.New()
	engine.GET("/v8/management/proxx/session", h.Middleware(), h.GetProxxSession)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v8/management/proxx/session", nil)
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	engine.ServeHTTP(rec, req)
	return rec
}

func TestMiddlewareCloudflareAccessReplacesKey(t *testing.T) {
	f := newCFAccessFixture(t)
	good := f.token(t, "kunal@example.com")

	t.Run("valid token, no key", func(t *testing.T) {
		rec := serveCFAccess(cfAccessHandler(true, false), "127.0.0.1:1", map[string]string{cfaccess.HeaderName: good})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email":"kunal@example.com"`) ||
			!strings.Contains(rec.Body.String(), `"method":"cloudflare-access"`) {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("disabled ignores token", func(t *testing.T) {
		rec := serveCFAccess(cfAccessHandler(false, false), "127.0.0.1:1", map[string]string{cfaccess.HeaderName: good})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rec.Code)
		}
	})
	t.Run("email outside allow list", func(t *testing.T) {
		tok := f.token(t, "someone@example.com")
		rec := serveCFAccess(cfAccessHandler(true, false), "127.0.0.1:1", map[string]string{cfaccess.HeaderName: tok})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rec.Code)
		}
	})
	t.Run("forged token", func(t *testing.T) {
		rec := serveCFAccess(cfAccessHandler(true, false), "127.0.0.1:1", map[string]string{cfaccess.HeaderName: good + "x"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rec.Code)
		}
	})
	t.Run("remote still needs allow-remote", func(t *testing.T) {
		rec := serveCFAccess(cfAccessHandler(true, false), "203.0.113.9:1", map[string]string{cfaccess.HeaderName: good})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got %d, want 403", rec.Code)
		}
	})
	t.Run("key still works", func(t *testing.T) {
		rec := serveCFAccess(cfAccessHandler(true, false), "127.0.0.1:1", map[string]string{"X-Management-Key": "test-secret"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"method":"key"`) {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
	})
}

func TestSessionProbeDoesNotCountAsFailedAttempt(t *testing.T) {
	newCFAccessFixture(t)
	h := cfAccessHandler(true, false)
	for i := 0; i < 8; i++ {
		rec := serveCFAccess(h, "127.0.0.1:1", map[string]string{SessionProbeHeader: "1"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("probe %d: got %d, want 401", i, rec.Code)
		}
	}
	if ai := h.failedAttempts["127.0.0.1"]; ai != nil && ai.count != 0 {
		t.Fatalf("probes counted as failures: %d", ai.count)
	}
	// A probe that carries a wrong key is a normal attempt.
	serveCFAccess(h, "127.0.0.1:1", map[string]string{SessionProbeHeader: "1", "X-Management-Key": "wrong"})
	if ai := h.failedAttempts["127.0.0.1"]; ai == nil || ai.count != 1 {
		t.Fatal("wrong key on probe was not counted")
	}
}
