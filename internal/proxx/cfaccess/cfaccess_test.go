package cfaccess

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const testAud = "aud-tag-1"

var testNow = time.Unix(1_800_000_000, 0)

// TestKit signs Cloudflare-style Access JWTs for tests.
type TestKit struct {
	Key     *rsa.PrivateKey
	Kid     string
	Fetches int
}

func newKit(t *testing.T) *TestKit {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &TestKit{Key: k, Kid: "kid-1"}
}

func (k *TestKit) certs() []byte {
	e := big.NewInt(int64(k.Key.E)).Bytes()
	out, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": k.Kid, "kty": "RSA", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(k.Key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}}})
	return out
}

func (k *TestKit) verifier() *Verifier {
	return &Verifier{
		nowFunc: func() time.Time { return testNow },
		fetch: func(_ context.Context, url string) ([]byte, error) {
			k.Fetches++
			if url != "https://team.cloudflareaccess.com/cdn-cgi/access/certs" {
				return nil, errors.New("unexpected url " + url)
			}
			return k.certs(), nil
		},
	}
}

func (k *TestKit) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.Key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func goodClaims() map[string]any {
	return map[string]any{
		"aud": []string{testAud}, "iss": "https://team.cloudflareaccess.com",
		"exp": testNow.Add(time.Hour).Unix(), "nbf": testNow.Add(-time.Minute).Unix(),
		"email": "Kunal@Example.com", "type": "app",
	}
}

func cfg() config.ProxxCloudflareAccessConfig {
	return config.ProxxCloudflareAccessConfig{Enabled: true, TeamDomain: "team", Audience: []string{testAud}}
}

func TestVerifyTokenAcceptsValidToken(t *testing.T) {
	k := newKit(t)
	v := k.verifier()
	tok := k.sign(t, map[string]any{"alg": "RS256", "kid": k.Kid}, goodClaims())
	id, err := v.VerifyToken(context.Background(), cfg(), tok)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if id.Email != "kunal@example.com" {
		t.Fatalf("email = %q", id.Email)
	}
	// Cached keys: a second token does not refetch.
	if _, err = v.VerifyToken(context.Background(), cfg(), tok); err != nil || k.Fetches != 1 {
		t.Fatalf("second verify err=%v fetches=%d", err, k.Fetches)
	}
}

func TestVerifyTokenRejects(t *testing.T) {
	k := newKit(t)
	other := newKit(t)
	hdr := map[string]any{"alg": "RS256", "kid": "kid-1"}
	with := func(key string, val any) map[string]any {
		c := goodClaims()
		if val == nil {
			delete(c, key)
		} else {
			c[key] = val
		}
		return c
	}
	cases := map[string]struct {
		token string
		cfg   config.ProxxCloudflareAccessConfig
	}{
		"other signing key": {token: other.sign(t, hdr, goodClaims()), cfg: cfg()},
		"expired":           {token: k.sign(t, hdr, with("exp", testNow.Add(-time.Hour).Unix())), cfg: cfg()},
		"no exp":            {token: k.sign(t, hdr, with("exp", nil)), cfg: cfg()},
		"not yet valid":     {token: k.sign(t, hdr, with("nbf", testNow.Add(time.Hour).Unix())), cfg: cfg()},
		"wrong audience":    {token: k.sign(t, hdr, with("aud", "other-app")), cfg: cfg()},
		"wrong issuer":      {token: k.sign(t, hdr, with("iss", "https://evil.cloudflareaccess.com")), cfg: cfg()},
		"no email":          {token: k.sign(t, hdr, with("email", nil)), cfg: cfg()},
		"service token":     {token: k.sign(t, hdr, with("type", "org")), cfg: cfg()},
		"alg none":          {token: k.sign(t, map[string]any{"alg": "none", "kid": "kid-1"}, goodClaims()), cfg: cfg()},
		"alg HS256":         {token: k.sign(t, map[string]any{"alg": "HS256", "kid": "kid-1"}, goodClaims()), cfg: cfg()},
		"unknown kid":       {token: k.sign(t, map[string]any{"alg": "RS256", "kid": "kid-2"}, goodClaims()), cfg: cfg()},
		"malformed":         {token: "abc.def", cfg: cfg()},
		"email not allowed": {token: k.sign(t, hdr, goodClaims()), cfg: func() config.ProxxCloudflareAccessConfig {
			c := cfg()
			c.AllowedEmails = []string{"rudra@example.com"}
			return c
		}()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := k.verifier().VerifyToken(context.Background(), tc.cfg, tc.token); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestVerifyTokenTamperedClaims(t *testing.T) {
	k := newKit(t)
	tok := k.sign(t, map[string]any{"alg": "RS256", "kid": k.Kid}, goodClaims())
	parts := strings.Split(tok, ".")
	c := goodClaims()
	c["email"] = "attacker@example.com"
	raw, _ := json.Marshal(c)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	if _, err := k.verifier().VerifyToken(context.Background(), cfg(), strings.Join(parts, ".")); err == nil {
		t.Fatal("tampered claims accepted")
	}
}

func TestAllowedEmailsAndStringAudience(t *testing.T) {
	k := newKit(t)
	c := cfg()
	c.AllowedEmails = []string{" kunal@example.com "}
	claims := goodClaims()
	claims["aud"] = testAud
	tok := k.sign(t, map[string]any{"alg": "RS256", "kid": k.Kid}, claims)
	if _, err := k.verifier().VerifyToken(context.Background(), c, tok); err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	k := newKit(t)
	v := k.verifier()
	bad := k.sign(t, map[string]any{"alg": "RS256", "kid": "missing"}, goodClaims())
	for i := 0; i < 5; i++ {
		_, _ = v.VerifyToken(context.Background(), cfg(), bad)
	}
	if k.Fetches != 1 {
		t.Fatalf("fetches = %d, want 1 within refetch interval", k.Fetches)
	}
}

func TestEnabledAndTeamDomain(t *testing.T) {
	if Enabled(config.ProxxCloudflareAccessConfig{Enabled: true, TeamDomain: "team"}) {
		t.Fatal("enabled without audience")
	}
	if Enabled(config.ProxxCloudflareAccessConfig{TeamDomain: "team", Audience: []string{"a"}}) {
		t.Fatal("enabled without enabled flag")
	}
	for in, want := range map[string]string{
		"team":                               "team.cloudflareaccess.com",
		"https://Team.cloudflareaccess.com/": "team.cloudflareaccess.com",
		"team.cloudflareaccess.com/evil?x=1": "",
		"user@team.cloudflareaccess.com":     "",
	} {
		if got := teamDomain(config.ProxxCloudflareAccessConfig{TeamDomain: in}); got != want {
			t.Errorf("teamDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
