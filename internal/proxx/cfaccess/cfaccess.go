// Package cfaccess verifies Cloudflare Access JWTs so the management API can trust a user who
// already signed in through Cloudflare Access instead of asking for the management key (ADR 0010).
package cfaccess

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// HeaderName is the header Cloudflare adds to every request it forwards to the origin.
const HeaderName = "Cf-Access-Jwt-Assertion"

// ContextKey holds the verified Identity on a gin context after management auth.
const ContextKey = "proxx.cfaccess.identity"

const (
	certsTTL        = time.Hour
	refetchInterval = time.Minute
	clockSkew       = time.Minute
	fetchTimeout    = 10 * time.Second
	maxCertsBytes   = 1 << 20
)

// Identity is the verified user.
type Identity struct {
	Email string `json:"email"`
}

// Verifier checks Cloudflare Access JWTs against one team's signing keys.
type Verifier struct {
	nowFunc func() time.Time
	fetch   func(ctx context.Context, url string) ([]byte, error)

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey // by kid, for the team in keysTeam
	keysTeam  string
	fetchedAt time.Time
	triedAt   time.Time
}

// NewVerifier returns a verifier that fetches keys over HTTPS.
func NewVerifier() *Verifier {
	return &Verifier{nowFunc: time.Now, fetch: httpFetch}
}

// NewVerifierWith returns a verifier with a custom clock and key fetcher (tests).
func NewVerifierWith(now func() time.Time, fetch func(ctx context.Context, url string) ([]byte, error)) *Verifier {
	return &Verifier{nowFunc: now, fetch: fetch}
}

var (
	defaultMu       sync.RWMutex
	defaultVerifier = NewVerifier()
)

// Default returns the process-wide verifier.
func Default() *Verifier {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultVerifier
}

// SetDefault replaces the process-wide verifier and returns a function restoring the previous one (tests).
func SetDefault(v *Verifier) (restore func()) {
	defaultMu.Lock()
	prev := defaultVerifier
	defaultVerifier = v
	defaultMu.Unlock()
	return func() {
		defaultMu.Lock()
		defaultVerifier = prev
		defaultMu.Unlock()
	}
}

// Enabled reports whether the config turns Cloudflare Access login on.
func Enabled(c config.ProxxCloudflareAccessConfig) bool {
	return c.Enabled && teamDomain(c) != "" && len(c.Audience) > 0
}

// Verify checks the request's Cf-Access-Jwt-Assertion header. It returns an error when Access
// login is off, the header is missing, or the token is not valid for this config.
func (v *Verifier) Verify(ctx context.Context, c config.ProxxCloudflareAccessConfig, r *http.Request) (Identity, error) {
	if !Enabled(c) {
		return Identity{}, errors.New("cloudflare access login disabled")
	}
	token := strings.TrimSpace(r.Header.Get(HeaderName))
	if token == "" {
		return Identity{}, errors.New("missing " + HeaderName)
	}
	return v.VerifyToken(ctx, c, token)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Aud   audience `json:"aud"`
	Iss   string   `json:"iss"`
	Exp   int64    `json:"exp"`
	Nbf   int64    `json:"nbf"`
	Email string   `json:"email"`
	Type  string   `json:"type"`
}

// audience accepts the JWT "aud" claim as a string or a list of strings.
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// VerifyToken checks a raw JWT.
func (v *Verifier) VerifyToken(ctx context.Context, c config.ProxxCloudflareAccessConfig, token string) (Identity, error) {
	team := teamDomain(c)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("malformed token")
	}
	var hdr jwtHeader
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return Identity{}, fmt.Errorf("token header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return Identity{}, fmt.Errorf("unsupported alg %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, errors.New("malformed signature")
	}
	key, err := v.key(ctx, team, hdr.Kid)
	if err != nil {
		return Identity{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return Identity{}, errors.New("bad signature")
	}

	var cl jwtClaims
	if err = decodeSegment(parts[1], &cl); err != nil {
		return Identity{}, fmt.Errorf("token claims: %w", err)
	}
	now := v.nowFunc()
	if cl.Exp == 0 || now.After(time.Unix(cl.Exp, 0).Add(clockSkew)) {
		return Identity{}, errors.New("token expired")
	}
	if cl.Nbf != 0 && now.Add(clockSkew).Before(time.Unix(cl.Nbf, 0)) {
		return Identity{}, errors.New("token not yet valid")
	}
	if strings.TrimSuffix(cl.Iss, "/") != "https://"+team {
		return Identity{}, errors.New("wrong issuer")
	}
	if !audienceMatches(cl.Aud, c.Audience) {
		return Identity{}, errors.New("wrong audience")
	}
	if cl.Type != "" && cl.Type != "app" {
		return Identity{}, errors.New("not an application token")
	}
	email := strings.ToLower(strings.TrimSpace(cl.Email))
	if email == "" {
		return Identity{}, errors.New("token has no email")
	}
	if !emailAllowed(email, c.AllowedEmails) {
		return Identity{}, errors.New("email not allowed")
	}
	return Identity{Email: email}, nil
}

func decodeSegment(seg string, out any) error {
	data, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func audienceMatches(got audience, want []string) bool {
	for _, g := range got {
		for _, w := range want {
			if g != "" && g == strings.TrimSpace(w) {
				return true
			}
		}
	}
	return false
}

// emailAllowed: an empty list allows every email that passed the Access policy.
func emailAllowed(email string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), email) {
			return true
		}
	}
	return false
}

// teamDomain normalizes the configured team: "myteam", "myteam.cloudflareaccess.com" or a URL.
func teamDomain(c config.ProxxCloudflareAccessConfig) string {
	t := strings.ToLower(strings.TrimSpace(c.TeamDomain))
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimSuffix(t, "/")
	if t == "" || strings.ContainsAny(t, "/?#@ ") {
		return ""
	}
	if !strings.Contains(t, ".") {
		t += ".cloudflareaccess.com"
	}
	return t
}

// key returns the signing key for kid, refreshing the team's certs when they are stale or the
// kid is unknown (at most once per refetchInterval, so bad tokens cannot hammer Cloudflare).
func (v *Verifier) key(ctx context.Context, team, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFunc()
	if v.keysTeam != team {
		v.keys, v.keysTeam, v.fetchedAt, v.triedAt = nil, team, time.Time{}, time.Time{}
	}
	if k := v.keys[kid]; k != nil && now.Sub(v.fetchedAt) < certsTTL {
		return k, nil
	}
	if v.triedAt.IsZero() || now.Sub(v.triedAt) >= refetchInterval {
		v.triedAt = now
		data, err := v.fetch(ctx, "https://"+team+"/cdn-cgi/access/certs")
		if err == nil {
			var keys map[string]*rsa.PublicKey
			if keys, err = parseCerts(data); err == nil {
				v.keys, v.fetchedAt = keys, now
			}
		}
		if err != nil && v.keys == nil {
			return nil, fmt.Errorf("fetch access certs: %w", err)
		}
	}
	if k := v.keys[kid]; k != nil {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

type jwks struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func parseCerts(data []byte) (map[string]*rsa.PublicKey, error) {
	var set jwks
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 | int(b)
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
	}
	if len(out) == 0 {
		return nil, errors.New("no RSA keys in certs")
	}
	return out, nil
}

// httpFetch downloads the signing keys. The timeout is allowed: this is credential acquisition.
func httpFetch(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("cfaccess: close certs response: %v", errClose)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxCertsBytes))
}
