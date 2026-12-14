package deviceauth

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestStore(t *testing.T) (*Store, *clock, string) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	s := NewStore(clk.now)
	path := filepath.Join(t.TempDir(), DefaultFileName)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	return s, clk, path
}

func TestFlowApproveDeliversKeyOnce(t *testing.T) {
	s, clk, path := newTestStore(t)
	dc, req, err := s.CreateRequest("laptop", "1.2.3.4", "curl/8")
	if err != nil {
		t.Fatal(err)
	}
	if len(req.UserCode) != 9 || req.UserCode[4] != '-' {
		t.Fatalf("user code %q", req.UserCode)
	}
	if got := s.Poll(dc).State; got != PollPending {
		t.Fatalf("first poll = %s", got)
	}
	if got := s.Poll(dc).State; got != PollSlowDown {
		t.Fatalf("immediate poll = %s, want slow_down", got)
	}
	clk.add(PollInterval)
	if got := s.Poll(dc).State; got != PollPending {
		t.Fatalf("poll = %s", got)
	}
	if _, ok := s.Lookup(strings.ToLower(strings.ReplaceAll(req.UserCode, "-", ""))); !ok {
		t.Fatal("lookup with lower-case undashed code failed")
	}

	tok, err := s.Approve(req.UserCode, 8*time.Hour, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Name != "laptop" || !tok.ExpiresAt.Equal(clk.now().Add(8*time.Hour)) {
		t.Fatalf("token %+v", tok)
	}
	if _, err = s.Approve(req.UserCode, time.Hour, "", nil); err != ErrUnknownCode && err != ErrAlreadyDecided {
		t.Fatalf("second approve err = %v", err)
	}

	res := s.Poll(dc)
	if res.State != PollApproved || !strings.HasPrefix(res.APIKey, TokenPrefix) {
		t.Fatalf("approved poll = %+v", res)
	}
	if got := s.Poll(dc).State; got != PollExpired {
		t.Fatalf("poll after delivery = %s, want expired_token", got)
	}

	// The raw key is never persisted; only its hash.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), res.APIKey) {
		t.Fatal("raw key written to token file")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", info.Mode().Perm())
	}

	if _, ok := s.Authenticate(res.APIKey); !ok {
		t.Fatal("issued key rejected")
	}
	if _, ok := s.Authenticate(res.APIKey + "x"); ok {
		t.Fatal("wrong key accepted")
	}

	// Survives a restart.
	s2 := NewStore(clk.now)
	if err = s2.Load(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Authenticate(res.APIKey); !ok {
		t.Fatal("key lost after reload")
	}

	clk.add(8 * time.Hour)
	if _, ok := s2.Authenticate(res.APIKey); ok {
		t.Fatal("expired key accepted")
	}
	if n := len(s2.Tokens()); n != 0 {
		t.Fatalf("expired key listed (%d)", n)
	}
}

func TestDenyAndRevoke(t *testing.T) {
	s, clk, _ := newTestStore(t)
	dc, req, _ := s.CreateRequest("a", "ip", "")
	if err := s.Deny(req.UserCode); err != nil {
		t.Fatal(err)
	}
	if got := s.Poll(dc).State; got != PollDenied {
		t.Fatalf("poll = %s, want access_denied", got)
	}

	dc, req, _ = s.CreateRequest("b", "ip", "")
	tok, _ := s.Approve(req.UserCode, time.Hour, "renamed", nil)
	key := s.Poll(dc).APIKey
	if tok.Name != "renamed" {
		t.Fatalf("name = %q", tok.Name)
	}
	ok, err := s.Revoke(tok.ID)
	if !ok || err != nil {
		t.Fatalf("revoke = %v, %v", ok, err)
	}
	if _, ok = s.Authenticate(key); ok {
		t.Fatal("revoked key accepted")
	}

	// A key approved but never picked up is revoked when its code expires.
	_, req, _ = s.CreateRequest("c", "ip2", "")
	if _, err = s.Approve(req.UserCode, time.Hour, "", nil); err != nil {
		t.Fatal(err)
	}
	clk.add(CodeTTL)
	s.Pending() // any code operation prunes
	if n := len(s.Tokens()); n != 0 {
		t.Fatalf("unclaimed key kept (%d)", n)
	}
}

func TestPendingLimits(t *testing.T) {
	s, clk, _ := newTestStore(t)
	for i := range maxPendingPerIP {
		if _, _, err := s.CreateRequest("x", "same", ""); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, _, err := s.CreateRequest("x", "same", ""); err != ErrTooManyPending {
		t.Fatalf("per-IP limit err = %v", err)
	}
	for i := 0; len(s.Pending()) < maxPending; i++ {
		if _, _, err := s.CreateRequest("x", "ip-"+string(rune('a'+i)), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.CreateRequest("x", "fresh", ""); err != ErrTooManyPending {
		t.Fatalf("global limit err = %v", err)
	}
	clk.add(CodeTTL)
	if _, _, err := s.CreateRequest("x", "same", ""); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestProviderOnlyHandlesItsKeys(t *testing.T) {
	enable(t, config.ProxxDeviceAuthConfig{Enabled: true})
	p := provider{}
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	if _, err := p.Authenticate(context.Background(), r); !sdkaccess.IsAuthErrorCode(err, sdkaccess.AuthErrorCodeNotHandled) {
		t.Fatalf("no key: %v", err)
	}
	r.Header.Set("Authorization", "Bearer sk-configured-key")
	if _, err := p.Authenticate(context.Background(), r); !sdkaccess.IsAuthErrorCode(err, sdkaccess.AuthErrorCodeNotHandled) {
		t.Fatalf("foreign key: %v", err)
	}
	r.Header.Set("Authorization", "Bearer "+TokenPrefix+"nope")
	if _, err := p.Authenticate(context.Background(), r); !sdkaccess.IsAuthErrorCode(err, sdkaccess.AuthErrorCodeInvalidCredential) {
		t.Fatalf("unknown temp key: %v", err)
	}
}

// enable swaps in a fresh default store and settings for a test.
func enable(t *testing.T, s config.ProxxDeviceAuthConfig) {
	t.Helper()
	oldStore, oldSettings := defaultStore, settings.Load()
	defaultStore = NewStore(nil)
	settings.Store(&s)
	t.Cleanup(func() {
		defaultStore = oldStore
		settings.Store(oldSettings)
		sdkaccess.UnregisterProvider(ProviderName)
	})
}

func TestHTTPFlowEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	enable(t, config.ProxxDeviceAuthConfig{Enabled: true, PublicURL: "https://ai.example.com/"})
	engine := gin.New()
	RegisterPublicRoutes(engine)

	do := func(method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	w := do(http.MethodGet, LoginPath, "", map[string]string{"Accept": "*/*"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "BASE='https://ai.example.com'") {
		t.Fatalf("script: %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, LoginPath, "", map[string]string{"Accept": "text/html"})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-") || strings.Contains(w.Body.String(), "{{NONCE}}") {
		t.Fatalf("login page: %d", w.Code)
	}

	w = do(http.MethodPost, CodePath, `{"name":"work laptop"}`, nil)
	if w.Code != 200 {
		t.Fatalf("code: %d %s", w.Code, w.Body.String())
	}
	var code struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URI        string `json:"verification_uri_complete"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &code); err != nil {
		t.Fatal(err)
	}
	if code.URI != "https://ai.example.com/proxx/approve?code="+code.UserCode {
		t.Fatalf("uri %q", code.URI)
	}
	w = do(http.MethodPost, TokenPath, `{"device_code":"`+code.DeviceCode+`"}`, nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), PollPending) {
		t.Fatalf("pending poll: %d %s", w.Code, w.Body.String())
	}
	if _, err := ApproveCode(code.UserCode, 10_000, "", nil); err != nil {
		t.Fatal(err)
	}
	w = do(http.MethodPost, TokenPath, "device_code="+code.DeviceCode, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if w.Code != 200 {
		t.Fatalf("token: %d %s", w.Code, w.Body.String())
	}
	var tok struct {
		APIKey    string `json:"api_key"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresIn > config.DefaultProxxDeviceAuthMaxTTLHours*3600 {
		t.Fatalf("ttl not capped: %d", tok.ExpiresIn)
	}

	// The issued key authenticates through an access manager alongside a configured key.
	Register(&config.Config{Proxx: config.ProxxConfig{DeviceAuth: Settings()}})
	mgr := sdkaccess.NewManager()
	mgr.SetProviders([]sdkaccess.Provider{provider{}})
	r := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	r.Header.Set("X-Api-Key", tok.APIKey)
	res, authErr := mgr.Authenticate(context.Background(), r)
	if authErr != nil || res.Provider != ProviderName || res.Metadata["device_name"] != "work laptop" {
		t.Fatalf("auth = %+v, %v", res, authErr)
	}

	// Disabled: every public endpoint is a 404 and keys stop working.
	settings.Store(&config.ProxxDeviceAuthConfig{})
	if w = do(http.MethodPost, CodePath, `{}`, nil); w.Code != 404 {
		t.Fatalf("disabled code endpoint: %d", w.Code)
	}
	if _, authErr = mgr.Authenticate(context.Background(), r); authErr == nil {
		t.Fatal("key accepted while disabled")
	}
}

func TestRegisterOnlyWhenEnabled(t *testing.T) {
	enable(t, config.ProxxDeviceAuthConfig{})
	has := func() bool {
		for _, p := range sdkaccess.RegisteredProviders() {
			if p.Identifier() == ProviderName {
				return true
			}
		}
		return false
	}
	Register(&config.Config{})
	if has() {
		t.Fatal("registered while disabled (would turn open access into 401s)")
	}
	Register(&config.Config{Proxx: config.ProxxConfig{DeviceAuth: config.ProxxDeviceAuthConfig{Enabled: true}}})
	if !has() {
		t.Fatal("not registered when enabled")
	}
	Register(&config.Config{})
	if has() {
		t.Fatal("still registered after disable")
	}
}

func TestBaseURLRejectsUnsafeHost(t *testing.T) {
	enable(t, config.ProxxDeviceAuthConfig{Enabled: true})
	r := httptest.NewRequest(http.MethodGet, "/proxx/login", nil)
	r.Host = "ai.example.com"
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := BaseURL(r); got != "https://ai.example.com" {
		t.Fatalf("base = %q", got)
	}
	r.Header.Del("X-Forwarded-Proto")
	r.TLS = &tls.ConnectionState{} // what proxx's buffered conn reports for plain HTTP
	if got := BaseURL(r); got != "http://ai.example.com" {
		t.Fatalf("plain base = %q", got)
	}
	r.Host = "evil.com';rm -rf ~;'"
	if got := BaseURL(r); got != "" {
		t.Fatalf("unsafe host accepted: %q", got)
	}
}
