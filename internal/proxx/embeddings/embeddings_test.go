package embeddings

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/pricing"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

type fakeClock struct{ t time.Time }

func withClock(t *testing.T) *fakeClock {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	prev := nowFunc
	nowFunc = func() time.Time { return clk.t }
	t.Cleanup(func() { nowFunc = prev })
	return clk
}

// upstream is a fake OpenAI-compatible embeddings server. statuses are returned in order (the
// last one repeats); every call records the key and body it received.
type upstream struct {
	srv      *httptest.Server
	mu       sync.Mutex
	statuses []int
	headers  map[int]http.Header
	response string
	keys     []string
	bodies   []string
	paths    []string
}

func newUpstream(t *testing.T, statuses ...int) *upstream {
	t.Helper()
	u := &upstream{statuses: statuses, headers: map[int]http.Header{},
		response: `{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,-0.2]}],"model":"Qwen/Qwen3-Embedding-8B","usage":{"prompt_tokens":7,"total_tokens":7}}`}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.keys = append(u.keys, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		u.bodies = append(u.bodies, string(body))
		u.paths = append(u.paths, r.URL.Path)
		status := http.StatusOK
		if len(u.statuses) > 0 {
			status = u.statuses[0]
			if len(u.statuses) > 1 {
				u.statuses = u.statuses[1:]
			}
		}
		hdr := u.headers[status]
		resp := u.response
		u.mu.Unlock()
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "upstream=1")
		w.WriteHeader(status)
		if status != http.StatusOK {
			_, _ = io.WriteString(w, `{"error":{"message":"status `+http.StatusText(status)+`"}}`)
			return
		}
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) calls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.keys)
}

type harness struct {
	engine  *gin.Engine
	cfg     *config.Config
	mu      sync.Mutex
	records []usage.Record
}

func newHarness(t *testing.T, providers ...config.ProxxEmbeddingsProvider) *harness {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := &harness{engine: gin.New(), cfg: &config.Config{}}
	h.cfg.Proxx.Embeddings.Providers = providers
	prev := publishFn
	publishFn = func(_ context.Context, r usage.Record) {
		h.mu.Lock()
		h.records = append(h.records, r)
		h.mu.Unlock()
	}
	t.Cleanup(func() { publishFn = prev })
	pools = newPool()
	h.engine.POST(Route, NewHandler(func() *config.Config { return h.cfg }))
	return h
}

func (h *harness) post(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, Route, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-key")
	rec := httptest.NewRecorder()
	h.engine.ServeHTTP(rec, req)
	return rec
}

func provider(name, baseURL string, keys []string, models ...config.ProxxEmbeddingsModel) config.ProxxEmbeddingsProvider {
	return config.ProxxEmbeddingsProvider{Name: name, BaseURL: baseURL, APIKeys: keys, Models: models}
}

var qwen = config.ProxxEmbeddingsModel{Name: "Qwen/Qwen3-Embedding-8B", Alias: "qwen3-embed-8b"}

func bodyModel(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("upstream body %q: %v", body, err)
	}
	return m
}

func TestStringAndArrayInputRewriteAlias(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	h := newHarness(t, provider("deepinfra", up.srv.URL+"/v1/openai/", []string{"k1"}, qwen))

	for _, body := range []string{
		`{"model":"qwen3-embed-8b","input":"hello world","dimensions":256,"user":"u1"}`,
		`{"model":"qwen3-embed-8b","input":["a","b"],"encoding_format":"float"}`,
		`{"model":"qwen3-embed-8b","input":[[1,2,3],[4,5]]}`,
	} {
		rec := h.post(body)
		if rec.Code != http.StatusOK || rec.Body.String() != up.response {
			t.Fatalf("status %d body %s", rec.Code, rec.Body)
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("upstream Set-Cookie leaked")
		}
	}
	if up.paths[0] != "/v1/openai/embeddings" || up.keys[0] != "k1" {
		t.Fatalf("path %v keys %v", up.paths, up.keys)
	}
	first := bodyModel(t, up.bodies[0])
	if first["model"] != "Qwen/Qwen3-Embedding-8B" || first["input"] != "hello world" || first["dimensions"] != float64(256) || first["user"] != "u1" {
		t.Fatalf("string input body = %s", up.bodies[0])
	}
	// Only "model" changes; the rest is byte-identical.
	if want := `{"model":"Qwen/Qwen3-Embedding-8B","input":["a","b"],"encoding_format":"float"}`; up.bodies[1] != want {
		t.Fatalf("array input body = %s", up.bodies[1])
	}
	if want := `{"model":"Qwen/Qwen3-Embedding-8B","input":[[1,2,3],[4,5]]}`; up.bodies[2] != want {
		t.Fatalf("token input body = %s", up.bodies[2])
	}
}

func TestAliasDefaultsToName(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	h := newHarness(t, provider("p", up.srv.URL, []string{"k"}, config.ProxxEmbeddingsModel{Name: "text-embedding-3-small"}))
	if rec := h.post(`{"model":"text-embedding-3-small","input":"x"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if bodyModel(t, up.bodies[0])["model"] != "text-embedding-3-small" {
		t.Fatalf("body = %s", up.bodies[0])
	}
}

func TestBase64Passthrough(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	up.response = `{"object":"list","data":[{"object":"embedding","index":0,"embedding":"zczMPc3MTL4="}],"model":"Qwen/Qwen3-Embedding-8B","usage":{"prompt_tokens":2,"total_tokens":2}}`
	h := newHarness(t, provider("p", up.srv.URL, []string{"k"}, qwen))
	rec := h.post(`{"model":"qwen3-embed-8b","input":"x","encoding_format":"base64"}`)
	if rec.Code != http.StatusOK || rec.Body.String() != up.response {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if bodyModel(t, up.bodies[0])["encoding_format"] != "base64" {
		t.Fatalf("encoding_format not forwarded: %s", up.bodies[0])
	}
}

func TestKeyRotationOn429WithRetryAfter(t *testing.T) {
	clk := withClock(t)
	up := newUpstream(t, http.StatusTooManyRequests, http.StatusOK)
	up.headers[http.StatusTooManyRequests] = http.Header{"Retry-After": {"30"}}
	h := newHarness(t, provider("p", up.srv.URL, []string{"k1", "k2"}, qwen))

	if rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	limited := up.keys[0]
	if len(up.keys) != 2 || up.keys[1] == limited {
		t.Fatalf("keys = %v", up.keys)
	}
	// While cooling, every request uses the other key.
	for i := 0; i < 3; i++ {
		h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	}
	for _, k := range up.keys[1:] {
		if k == limited {
			t.Fatalf("cooling key reused: %v", up.keys)
		}
	}
	// After Retry-After the key is offered again.
	clk.t = clk.t.Add(31 * time.Second)
	before := up.calls()
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	seen := false
	for _, k := range up.keys[before:] {
		seen = seen || k == limited
	}
	if !seen {
		t.Fatalf("key not reused after cooldown: %v", up.keys)
	}
	if len(h.records) == 0 || !h.records[0].Failed || h.records[0].Fail.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("first record = %+v", h.records)
	}
}

func TestAllKeysCoolingReturns429(t *testing.T) {
	clk := withClock(t)
	up := newUpstream(t, http.StatusTooManyRequests)
	up.headers[http.StatusTooManyRequests] = http.Header{"Retry-After": {"20"}}
	h := newHarness(t, provider("p", up.srv.URL, []string{"k1"}, qwen))
	if rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("first: %d", rec.Code)
	}
	clk.t = clk.t.Add(5 * time.Second)
	rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "15" || !strings.Contains(rec.Body.String(), `"rate_limit_error"`) {
		t.Fatalf("status %d retry-after %q body %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	if up.calls() != 1 {
		t.Fatalf("cooling key hit upstream: %d calls", up.calls())
	}
}

func TestAuthFailureCooldown(t *testing.T) {
	clk := withClock(t)
	up := newUpstream(t, http.StatusUnauthorized, http.StatusOK)
	h := newHarness(t, provider("p", up.srv.URL, []string{"bad", "good"}, qwen))
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`) // cursor 0: bad (401) then good
	if up.keys[0] != "bad" || up.keys[1] != "good" {
		t.Fatalf("keys = %v", up.keys)
	}
	clk.t = clk.t.Add(9 * time.Minute)
	for i := 0; i < 3; i++ {
		h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	}
	for _, k := range up.keys[2:] {
		if k == "bad" {
			t.Fatalf("401 key reused within 10 minutes: %v", up.keys)
		}
	}
	clk.t = clk.t.Add(2 * time.Minute)
	before := up.calls()
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	seen := false
	for _, k := range up.keys[before:] {
		seen = seen || k == "bad"
	}
	if !seen {
		t.Fatalf("401 key not retried after 10 minutes: %v", up.keys)
	}
}

func TestFailoverToSecondProviderWithSameAlias(t *testing.T) {
	withClock(t)
	first := newUpstream(t, http.StatusServiceUnavailable)
	second := newUpstream(t)
	h := newHarness(t,
		provider("first", first.srv.URL, []string{"a1"}, qwen),
		provider("second", second.srv.URL, []string{"b1"}, config.ProxxEmbeddingsModel{Name: "qwen-8b-on-second", Alias: "qwen3-embed-8b"}),
	)
	rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	if rec.Code != http.StatusOK || first.calls() != 1 || second.calls() != 1 {
		t.Fatalf("status %d first %d second %d", rec.Code, first.calls(), second.calls())
	}
	if bodyModel(t, second.bodies[0])["model"] != "qwen-8b-on-second" {
		t.Fatalf("second provider body = %s", second.bodies[0])
	}
	if len(h.records) != 2 || h.records[1].Provider != "second" || h.records[1].Model != "qwen-8b-on-second" || h.records[1].Alias != "qwen3-embed-8b" {
		t.Fatalf("records = %+v", h.records)
	}
}

func TestNoFallbackToAnotherAlias(t *testing.T) {
	withClock(t)
	failing := newUpstream(t, http.StatusServiceUnavailable)
	other := newUpstream(t)
	h := newHarness(t,
		provider("first", failing.srv.URL, []string{"a1"}, qwen),
		provider("second", other.srv.URL, []string{"b1"}, config.ProxxEmbeddingsModel{Name: "BAAI/bge-m3", Alias: "bge-m3"}),
	)
	rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if other.calls() != 0 {
		t.Fatalf("fell back to another model: %v", other.bodies)
	}
}

func TestUnknownModel404(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	h := newHarness(t, provider("p", up.srv.URL, []string{"k"}, qwen))
	rec := h.post(`{"model":"Qwen/Qwen3-Embedding-8B","input":"x"}`) // upstream name is not an alias
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"model_not_found"`) || !strings.Contains(rec.Body.String(), `"invalid_request_error"`) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if up.calls() != 0 {
		t.Fatalf("unknown model reached upstream")
	}
	if rec := h.post(`{"input":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing model: %d", rec.Code)
	}
}

func TestNoKeys503(t *testing.T) {
	withClock(t)
	h := newHarness(t, provider("p", "http://127.0.0.1:1", nil, qwen))
	if rec := h.post(`{"model":"qwen3-embed-8b","input":"x"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

func TestBadRequestNotRetried(t *testing.T) {
	withClock(t)
	up := newUpstream(t, http.StatusBadRequest)
	h := newHarness(t, provider("p", up.srv.URL, []string{"k1", "k2"}, qwen))
	if rec := h.post(`{"model":"qwen3-embed-8b","input":""}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
	if up.calls() != 1 {
		t.Fatalf("400 retried: %d calls", up.calls())
	}
}

func TestUsageRecord(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	h := newHarness(t, provider("deepinfra", up.srv.URL, []string{"secret-key-1"}, qwen))
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	if len(h.records) != 1 {
		t.Fatalf("records = %+v", h.records)
	}
	r := h.records[0]
	if r.Provider != "deepinfra" || r.ExecutorType != ExecutorType || r.Model != "Qwen/Qwen3-Embedding-8B" || r.Alias != "qwen3-embed-8b" ||
		r.Failed || r.Detail.InputTokens != 7 || r.Detail.OutputTokens != 0 || r.Detail.TotalTokens != 7 || !r.Detail.TokenBreakdown.Valid() ||
		strings.Contains(r.AuthID, "secret") {
		t.Fatalf("record = %+v", r)
	}
}

// TestPayloadRulesNotApplied pins ADR 0011: like the decision routes (ADR 0008), the embeddings
// passthrough builds no executor payload, so user payload rules are not applied; only "model" is
// rewritten.
func TestPayloadRulesNotApplied(t *testing.T) {
	withClock(t)
	up := newUpstream(t)
	h := newHarness(t, provider("p", up.srv.URL, []string{"k"}, qwen))
	h.cfg.Payload.Override = []config.PayloadRule{{
		Models: []config.PayloadModelRule{{Name: "*"}},
		Params: map[string]any{"dimensions": 999},
	}}
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	if want := `{"model":"Qwen/Qwen3-Embedding-8B","input":"x"}`; up.bodies[0] != want {
		t.Fatalf("body = %s", up.bodies[0])
	}
}

func TestUsageCostFromPricingConfig(t *testing.T) {
	withClock(t)
	price := 0.01
	pricing.Configure(nil, config.ProxxPricingConfig{Catalog: "disabled", Models: []config.ProxxModelPrice{
		{Model: "Qwen/Qwen3-Embedding-8B", Provider: "deepinfra", Input: &price},
	}})
	t.Cleanup(func() { pricing.Configure(nil, config.ProxxPricingConfig{Catalog: "disabled"}) })

	up := newUpstream(t)
	up.response = `{"object":"list","data":[],"model":"Qwen/Qwen3-Embedding-8B","usage":{"prompt_tokens":2000000,"total_tokens":2000000}}`
	h := newHarness(t,
		provider("deepinfra", up.srv.URL, []string{"k"}, qwen),
		provider("other", up.srv.URL, []string{"k"}, config.ProxxEmbeddingsModel{Name: "unpriced-embed"}),
	)
	h.post(`{"model":"qwen3-embed-8b","input":"x"}`)
	h.post(`{"model":"unpriced-embed","input":"x"}`)
	if len(h.records) != 2 {
		t.Fatalf("records = %+v", h.records)
	}
	priced := h.records[0]
	pricing.ApplyCost(context.Background(), &priced)
	cd := priced.Detail.CostDetails
	if cd == nil || cd.FinalCost == nil || *cd.FinalCost != 0.02 {
		t.Fatalf("priced cost = %+v", cd)
	}
	unpriced := h.records[1]
	pricing.ApplyCost(context.Background(), &unpriced)
	if cd := unpriced.Detail.CostDetails; cd == nil || cd.FinalCost != nil || cd.CostSource != pricing.SourceUnknown {
		t.Fatalf("unpriced cost = %+v", cd)
	}
}
