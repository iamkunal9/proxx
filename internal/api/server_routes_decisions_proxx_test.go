package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// gateTestExecutor stands in for an account (e.g. Copilot) that serves Decisions through the
// upstream handler. It records the payload the upstream handler forwarded.
type gateTestExecutor struct {
	provider string
	mu       sync.Mutex
	payloads [][]byte
}

func (e *gateTestExecutor) Identifier() string { return e.provider }

func (e *gateTestExecutor) Execute(_ context.Context, _ *coreauth.Auth, req coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	e.mu.Lock()
	e.payloads = append(e.payloads, append([]byte(nil), req.Payload...))
	e.mu.Unlock()
	return coreexecutor.Response{Payload: []byte(`{"served_by":"account"}`)}, nil
}

func (e *gateTestExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	return nil, io.ErrUnexpectedEOF
}

func (e *gateTestExecutor) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return a, nil
}

func (e *gateTestExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, io.ErrUnexpectedEOF
}

func (e *gateTestExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func (e *gateTestExecutor) calls() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([][]byte(nil), e.payloads...)
}

type gateTestOpenAI struct {
	srv   *httptest.Server
	mu    sync.Mutex
	hits  int
	auths []string
}

func newGateTestOpenAI(t *testing.T) *gateTestOpenAI {
	t.Helper()
	m := &gateTestOpenAI{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		m.mu.Lock()
		m.hits++
		m.auths = append(m.auths, r.Header.Get("Authorization"))
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"gpt-6-luna-2026-11-01","answers":{},"usage":{"input_tokens":3,"output_tokens":0,"total_tokens":3}}`)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *gateTestOpenAI) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hits
}

const gateAccountModel = "gate-test-luna-decisions"

func newGateTestServer(t *testing.T, openAIBase string, keys ...string) (*Server, *gateTestExecutor) {
	t.Helper()
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{APIKeys: []string{"test-key"}}}
	cfg.Proxx.Decisions.OpenAI.BaseURL = openAIBase
	cfg.Proxx.Decisions.OpenAI.APIKeys = keys
	s := newTestServerWithConfig(t, cfg)

	exec := &gateTestExecutor{provider: "gate-test-decisions-provider"}
	manager := s.handlers.AuthManager
	manager.RegisterExecutor(exec)
	a, err := manager.Register(t.Context(), &coreauth.Auth{ID: t.Name() + "/account", Provider: exec.provider, Status: coreauth.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(a.ID, a.Provider, []*registry.ModelInfo{{ID: gateAccountModel, SupportsDecisions: true}})
	t.Cleanup(func() { reg.UnregisterClient(a.ID) })
	return s, exec
}

func decisionsBody(model string) string {
	return `{"model":"` + model + `","input":"hello","questions":[{"type":"predicate","name":"urgent","instructions":"is it urgent?"}]}`
}

func postDecisions(s *Server, body []byte, encoding string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/decisions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-key")
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	return rec
}

// The gate must be registered before upstream's /v1/decisions route; if the hook moves below
// the routes or upstream drops the route, these requests stop reaching the proxx passthrough.
func TestProxxDecisionsGateRoutesByModel(t *testing.T) {
	openai := newGateTestOpenAI(t)
	s, exec := newGateTestServer(t, openai.srv.URL, "sk-proxx-1")

	// A model no local account publishes goes to the OpenAI API with the proxx key.
	rec := postDecisions(s, []byte(decisionsBody("gpt-6-luna")), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "gpt-6-luna-2026-11-01") {
		t.Fatalf("proxx path: status %d body %s", rec.Code, rec.Body)
	}
	if openai.count() != 1 || openai.auths[0] != "Bearer sk-proxx-1" || len(exec.calls()) != 0 {
		t.Fatalf("proxx path: openai hits %d auths %v account calls %d", openai.count(), openai.auths, len(exec.calls()))
	}

	// A model an account publishes for Decisions goes to upstream's handler with the body intact.
	body := decisionsBody(gateAccountModel)
	rec = postDecisions(s, []byte(body), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"served_by":"account"`) {
		t.Fatalf("account path: status %d body %s", rec.Code, rec.Body)
	}
	if calls := exec.calls(); len(calls) != 1 || !strings.Contains(string(calls[0]), `"name":"urgent"`) {
		t.Fatalf("account path: payloads %q", calls)
	}
	if openai.count() != 1 {
		t.Fatalf("account path must not call OpenAI, hits %d", openai.count())
	}

	// gzip bodies are replayed still encoded; upstream's reader decodes them.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(body))
	_ = zw.Close()
	rec = postDecisions(s, gz.Bytes(), "gzip")
	if rec.Code != http.StatusOK {
		t.Fatalf("gzip account path: status %d body %s", rec.Code, rec.Body)
	}
	if calls := exec.calls(); len(calls) != 2 || !strings.Contains(string(calls[1]), `"name":"urgent"`) {
		t.Fatalf("gzip account path: payloads %q", calls)
	}
}

func TestProxxDecisionsGateWithoutKeysUsesUpstream(t *testing.T) {
	openai := newGateTestOpenAI(t)
	s, exec := newGateTestServer(t, openai.srv.URL)

	rec := postDecisions(s, []byte(decisionsBody("gpt-6-luna")), "")
	if rec.Code != http.StatusNotFound || openai.count() != 0 {
		t.Fatalf("no keys, unknown model: status %d body %s, openai hits %d", rec.Code, rec.Body, openai.count())
	}
	rec = postDecisions(s, []byte(decisionsBody(gateAccountModel)), "")
	if rec.Code != http.StatusOK || len(exec.calls()) != 1 {
		t.Fatalf("no keys, account model: status %d body %s", rec.Code, rec.Body)
	}
}

func TestProxxDecisionsGateFollowsConfigReload(t *testing.T) {
	openai := newGateTestOpenAI(t)
	s, _ := newGateTestServer(t, openai.srv.URL)
	if rec := postDecisions(s, []byte(decisionsBody("gpt-6-luna")), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("before reload: status %d body %s", rec.Code, rec.Body)
	}

	updated := *s.cfg
	updated.Proxx.Decisions.OpenAI.APIKeys = []string{"sk-reloaded"}
	s.UpdateClients(&updated)
	if rec := postDecisions(s, []byte(decisionsBody("gpt-6-luna")), ""); rec.Code != http.StatusOK || openai.count() != 1 {
		t.Fatalf("after adding keys: status %d body %s, openai hits %d", rec.Code, rec.Body, openai.count())
	}

	removed := *s.cfg
	removed.Proxx.Decisions.OpenAI.APIKeys = nil
	s.UpdateClients(&removed)
	if rec := postDecisions(s, []byte(decisionsBody("gpt-6-luna")), ""); rec.Code != http.StatusNotFound || openai.count() != 1 {
		t.Fatalf("after removing keys: status %d body %s, openai hits %d", rec.Code, rec.Body, openai.count())
	}
}

func TestProxxDecisionsGateLeavesOtherRoutesAndSystemOne(t *testing.T) {
	openai := newGateTestOpenAI(t)
	s, _ := newGateTestServer(t, openai.srv.URL, "sk-proxx-1")

	// /v1/systemone is still registered (503 without TypeSafe keys, not 404).
	req := httptest.NewRequest(http.MethodPost, "/v1/systemone", strings.NewReader(`{"model":"jev-latest"}`))
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "typesafe") {
		t.Fatalf("systemone: status %d body %s", rec.Code, rec.Body)
	}

	// Client auth still runs before the gate.
	req = httptest.NewRequest(http.MethodPost, "/v1/decisions", strings.NewReader(decisionsBody("gpt-6-luna")))
	rec = httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || openai.count() != 0 {
		t.Fatalf("unauthenticated: status %d, openai hits %d", rec.Code, openai.count())
	}
}
