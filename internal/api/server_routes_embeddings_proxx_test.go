package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func newEmbeddingsTestServer(t *testing.T, upstreamURL string) *Server {
	t.Helper()
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{APIKeys: []string{"test-key"}}}
	cfg.Proxx.Embeddings.Providers = []proxyconfig.ProxxEmbeddingsProvider{{
		Name:    "deepinfra",
		BaseURL: upstreamURL,
		APIKeys: []string{"up-key"},
		Models:  []proxyconfig.ProxxEmbeddingsModel{{Name: "Qwen/Qwen3-Embedding-8B", Alias: "proxx-test-embed-alias"}},
	}}
	return newTestServerWithConfig(t, cfg)
}

func TestProxxEmbeddingsRouteRequiresClientKey(t *testing.T) {
	hits := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[],"model":"Qwen/Qwen3-Embedding-8B","usage":{"prompt_tokens":1,"total_tokens":1}}`)
	}))
	t.Cleanup(up.Close)
	s := newEmbeddingsTestServer(t, up.URL)

	post := func(key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(`{"model":"proxx-test-embed-alias","input":"x"}`))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		s.engine.ServeHTTP(rec, req)
		return rec
	}
	for _, key := range []string{"", "wrong-key"} {
		if rec := post(key); rec.Code != http.StatusUnauthorized {
			t.Fatalf("key %q: status %d body %s", key, rec.Code, rec.Body)
		}
	}
	if hits != 0 {
		t.Fatalf("unauthenticated request reached upstream")
	}
	if rec := post("test-key"); rec.Code != http.StatusOK || hits != 1 {
		t.Fatalf("status %d hits %d body %s", rec.Code, hits, rec.Body)
	}
}

func TestProxxEmbeddingModelsNotListed(t *testing.T) {
	s := newEmbeddingsTestServer(t, "http://127.0.0.1:1")
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if body := rec.Body.String(); strings.Contains(body, "proxx-test-embed-alias") || strings.Contains(body, "Qwen3-Embedding") {
		t.Fatalf("embedding model listed in /v1/models: %s", body)
	}
}
