package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const passthroughTestConfig = `port: 8317
api-keys: [client]
remote-management: {secret-key: test-password}
# proxx section comment
proxx:
  decisions:
    typesafe:
      api-keys: ["ts-key-0001-aaaa-zzzz"] # typesafe keys comment
  embeddings:
    providers:
      - name: deepinfra
        base-url: https://api.deepinfra.com/v1/openai
        api-keys: ["di-key-1111-bbbb-yyyy", "di-key-2222-cccc-xxxx"]
        models:
          - name: Qwen/Qwen3-Embedding-8B
            alias: qwen3-embed-8b
`

type passthroughHarness struct {
	t    *testing.T
	path string
	s    *Server
}

func newPassthroughHarness(t *testing.T) *passthroughHarness {
	t.Helper()
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(passthroughTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthDir = t.TempDir()
	h := management.NewHandler(cfg, path, nil)
	h.SetLocalPassword("test-password")
	s := &Server{cfg: cfg, engine: gin.New(), mgmt: h}
	s.managementRoutesEnabled.Store(true)
	s.registerManagementRoutes()
	return &passthroughHarness{t: t, path: path, s: s}
}

func (p *passthroughHarness) do(method, path, password, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1234"
	if password != "" {
		req.Header.Set("Authorization", "Bearer "+password)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.s.engine.ServeHTTP(rec, req)
	return rec
}

func (p *passthroughHarness) ok(method, path, body string, out any) {
	p.t.Helper()
	rec := p.do(method, path, "test-password", body)
	if rec.Code != http.StatusOK {
		p.t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			p.t.Fatal(err)
		}
	}
}

func (p *passthroughHarness) reload() *config.Config {
	p.t.Helper()
	cfg, err := config.LoadConfig(p.path)
	if err != nil {
		p.t.Fatal(err)
	}
	return cfg
}

type maskedKey struct {
	ID     string `json:"id"`
	Masked string `json:"masked"`
}

type embeddingsView struct {
	Providers []struct {
		Name    string      `json:"name"`
		BaseURL string      `json:"base-url"`
		APIKeys []maskedKey `json:"api-keys"`
		Models  []struct {
			Name  string `json:"name"`
			Alias string `json:"alias"`
		} `json:"models"`
	} `json:"providers"`
}

type decisionsView struct {
	TypeSafe struct {
		BaseURL        string      `json:"base-url"`
		DefaultBaseURL string      `json:"default-base-url"`
		APIKeys        []maskedKey `json:"api-keys"`
	} `json:"typesafe"`
	OpenAI struct {
		BaseURL string      `json:"base-url"`
		APIKeys []maskedKey `json:"api-keys"`
	} `json:"openai"`
}

func TestProxxPassthroughKeysRequireManagementAuth(t *testing.T) {
	// Each route gets its own handler: repeated failures from one IP trigger the management ban.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v8/management/proxx/decisions"},
		{http.MethodPut, "/v8/management/proxx/decisions"},
		{http.MethodGet, "/v8/management/proxx/embeddings"},
		{http.MethodPut, "/v8/management/proxx/embeddings"},
	} {
		p := newPassthroughHarness(t)
		for _, password := range []string{"", "wrong"} {
			if rec := p.do(tc.method, tc.path, password, `{"providers":[],"typesafe":{"api-keys":[]}}`); rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s with %q: %d %s", tc.method, tc.path, password, rec.Code, rec.Body)
			}
		}
		cfg := p.reload()
		if len(cfg.Proxx.Embeddings.Providers) != 1 || len(cfg.Proxx.Decisions.TypeSafe.APIKeys) != 1 {
			t.Fatalf("unauthenticated write changed config: %+v", cfg.Proxx)
		}
	}
}

func TestProxxDecisionsKeysMaskedAndEdited(t *testing.T) {
	p := newPassthroughHarness(t)
	var view decisionsView
	p.ok(http.MethodGet, "/v8/management/proxx/decisions", "", &view)
	if len(view.TypeSafe.APIKeys) != 1 || view.TypeSafe.APIKeys[0].Masked != "ts-k...zzzz" || view.TypeSafe.APIKeys[0].ID == "" ||
		view.TypeSafe.DefaultBaseURL != "https://api.typesafe.ai" || len(view.OpenAI.APIKeys) != 0 {
		t.Fatalf("view = %+v", view)
	}
	rec := p.do(http.MethodGet, "/v8/management/proxx/decisions", "test-password", "")
	if strings.Contains(rec.Body.String(), "ts-key-0001-aaaa-zzzz") {
		t.Fatalf("raw key leaked: %s", rec.Body)
	}
	keepID := view.TypeSafe.APIKeys[0].ID

	// Keep the TypeSafe key, add one; set OpenAI base-url and key.
	body := `{"typesafe":{"api-keys":[{"id":"` + keepID + `"},{"key":"ts-key-new-9999-qqqq"}]},
		"openai":{"base-url":"https://example.test/v1","api-keys":[{"key":"sk-openai-key-1234"}]}}`
	p.ok(http.MethodPut, "/v8/management/proxx/decisions", body, &view)
	if len(view.TypeSafe.APIKeys) != 2 || view.TypeSafe.APIKeys[0].ID != keepID || view.OpenAI.BaseURL != "https://example.test/v1" {
		t.Fatalf("after write = %+v", view)
	}
	cfg := p.reload()
	if got := cfg.Proxx.Decisions.TypeSafe.APIKeys; len(got) != 2 || got[0] != "ts-key-0001-aaaa-zzzz" || got[1] != "ts-key-new-9999-qqqq" {
		t.Fatalf("stored typesafe keys = %v", got)
	}
	if got := cfg.Proxx.Decisions.OpenAI.APIKeys; len(got) != 1 || got[0] != "sk-openai-key-1234" {
		t.Fatalf("stored openai keys = %v", got)
	}
	raw, _ := os.ReadFile(p.path)
	if !strings.Contains(string(raw), "# proxx section comment") {
		t.Fatalf("comments lost:\n%s", raw)
	}

	// Remove the original key; omitting openai leaves it unchanged.
	newID := view.TypeSafe.APIKeys[1].ID
	p.ok(http.MethodPut, "/v8/management/proxx/decisions", `{"typesafe":{"api-keys":[{"id":"`+newID+`"}]}}`, &view)
	cfg = p.reload()
	if got := cfg.Proxx.Decisions.TypeSafe.APIKeys; len(got) != 1 || got[0] != "ts-key-new-9999-qqqq" {
		t.Fatalf("after remove = %v", got)
	}
	if got := cfg.Proxx.Decisions.OpenAI.APIKeys; len(got) != 1 {
		t.Fatalf("omitted vendor changed: %v", got)
	}

	// Clearing a field persists (the generic merge alone would keep the old value).
	p.ok(http.MethodPut, "/v8/management/proxx/decisions", `{"openai":{"base-url":"","api-keys":[]}}`, &view)
	cfg = p.reload()
	if cfg.Proxx.Decisions.OpenAI.BaseURL != "" || len(cfg.Proxx.Decisions.OpenAI.APIKeys) != 0 || len(cfg.Proxx.Decisions.TypeSafe.APIKeys) != 1 {
		t.Fatalf("after clearing openai = %+v", cfg.Proxx.Decisions)
	}
	if raw, _ := os.ReadFile(p.path); !strings.Contains(string(raw), "# proxx section comment") {
		t.Fatalf("comments lost:\n%s", raw)
	}

	for _, bad := range []string{
		`{"typesafe":{"api-keys":[{"id":"nope"}]}}`,
		`{"typesafe":{"api-keys":[{"key":"ts-k...qqqq"}]}}`,
		`{"typesafe":{"api-keys":[{}]}}`,
		`{"openai":{"base-url":"ftp://x"}}`,
	} {
		if rec := p.do(http.MethodPut, "/v8/management/proxx/decisions", "test-password", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	if got := p.reload().Proxx.Decisions.TypeSafe.APIKeys; len(got) != 1 || got[0] != "ts-key-new-9999-qqqq" {
		t.Fatalf("rejected write changed keys: %v", got)
	}
}

func TestProxxEmbeddingsKeysMaskedAndEdited(t *testing.T) {
	p := newPassthroughHarness(t)
	var view embeddingsView
	p.ok(http.MethodGet, "/v8/management/proxx/embeddings", "", &view)
	if len(view.Providers) != 1 || len(view.Providers[0].APIKeys) != 2 || view.Providers[0].APIKeys[0].Masked != "di-k...yyyy" ||
		view.Providers[0].Models[0].Alias != "qwen3-embed-8b" {
		t.Fatalf("view = %+v", view)
	}
	keep := view.Providers[0].APIKeys[1].ID // keep the second key, drop the first

	body := `{"providers":[
		{"name":"deepinfra","base-url":"https://api.deepinfra.com/v1/openai","api-keys":[{"id":"` + keep + `"},{"key":"di-key-3333-dddd-wwww"}],
		 "models":[{"name":"Qwen/Qwen3-Embedding-8B","alias":"qwen3-embed-8b"},{"name":"BAAI/bge-m3"}]},
		{"name":"backup","base-url":"https://backup.test/v1","api-keys":[{"key":"bk-key-4444-eeee-vvvv"}],
		 "models":[{"name":"qwen3-8b","alias":"qwen3-embed-8b"}]}]}`
	p.ok(http.MethodPut, "/v8/management/proxx/embeddings", body, &view)
	if len(view.Providers) != 2 || view.Providers[0].APIKeys[0].ID != keep {
		t.Fatalf("after write = %+v", view)
	}
	cfg := p.reload()
	got := cfg.Proxx.Embeddings.Providers
	if len(got) != 2 || len(got[0].APIKeys) != 2 || got[0].APIKeys[0] != "di-key-2222-cccc-xxxx" || got[0].APIKeys[1] != "di-key-3333-dddd-wwww" ||
		len(got[0].Models) != 2 || got[0].Models[1].ClientAlias() != "BAAI/bge-m3" || got[1].APIKeys[0] != "bk-key-4444-eeee-vvvv" {
		t.Fatalf("stored = %+v", got)
	}
	raw, _ := os.ReadFile(p.path)
	if strings.Contains(string(raw), "...") {
		t.Fatalf("masked key stored:\n%s", raw)
	}

	for name, bad := range map[string]string{
		"empty base-url":  `{"providers":[{"name":"x","base-url":"","models":[]}]}`,
		"duplicate alias": `{"providers":[{"name":"x","base-url":"https://x.test","models":[{"name":"a","alias":"same"},{"name":"b","alias":"same"}]}]}`,
		"alias = name":    `{"providers":[{"name":"x","base-url":"https://x.test","models":[{"name":"a"},{"name":"b","alias":"a"}]}]}`,
		"empty name":      `{"providers":[{"name":"","base-url":"https://x.test"}]}`,
		"dup provider":    `{"providers":[{"name":"x","base-url":"https://x.test"},{"name":"X","base-url":"https://y.test"}]}`,
		"empty model":     `{"providers":[{"name":"x","base-url":"https://x.test","models":[{"name":""}]}]}`,
		"unknown key id":  `{"providers":[{"name":"x","base-url":"https://x.test","api-keys":[{"id":"zzz"}]}]}`,
		"masked key":      `{"providers":[{"name":"x","base-url":"https://x.test","api-keys":[{"key":"di-k...xxxx"}]}]}`,
		"missing list":    `{}`,
	} {
		if rec := p.do(http.MethodPut, "/v8/management/proxx/embeddings", "test-password", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if got := p.reload().Proxx.Embeddings.Providers; len(got) != 2 {
		t.Fatalf("rejected write changed config: %+v", got)
	}

	// Dropping an alias persists.
	body = `{"providers":[{"name":"deepinfra","base-url":"https://api.deepinfra.com/v1/openai","api-keys":[{"id":"` + keep + `"}],
		 "models":[{"name":"Qwen/Qwen3-Embedding-8B"}]}]}`
	p.ok(http.MethodPut, "/v8/management/proxx/embeddings", body, &view)
	if got := p.reload().Proxx.Embeddings.Providers; len(got) != 1 || got[0].Models[0].Alias != "" || len(got[0].APIKeys) != 1 {
		t.Fatalf("after dropping alias = %+v", got)
	}

	// An empty list removes every provider.
	p.ok(http.MethodPut, "/v8/management/proxx/embeddings", `{"providers":[]}`, &view)
	if got := p.reload().Proxx.Embeddings.Providers; len(got) != 0 {
		t.Fatalf("after clear = %+v", got)
	}
}
