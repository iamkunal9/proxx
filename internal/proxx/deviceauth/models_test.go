package deviceauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func TestModelAllowed(t *testing.T) {
	cases := []struct {
		patterns []string
		model    string
		want     bool
	}{
		{nil, "anything", true},
		{[]string{"claude-sonnet-5-5"}, "claude-sonnet-5-5", true},
		{[]string{"claude-sonnet-5-5"}, "Claude-Sonnet-5-5(high)", true}, // case and thinking suffix
		{[]string{"claude-sonnet-5-5"}, "claude-opus-5-5", false},
		{[]string{"claude-*"}, "claude-opus-5-5", true},
		{[]string{"claude-*"}, "gpt-6", false},
		{[]string{"*"}, "gpt-6", true},
		{[]string{"auto"}, "", false},
	}
	for _, c := range cases {
		if got := ModelAllowed(c.patterns, c.model); got != c.want {
			t.Errorf("ModelAllowed(%v, %q) = %v, want %v", c.patterns, c.model, got, c.want)
		}
	}
	if got := NormalizeModels([]string{" a ", "A", "", "b"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("NormalizeModels = %v", got)
	}
}

// issue creates and delivers a key from the default store.
func issue(t *testing.T, models []string) (string, Token) {
	t.Helper()
	dc, req, err := defaultStore.CreateRequest("t", "ip-"+time.Now().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := defaultStore.Approve(req.UserCode, time.Hour, "", models)
	if err != nil {
		t.Fatal(err)
	}
	return defaultStore.Poll(dc).APIKey, tok
}

func TestCheckModelAndUpdate(t *testing.T) {
	enable(t, config.ProxxDeviceAuthConfig{Enabled: true})
	key, tok := issue(t, []string{"claude-*", "auto"})
	ctx := coreusage.WithAPIKey(context.Background(), key)

	if err := CheckModel(ctx, "claude-opus-5-5"); err != nil {
		t.Fatalf("allowed model: %v", err)
	}
	var denied *ModelNotAllowedError
	if err := CheckModel(ctx, "gpt-6"); !errors.As(err, &denied) || denied.StatusCode() != http.StatusForbidden {
		t.Fatalf("disallowed model: %v", err)
	}
	if err := CheckModel(WithModelChecked(ctx), "gpt-6"); err != nil {
		t.Fatalf("group member re-check: %v", err)
	}
	if err := CheckModel(coreusage.WithAPIKey(context.Background(), "sk-configured"), "gpt-6"); err != nil {
		t.Fatalf("configured key: %v", err)
	}

	if _, ok, err := defaultStore.UpdateModels(tok.ID, nil); !ok || err != nil {
		t.Fatalf("update: %v %v", ok, err)
	}
	if err := CheckModel(ctx, "gpt-6"); err != nil {
		t.Fatalf("after widening to all models: %v", err)
	}

	if ok, _ := defaultStore.Revoke(tok.ID); !ok {
		t.Fatal("revoke failed")
	}
	if err := CheckModel(ctx, "claude-opus-5-5"); err == nil {
		t.Fatal("revoked key passed the model check")
	}
}

func TestRestrictedKeyEndpointAllowlist(t *testing.T) {
	enable(t, config.ProxxDeviceAuthConfig{Enabled: true})
	restricted, _ := issue(t, []string{"claude-*"})
	open, _ := issue(t, nil)
	auth := func(key, path string) *sdkaccess.AuthError {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		_, err := provider{}.Authenticate(context.Background(), r)
		return err
	}
	for _, p := range []string{"/v1/messages", "/v1/messages/count_tokens", "/v1/chat/completions", "/v1/responses",
		"/backend-api/codex/responses/compact", "/v1beta/models/gemini-3:generateContent", "/v1/models"} {
		if err := auth(restricted, p); err != nil {
			t.Errorf("restricted key on %s: %v", p, err)
		}
	}
	for _, p := range []string{"/v1/realtime", "/v1/live", "/v1/alpha/search", "/muse-code/search", "/openai/v1/videos", "/v1/messagesX"} {
		err := auth(restricted, p)
		if err == nil || err.HTTPStatusCode() != http.StatusForbidden {
			t.Errorf("restricted key on %s: %v, want 403", p, err)
		}
		if err = auth(open, p); err != nil {
			t.Errorf("unrestricted key on %s: %v", p, err)
		}
	}
}

func TestFilterModelList(t *testing.T) {
	body := []byte(`{"object":"list","data":[{"id":"model-a","pricing":{"input":1}},{"id":"model-b"},{"id":"claude-fable-5-dd-c-ledom"},{"id":"claude-opus-5-5"}],"has_more":false}`)
	got := string(filterModelList(body, []string{"model-a", "model-c", "claude-*"}))
	want := `{"object":"list","data":[{"id":"model-a","pricing":{"input":1}},{"id":"claude-fable-5-dd-c-ledom"},{"id":"claude-opus-5-5"}],"has_more":false}`
	if got != want {
		t.Fatalf("filtered\n got %s\nwant %s", got, want)
	}
	if got := string(filterModelList([]byte(`{"error":"x"}`), []string{"a"})); got != `{"error":"x"}` {
		t.Fatalf("non-list body changed: %s", got)
	}
}
