package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/deviceauth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// TestProxxModelAccessDeniesBeforeExecution checks that a restricted temporary key gets a 403
// from every manager entry point before any provider is tried.
func TestProxxModelAccessDeniesBeforeExecution(t *testing.T) {
	deviceauth.Register(&config.Config{Proxx: config.ProxxConfig{DeviceAuth: config.ProxxDeviceAuthConfig{Enabled: true}}})
	t.Cleanup(func() { deviceauth.Register(&config.Config{}) })
	store := deviceauth.Default()
	dc, req, err := store.CreateRequest("test", "model-access-test", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := store.Approve(req.UserCode, time.Hour, "", []string{"allowed-model"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = store.Revoke(tok.ID) })
	ctx := coreusage.WithAPIKey(context.Background(), store.Poll(dc).APIKey)

	m := NewManager(nil, nil, nil)
	want := func(name string, err error) {
		t.Helper()
		var authErr *Error
		if !errors.As(err, &authErr) || authErr.HTTPStatus != http.StatusForbidden || authErr.Code != "model_not_allowed" {
			t.Fatalf("%s: err = %v, want 403 model_not_allowed", name, err)
		}
	}
	denied := cliproxyexecutor.Request{Model: "other-model"}
	_, err = m.Execute(ctx, []string{"openai"}, denied, cliproxyexecutor.Options{})
	want("Execute", err)
	_, err = m.ExecuteCount(ctx, []string{"openai"}, denied, cliproxyexecutor.Options{})
	want("ExecuteCount", err)
	_, err = m.ExecuteStream(ctx, []string{"openai"}, denied, cliproxyexecutor.Options{})
	want("ExecuteStream", err)

	// The allowed model passes the check and fails later for an unrelated reason (no credentials).
	_, err = m.Execute(ctx, []string{"openai"}, cliproxyexecutor.Request{Model: "allowed-model"}, cliproxyexecutor.Options{})
	var authErr *Error
	if errors.As(err, &authErr) && authErr.Code == "model_not_allowed" {
		t.Fatalf("allowed model denied: %v", err)
	}
}
