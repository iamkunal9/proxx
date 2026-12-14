package deviceauth

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// Model scoping. A temporary key with a non-empty Models list may only run those models. The check
// runs at the top of every execution in the auth manager (Execute, ExecuteStream, ExecuteCount),
// which covers every protocol that routes through it. Routes that pick credentials on their own are
// closed to restricted keys by restrictedPathAllowed.

const maxModels = 100

// ModelNotAllowedError is returned when a restricted key asks for a model outside its list.
type ModelNotAllowedError struct{ Model string }

func (e *ModelNotAllowedError) Error() string {
	return fmt.Sprintf("this temporary key may not use model %q", e.Model)
}

// StatusCode is the HTTP status for the error (403).
func (e *ModelNotAllowedError) StatusCode() int { return http.StatusForbidden }

type modelCheckedKey struct{}

// WithModelChecked marks ctx as already checked, so model-group members (re-entering Execute with
// a member model) are not checked against the list again: allowing a group allows its members.
func WithModelChecked(ctx context.Context) context.Context {
	return context.WithValue(ctx, modelCheckedKey{}, true)
}

// CheckModel returns a *ModelNotAllowedError when ctx's client key is a restricted temporary key
// that may not use model. Other keys always pass.
func CheckModel(ctx context.Context, model string) error {
	if ctx == nil {
		return nil
	}
	if checked, _ := ctx.Value(modelCheckedKey{}).(bool); checked {
		return nil
	}
	return CheckModelForKey(coreusage.APIKeyFromContext(ctx), model)
}

// CheckModelForKey is CheckModel for an explicit client key.
func CheckModelForKey(key, model string) error {
	if !strings.HasPrefix(key, TokenPrefix) {
		return nil
	}
	models, ok := defaultStore.modelsFor(key)
	if !ok {
		return &ModelNotAllowedError{Model: model} // revoked or expired mid-request
	}
	if ModelAllowed(models, model) {
		return nil
	}
	return &ModelNotAllowedError{Model: model}
}

// ModelAllowed reports whether model matches the list: empty means all models; entries match
// case-insensitively, exactly or by prefix with a trailing "*" ("claude-*"); "*" matches all.
// A thinking suffix ("model(high)") is ignored.
func ModelAllowed(patterns []string, model string) bool {
	if len(patterns) == 0 {
		return true
	}
	base := strings.ToLower(strings.TrimSpace(thinking.ParseSuffix(strings.TrimSpace(model)).ModelName))
	if base == "" {
		return false
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(base, prefix) {
				return true
			}
			continue
		}
		if p == base {
			return true
		}
	}
	return false
}

// NormalizeModels trims, drops empties and duplicates, and caps the list.
func NormalizeModels(models []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(models))
	for _, m := range models {
		m = cleanText(m, 128)
		if m == "" || seen[strings.ToLower(m)] {
			continue
		}
		seen[strings.ToLower(m)] = true
		out = append(out, m)
		if len(out) == maxModels {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// restrictedPaths are the client routes whose executions go through the auth manager (or check
// the model themselves), so model scoping holds on them. Restricted keys get 403 elsewhere
// (realtime/live, alpha search, muse-code, tunnel, video, ...).
var restrictedPaths = []string{
	"/v1/models",
	"/v1/chat/completions",
	"/v1/completions",
	"/v1/messages",
	"/v1/responses",
	"/v1/images/generations",
	"/v1/images/edits",
	"/v1/audio/speech",
	"/v1/systemone",
	"/v1/decisions",
	"/backend-api/codex/responses",
	"/v1beta/models",
}

// restrictedPathAllowed reports whether path is one of restrictedPaths or below it.
func restrictedPathAllowed(path string) bool {
	for _, p := range restrictedPaths {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}
