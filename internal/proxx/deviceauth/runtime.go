package deviceauth

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	log "github.com/sirupsen/logrus"
)

// ProviderName identifies issued temporary keys in the access manager and in usage records.
const ProviderName = "proxx-device"

var (
	defaultStore = NewStore(nil)
	settings     atomic.Pointer[config.ProxxDeviceAuthConfig]
	loadMu       sync.Mutex
	loadedPath   string
)

// Default returns the process-wide store.
func Default() *Store { return defaultStore }

// Settings returns the current proxx.device-auth config.
func Settings() config.ProxxDeviceAuthConfig {
	if s := settings.Load(); s != nil {
		return *s
	}
	return config.ProxxDeviceAuthConfig{}
}

// Enabled reports whether the device flow is on.
func Enabled() bool { return Settings().Enabled }

// Register registers the access provider when proxx.device-auth.enabled is set and removes it
// otherwise. It is called wherever upstream registers the inline API key provider (builder and
// access reconcile hooks), so the provider list stays consistent across hot reloads.
func Register(cfg *config.Config) {
	if cfg == nil {
		return
	}
	s := cfg.Proxx.DeviceAuth
	settings.Store(&s)
	if s.Enabled {
		sdkaccess.RegisterProvider(ProviderName, provider{})
		return
	}
	sdkaccess.UnregisterProvider(ProviderName)
}

// ResolveFile returns the token file path: an absolute or config-relative File, or
// proxx-device-tokens.json next to the config file.
func ResolveFile(cfg *config.Config, configPath string) string {
	file := strings.TrimSpace(cfg.Proxx.DeviceAuth.File)
	if file == "" {
		file = DefaultFileName
	}
	if filepath.IsAbs(file) {
		return file
	}
	base := "."
	if configPath != "" {
		base = filepath.Dir(configPath)
	}
	return filepath.Join(base, file)
}

// Configure applies settings and loads the token file when its path changed (Start/Reload).
func Configure(_ context.Context, cfg *config.Config, configPath string) {
	if cfg == nil {
		return
	}
	s := cfg.Proxx.DeviceAuth
	settings.Store(&s)
	path := ResolveFile(cfg, configPath)
	loadMu.Lock()
	defer loadMu.Unlock()
	if path == loadedPath {
		return
	}
	if err := defaultStore.Load(path); err != nil {
		log.WithError(err).Warn("proxx: device auth tokens not loaded")
		return
	}
	loadedPath = path
}

// Shutdown persists last-used times.
func Shutdown() {
	if err := defaultStore.Flush(); err != nil {
		log.WithError(err).Warn("proxx: device auth tokens not saved")
	}
}

// provider accepts issued temporary keys from the same places as the inline API key provider.
// It ignores keys without TokenPrefix, so it never interferes with configured keys.
type provider struct{}

func (provider) Identifier() string { return ProviderName }

func (provider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if r == nil || !Enabled() {
		return nil, sdkaccess.NewNotHandledError()
	}
	candidates := []struct{ value, source string }{
		{bearer(r.Header.Get("Authorization")), "authorization"},
		{r.Header.Get("X-Api-Key"), "x-api-key"},
		{r.Header.Get("X-Goog-Api-Key"), "x-goog-api-key"},
	}
	if r.URL != nil {
		q := r.URL.Query()
		candidates = append(candidates,
			struct{ value, source string }{q.Get("key"), "query-key"},
			struct{ value, source string }{q.Get("auth_token"), "query-auth-token"})
	}
	seen := false
	for _, c := range candidates {
		key := strings.TrimSpace(c.value)
		if !strings.HasPrefix(key, TokenPrefix) {
			continue
		}
		seen = true
		if tok, ok := defaultStore.Authenticate(key); ok {
			if len(tok.Models) > 0 && r.URL != nil && !restrictedPathAllowed(r.URL.Path) {
				return nil, &sdkaccess.AuthError{
					Code:       sdkaccess.AuthErrorCodeDenied,
					Message:    "this temporary key is limited to specific models and cannot use this endpoint",
					StatusCode: http.StatusForbidden,
				}
			}
			return &sdkaccess.Result{
				Provider:  ProviderName,
				Principal: key,
				Metadata: map[string]string{
					"source":          c.source,
					"device_token_id": tok.ID,
					"device_name":     tok.Name,
				},
			}, nil
		}
	}
	if seen {
		return nil, sdkaccess.NewInvalidCredentialError()
	}
	return nil, sdkaccess.NewNotHandledError()
}

func bearer(header string) string {
	parts := strings.SplitN(header, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return parts[1]
	}
	return header
}
