package config

import "strings"

// ProxxConfig groups the fork-only (proxx) features under the top-level `proxx:` YAML key.
// Keeping every fork feature behind one root keeps upstream merges cheap: upstream never
// touches this file or this key. See docs/proxx/README.md.
type ProxxConfig struct {
	// ModelGroups defines virtual models that fan out to an ordered list of real models
	// across any configured providers, skipping members that are cooling down or failing.
	ModelGroups []ProxxModelGroup `yaml:"model-groups,omitempty" json:"model-groups,omitempty"`

	// Pricing configures per-token cost estimation and the price catalog.
	Pricing ProxxPricingConfig `yaml:"pricing,omitempty" json:"pricing,omitempty"`

	// Usage configures the in-process usage/spend aggregator exposed to the panel.
	Usage ProxxUsageConfig `yaml:"usage,omitempty" json:"usage,omitempty"`

	// RequestLogs configures the request log viewer (retention of request-log files).
	RequestLogs ProxxRequestLogsConfig `yaml:"request-logs,omitempty" json:"request-logs,omitempty"`

	// Update configures the self-updater (ADR 0007).
	Update ProxxUpdateConfig `yaml:"update,omitempty" json:"update,omitempty"`

	// Decisions configures the decision-model passthrough routes (ADR 0008).
	Decisions ProxxDecisionsConfig `yaml:"decisions,omitempty" json:"decisions,omitempty"`

	// Embeddings configures the OpenAI-format embeddings passthrough (ADR 0011).
	Embeddings ProxxEmbeddingsConfig `yaml:"embeddings,omitempty" json:"embeddings,omitempty"`

	// DeviceAuth configures phone-approved temporary client keys (ADR 0009).
	DeviceAuth ProxxDeviceAuthConfig `yaml:"device-auth,omitempty" json:"device-auth,omitempty"`

	// CloudflareAccess lets a valid Cloudflare Access login stand in for the management key (ADR 0010).
	CloudflareAccess ProxxCloudflareAccessConfig `yaml:"cloudflare-access,omitempty" json:"cloudflare-access,omitempty"`
}

// ProxxCloudflareAccessConfig trusts the Cf-Access-Jwt-Assertion header that Cloudflare Access adds
// to requests it forwards. A token that verifies against the team's signing keys, matches one of the
// audience tags and (when set) one of the allowed emails authenticates management requests without
// the management key. Other requests still need the key.
type ProxxCloudflareAccessConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// TeamDomain is the Zero Trust team, e.g. "myteam" or "myteam.cloudflareaccess.com".
	TeamDomain string `yaml:"team-domain,omitempty" json:"team-domain,omitempty"`
	// Audience lists the Access application AUD tags to accept.
	Audience []string `yaml:"audience,omitempty" json:"audience,omitempty"`
	// AllowedEmails optionally narrows the Access policy; empty accepts any email Access let through.
	AllowedEmails []string `yaml:"allowed-emails,omitempty" json:"allowed-emails,omitempty"`
}

// Defaults for proxx.device-auth.
const (
	DefaultProxxDeviceAuthTTLHours    = 8
	DefaultProxxDeviceAuthMaxTTLHours = 168
)

// ProxxDeviceAuthConfig configures the device-code flow: another machine asks for a code, an admin
// approves it with the management key (e.g. from a phone), and the machine receives a temporary
// client API key that expires on its own and can be revoked.
type ProxxDeviceAuthConfig struct {
	// Enabled turns on the public /proxx/login, /proxx/approve and /proxx/device/* endpoints and
	// accepts issued temporary keys as client keys.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// DefaultTTLHours is the lifetime offered when approving (unset = 8).
	DefaultTTLHours int `yaml:"default-ttl-hours,omitempty" json:"default-ttl-hours,omitempty"`
	// MaxTTLHours caps the lifetime an approval may choose (unset = 168).
	MaxTTLHours int `yaml:"max-ttl-hours,omitempty" json:"max-ttl-hours,omitempty"`
	// PublicURL is the external base URL (e.g. https://ai.example.com) used in links and in the
	// login script. Empty derives it from the request (X-Forwarded-Proto / Host).
	PublicURL string `yaml:"public-url,omitempty" json:"public-url,omitempty"`
	// File stores issued keys (hashed); empty uses proxx-device-tokens.json next to the config file.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
}

// TTLHours resolves the default and maximum lifetimes.
func (c ProxxDeviceAuthConfig) TTLHours() (def, max int) {
	def, max = c.DefaultTTLHours, c.MaxTTLHours
	if max <= 0 {
		max = DefaultProxxDeviceAuthMaxTTLHours
	}
	if def <= 0 {
		def = DefaultProxxDeviceAuthTTLHours
	}
	if def > max {
		def = max
	}
	return def, max
}

// ProxxDecisionsConfig holds the upstream keys for the decision-model passthrough routes
// (POST /v1/systemone → TypeSafe, POST /v1/decisions → OpenAI).
type ProxxDecisionsConfig struct {
	TypeSafe ProxxDecisionsVendor `yaml:"typesafe,omitempty" json:"typesafe,omitempty"`
	OpenAI   ProxxDecisionsVendor `yaml:"openai,omitempty" json:"openai,omitempty"`
}

// ProxxDecisionsVendor is one decision-model vendor's upstream settings.
type ProxxDecisionsVendor struct {
	// BaseURL overrides the vendor default (https://api.typesafe.ai, https://api.openai.com/v1).
	BaseURL string `yaml:"base-url,omitempty" json:"base-url,omitempty"`
	// ProxyURL overrides the global proxy-url for this vendor.
	ProxyURL string `yaml:"proxy-url,omitempty" json:"proxy-url,omitempty"`
	// APIKeys are used round-robin; a key that is rate limited or rejected cools down.
	APIKeys []string `yaml:"api-keys,omitempty" json:"api-keys,omitempty"`
}

// ProxxEmbeddingsConfig lists the upstreams for POST /v1/embeddings (ADR 0011).
type ProxxEmbeddingsConfig struct {
	Providers []ProxxEmbeddingsProvider `yaml:"providers,omitempty" json:"providers,omitempty"`
}

// ProxxEmbeddingsProvider is one OpenAI-compatible embeddings upstream. A request is served only by
// providers that list the requested alias; there is never a fallback to another model.
type ProxxEmbeddingsProvider struct {
	// Name is the usage/pricing provider key (e.g. "deepinfra").
	Name string `yaml:"name" json:"name"`
	// BaseURL is the OpenAI-compatible root; requests go to <base-url>/embeddings.
	BaseURL string `yaml:"base-url" json:"base-url"`
	// ProxyURL overrides the global proxy-url for this provider.
	ProxyURL string `yaml:"proxy-url,omitempty" json:"proxy-url,omitempty"`
	// APIKeys are used round-robin; a key that is rate limited or rejected cools down.
	APIKeys []string `yaml:"api-keys,omitempty" json:"api-keys,omitempty"`
	// Models maps client aliases to upstream model names.
	Models []ProxxEmbeddingsModel `yaml:"models,omitempty" json:"models,omitempty"`
}

// ProxxEmbeddingsModel is one embedding model served by a provider.
type ProxxEmbeddingsModel struct {
	// Name is the upstream model ID.
	Name string `yaml:"name" json:"name"`
	// Alias is the model name clients send; empty means Name.
	Alias string `yaml:"alias,omitempty" json:"alias,omitempty"`
}

// ClientAlias resolves Alias (default Name).
func (m ProxxEmbeddingsModel) ClientAlias() string {
	if alias := strings.TrimSpace(m.Alias); alias != "" {
		return alias
	}
	return strings.TrimSpace(m.Name)
}

// DefaultProxxRequestLogsMaxTotalSizeMB is the request log retention cap when unset (10 GB).
const DefaultProxxRequestLogsMaxTotalSizeMB = 10240

// ProxxRequestLogsConfig configures retention for the per-request log files written when
// request-log is enabled.
type ProxxRequestLogsConfig struct {
	// MaxTotalSizeMB caps the total size of request log files (normal and error- files);
	// the oldest are deleted first. Unset uses 10240 (10 GB); 0 means unlimited.
	MaxTotalSizeMB *int `yaml:"max-total-size-mb,omitempty" json:"max-total-size-mb,omitempty"`
}

// MaxTotalSizeBytes resolves the retention cap in bytes (0 = unlimited).
func (c ProxxRequestLogsConfig) MaxTotalSizeBytes() int64 {
	mb := DefaultProxxRequestLogsMaxTotalSizeMB
	if c.MaxTotalSizeMB != nil {
		mb = *c.MaxTotalSizeMB
	}
	if mb <= 0 {
		return 0
	}
	return int64(mb) * 1024 * 1024
}

// ProxxModelGroup is a client-visible virtual model backed by several real models.
type ProxxModelGroup struct {
	// Name is the model name clients send (e.g. "auto", "free", "fast").
	Name string `yaml:"name" json:"name"`
	// Strategy selects the member order: "ordered" (default, strict priority order)
	// or "round-robin" (rotate the starting member per request, then fail over in order).
	Strategy string `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	// Models lists client-visible model names (registry IDs or configured aliases), in priority order.
	Models []string `yaml:"models" json:"models"`
	// Hidden keeps the group out of model listings while still routing it.
	Hidden bool `yaml:"hidden,omitempty" json:"hidden,omitempty"`
}

// ProxxPricingConfig controls cost resolution. Prices are USD per 1M tokens.
type ProxxPricingConfig struct {
	// Disabled turns off cost estimation and pricing in model listings.
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// Catalog selects the remote price catalog: "" uses the default (models.dev; embedded
	// snapshot when --local-model), "embed", "disabled", an http(s) URL, or an absolute file path.
	Catalog string `yaml:"catalog,omitempty" json:"catalog,omitempty"`
	// OverrideUpstream makes configured/catalog prices win over cost reported by the upstream
	// response (body usage cost or cost headers) for every model.
	OverrideUpstream bool `yaml:"override-upstream,omitempty" json:"override-upstream,omitempty"`
	// CostHeaders lists upstream response headers that carry a USD request cost.
	CostHeaders []string `yaml:"cost-headers,omitempty" json:"cost-headers,omitempty"`
	// Models holds per-model price overrides; they take precedence over the catalog.
	Models []ProxxModelPrice `yaml:"models,omitempty" json:"models,omitempty"`
}

// ProxxModelPrice is a per-model price entry. Nil fields fall back to the catalog.
type ProxxModelPrice struct {
	// Model is the upstream model ID or alias; a trailing "*" matches by prefix.
	Model string `yaml:"model" json:"model"`
	// Provider optionally restricts the entry to one provider key (e.g. "gemini", "openrouter").
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty"`
	// Input, Output, CacheRead, CacheWrite and Reasoning are USD per 1M tokens.
	Input      *float64 `yaml:"input,omitempty" json:"input,omitempty"`
	Output     *float64 `yaml:"output,omitempty" json:"output,omitempty"`
	CacheRead  *float64 `yaml:"cache-read,omitempty" json:"cache-read,omitempty"`
	CacheWrite *float64 `yaml:"cache-write,omitempty" json:"cache-write,omitempty"`
	Reasoning  *float64 `yaml:"reasoning,omitempty" json:"reasoning,omitempty"`
	// Override makes this entry win over upstream-reported cost for this model.
	Override bool `yaml:"override,omitempty" json:"override,omitempty"`
}

// ProxxUsageConfig configures the usage aggregator.
type ProxxUsageConfig struct {
	// Disabled turns off aggregation (independent of usage-statistics-enabled).
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// File is the JSON snapshot path; empty stores proxx-usage.json next to the config file.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
	// RecentLimit caps the in-memory recent-request ring buffer (default 500).
	RecentLimit int `yaml:"recent-limit,omitempty" json:"recent-limit,omitempty"`
}

// Self-update defaults (ADR 0007).
const (
	DefaultProxxUpdateIntervalHours = 24
	// DefaultProxxShutdownTimeoutSeconds is the drain budget proxx uses when server.shutdown-timeout is 0.
	DefaultProxxShutdownTimeoutSeconds = 120
)

// ProxxUpdateConfig configures the self-updater (`proxx.update`). The update source and the signing
// key are build-time constants and are deliberately not configurable here.
type ProxxUpdateConfig struct {
	// Check enables the periodic release check. Unset means true.
	Check *bool `yaml:"check,omitempty" json:"check,omitempty"`
	// IntervalHours is the time between periodic checks. Unset or <= 0 means 24.
	IntervalHours *int `yaml:"interval-hours,omitempty" json:"interval-hours,omitempty"`
	// AutoApply downloads, verifies and applies a found update at the next idle moment inside Window.
	AutoApply bool `yaml:"auto-apply,omitempty" json:"auto-apply,omitempty"`
	// Window limits auto-apply to "HH:MM-HH:MM" local time (may wrap midnight). Empty means any time.
	Window string `yaml:"window,omitempty" json:"window,omitempty"`
}

// CheckEnabled resolves Check (default true).
func (c ProxxUpdateConfig) CheckEnabled() bool { return c.Check == nil || *c.Check }

// Interval resolves IntervalHours (default 24).
func (c ProxxUpdateConfig) Interval() int {
	if c.IntervalHours == nil || *c.IntervalHours <= 0 {
		return DefaultProxxUpdateIntervalHours
	}
	return *c.IntervalHours
}
