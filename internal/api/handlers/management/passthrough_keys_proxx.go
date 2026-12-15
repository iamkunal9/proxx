package management

// proxx: panel editing of the decision-model (ADR 0008) and embeddings (ADR 0011) upstream keys.
// Keys leave the server only masked, with a stable id (a short SHA-256 prefix). Writes send the
// full desired key list: {"id": ...} keeps a stored key, {"key": ...} adds a new one, and a stored
// key that is not listed is removed. A raw key is never required back, and a masked value is never
// stored.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/decisions"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/keypool"
)

// proxxMaskedKey is a key as the panel sees it.
type proxxMaskedKey struct {
	ID     string `json:"id"`
	Masked string `json:"masked"`
}

// proxxKeyEdit is one entry of a key list write: exactly one of ID (keep) or Key (add).
type proxxKeyEdit struct {
	ID  string `json:"id,omitempty"`
	Key string `json:"key,omitempty"`
}

type proxxDecisionVendorView struct {
	BaseURL        string           `json:"base-url"`
	ProxyURL       string           `json:"proxy-url"`
	DefaultBaseURL string           `json:"default-base-url"`
	APIKeys        []proxxMaskedKey `json:"api-keys"`
}

type proxxDecisionsView struct {
	TypeSafe proxxDecisionVendorView `json:"typesafe"`
	OpenAI   proxxDecisionVendorView `json:"openai"`
}

type proxxDecisionVendorEdit struct {
	BaseURL  string         `json:"base-url"`
	ProxyURL string         `json:"proxy-url"`
	APIKeys  []proxxKeyEdit `json:"api-keys"`
}

type proxxDecisionsEdit struct {
	TypeSafe *proxxDecisionVendorEdit `json:"typesafe"`
	OpenAI   *proxxDecisionVendorEdit `json:"openai"`
}

type proxxEmbeddingsProviderView struct {
	Name     string                        `json:"name"`
	BaseURL  string                        `json:"base-url"`
	ProxyURL string                        `json:"proxy-url"`
	APIKeys  []proxxMaskedKey              `json:"api-keys"`
	Models   []config.ProxxEmbeddingsModel `json:"models"`
}

type proxxEmbeddingsView struct {
	Providers []proxxEmbeddingsProviderView `json:"providers"`
}

type proxxEmbeddingsProviderEdit struct {
	Name     string                        `json:"name"`
	BaseURL  string                        `json:"base-url"`
	ProxyURL string                        `json:"proxy-url"`
	APIKeys  []proxxKeyEdit                `json:"api-keys"`
	Models   []config.ProxxEmbeddingsModel `json:"models"`
}

type proxxEmbeddingsEdit struct {
	Providers *[]proxxEmbeddingsProviderEdit `json:"providers"`
}

// maskProxxKey shows the first and last 4 characters of keys longer than 12 characters.
func maskProxxKey(key string) string {
	if len(key) <= 12 {
		return strings.Repeat("*", len(key))
	}
	return key[:4] + "..." + key[len(key)-4:]
}

func maskProxxKeys(keys []string) []proxxMaskedKey {
	out := make([]proxxMaskedKey, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		id := keypool.KeyHash(k)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, proxxMaskedKey{ID: id, Masked: maskProxxKey(k)})
	}
	return out
}

// applyProxxKeyEdits resolves a key list write against the stored keys (by id).
func applyProxxKeyEdits(field string, edits []proxxKeyEdit, stored map[string]string) ([]string, error) {
	masked := map[string]bool{}
	for _, k := range stored {
		masked[maskProxxKey(k)] = true
	}
	out := make([]string, 0, len(edits))
	seen := map[string]bool{}
	for i, e := range edits {
		id, key := strings.TrimSpace(e.ID), strings.TrimSpace(e.Key)
		switch {
		case id != "" && key != "":
			return nil, fmt.Errorf("%s[%d]: set either id or key, not both", field, i)
		case id != "":
			existing, ok := stored[id]
			if !ok {
				return nil, fmt.Errorf("%s[%d]: unknown key id %q", field, i, id)
			}
			key = existing
		case key != "":
			if masked[key] || strings.Contains(key, "...") {
				return nil, fmt.Errorf("%s[%d]: looks like a masked key; send {\"id\"} to keep a stored key", field, i)
			}
		default:
			return nil, fmt.Errorf("%s[%d]: id or key is required", field, i)
		}
		if h := keypool.KeyHash(key); !seen[h] {
			seen[h] = true
			out = append(out, key)
		}
	}
	return out, nil
}

func storedProxxKeys(lists ...[]string) map[string]string {
	out := map[string]string{}
	for _, keys := range lists {
		for _, k := range keys {
			if k = strings.TrimSpace(k); k != "" {
				out[keypool.KeyHash(k)] = k
			}
		}
	}
	return out
}

func validateProxxURL(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an http(s) URL", field)
	}
	return nil
}

func validateProxxProxyURL(field, value string) error {
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be a URL such as socks5://host:port", field)
	}
	return nil
}

func proxxDecisionsViewOf(cfg config.ProxxDecisionsConfig) proxxDecisionsView {
	vendor := func(v config.ProxxDecisionsVendor, def string) proxxDecisionVendorView {
		return proxxDecisionVendorView{BaseURL: v.BaseURL, ProxyURL: v.ProxyURL, DefaultBaseURL: def, APIKeys: maskProxxKeys(v.APIKeys)}
	}
	return proxxDecisionsView{
		TypeSafe: vendor(cfg.TypeSafe, decisions.TypeSafe.DefaultBaseURL),
		OpenAI:   vendor(cfg.OpenAI, decisions.OpenAI.DefaultBaseURL),
	}
}

func proxxEmbeddingsViewOf(cfg config.ProxxEmbeddingsConfig) proxxEmbeddingsView {
	out := proxxEmbeddingsView{Providers: make([]proxxEmbeddingsProviderView, 0, len(cfg.Providers))}
	for _, p := range cfg.Providers {
		models := append([]config.ProxxEmbeddingsModel{}, p.Models...)
		out.Providers = append(out.Providers, proxxEmbeddingsProviderView{
			Name: p.Name, BaseURL: p.BaseURL, ProxyURL: p.ProxyURL, APIKeys: maskProxxKeys(p.APIKeys), Models: models,
		})
	}
	return out
}

func buildProxxDecisionVendor(name string, edit *proxxDecisionVendorEdit, current config.ProxxDecisionsVendor) (config.ProxxDecisionsVendor, error) {
	if edit == nil {
		return current, nil
	}
	out := config.ProxxDecisionsVendor{BaseURL: strings.TrimSpace(edit.BaseURL), ProxyURL: strings.TrimSpace(edit.ProxyURL)}
	if err := validateProxxURL(name+".base-url", out.BaseURL, false); err != nil {
		return out, err
	}
	if err := validateProxxProxyURL(name+".proxy-url", out.ProxyURL); err != nil {
		return out, err
	}
	keys, err := applyProxxKeyEdits(name+".api-keys", edit.APIKeys, storedProxxKeys(current.APIKeys))
	if err != nil {
		return out, err
	}
	out.APIKeys = keys
	return out, nil
}

func buildProxxEmbeddings(edits []proxxEmbeddingsProviderEdit, current config.ProxxEmbeddingsConfig) (config.ProxxEmbeddingsConfig, error) {
	var lists [][]string
	for _, p := range current.Providers {
		lists = append(lists, p.APIKeys)
	}
	stored := storedProxxKeys(lists...)
	out := config.ProxxEmbeddingsConfig{}
	names := map[string]bool{}
	for i, e := range edits {
		field := fmt.Sprintf("providers[%d]", i)
		p := config.ProxxEmbeddingsProvider{
			Name: strings.TrimSpace(e.Name), BaseURL: strings.TrimSpace(e.BaseURL), ProxyURL: strings.TrimSpace(e.ProxyURL),
		}
		if p.Name == "" {
			return out, fmt.Errorf("%s.name is required", field)
		}
		if names[strings.ToLower(p.Name)] {
			return out, fmt.Errorf("%s.name: duplicate provider %q", field, p.Name)
		}
		names[strings.ToLower(p.Name)] = true
		if err := validateProxxURL(field+".base-url", p.BaseURL, true); err != nil {
			return out, err
		}
		if err := validateProxxProxyURL(field+".proxy-url", p.ProxyURL); err != nil {
			return out, err
		}
		keys, err := applyProxxKeyEdits(field+".api-keys", e.APIKeys, stored)
		if err != nil {
			return out, err
		}
		p.APIKeys = keys
		aliases := map[string]bool{}
		for j, m := range e.Models {
			m.Name, m.Alias = strings.TrimSpace(m.Name), strings.TrimSpace(m.Alias)
			if m.Name == "" {
				return out, fmt.Errorf("%s.models[%d].name is required", field, j)
			}
			alias := m.ClientAlias()
			if aliases[alias] {
				return out, fmt.Errorf("%s.models[%d]: duplicate alias %q in provider %q", field, j, alias, p.Name)
			}
			aliases[alias] = true
			p.Models = append(p.Models, m)
		}
		out.Providers = append(out.Providers, p)
	}
	return out, nil
}

// saveProxxSectionLocked persists h.cfg, pruning cleared keys under proxx.<section>, and returns
// a reload snapshot. Callers must hold h.mu.
func (h *Handler) saveProxxSectionLocked(c *gin.Context, section string) (configReloadSnapshot, bool) {
	if err := config.SaveConfigPreserveCommentsProxxSection(h.configFilePath, h.cfg, c.GetBool(ConfigV8ContextKey), section); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to save config: %v", err)})
		return configReloadSnapshot{}, false
	}
	return h.reloadSnapshotConfigLocked(), true
}

// GetProxxDecisions returns the decision-model upstream settings with masked keys
// (GET /v8/management/proxx/decisions).
func (h *Handler) GetProxxDecisions(c *gin.Context) {
	h.mu.Lock()
	view := proxxDecisionsViewOf(h.cfg.Proxx.Decisions)
	h.mu.Unlock()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, view)
}

// PutProxxDecisions replaces the settings of the vendors present in the body
// (PUT /v8/management/proxx/decisions). An omitted vendor is left unchanged.
func (h *Handler) PutProxxDecisions(c *gin.Context) {
	var body proxxDecisionsEdit
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	previous := h.cfg.Proxx.Decisions
	next := previous
	var err error
	if next.TypeSafe, err = buildProxxDecisionVendor("typesafe", body.TypeSafe, previous.TypeSafe); err == nil {
		next.OpenAI, err = buildProxxDecisionVendor("openai", body.OpenAI, previous.OpenAI)
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.cfg.Proxx.Decisions = next
	snapshot, ok := h.saveProxxSectionLocked(c, "decisions")
	if !ok {
		h.cfg.Proxx.Decisions = previous
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, proxxDecisionsViewOf(next))
	h.reloadConfigAfterManagementSaveAsync(c.Request.Context(), snapshot)
}

// GetProxxEmbeddings returns the embeddings providers with masked keys
// (GET /v8/management/proxx/embeddings).
func (h *Handler) GetProxxEmbeddings(c *gin.Context) {
	h.mu.Lock()
	view := proxxEmbeddingsViewOf(h.cfg.Proxx.Embeddings)
	h.mu.Unlock()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, view)
}

// PutProxxEmbeddings replaces the embeddings provider list (PUT /v8/management/proxx/embeddings).
// Keys may move between providers by id.
func (h *Handler) PutProxxEmbeddings(c *gin.Context) {
	var body proxxEmbeddingsEdit
	if err := c.ShouldBindJSON(&body); err != nil || body.Providers == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: {\"providers\": [...]} is required"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	previous := h.cfg.Proxx.Embeddings
	next, err := buildProxxEmbeddings(*body.Providers, previous)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.cfg.Proxx.Embeddings = next
	snapshot, ok := h.saveProxxSectionLocked(c, "embeddings")
	if !ok {
		h.cfg.Proxx.Embeddings = previous
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, proxxEmbeddingsViewOf(next))
	h.reloadConfigAfterManagementSaveAsync(c.Request.Context(), snapshot)
}
