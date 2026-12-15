package management

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/cfaccess"
	log "github.com/sirupsen/logrus"
)

// proxxAuthenticate accepts a verified Cloudflare Access login in place of the management key
// (proxx.cloudflare-access, ADR 0010) and otherwise runs the upstream key check unchanged.
// The remote-management gate still applies: Access only replaces the key, not allow-remote.
func (h *Handler) proxxAuthenticate(c *gin.Context, snapshot managementAuthConfig, clientIP string, localClient bool, provided string) (bool, int, string) {
	if c != nil && c.Request != nil && (localClient || snapshot.allowRemote || h.allowRemoteOverride) {
		if cfg := h.proxxCloudflareAccess(); cfaccess.Enabled(cfg) && c.GetHeader(cfaccess.HeaderName) != "" {
			id, err := cfaccess.Default().Verify(c.Request.Context(), cfg, c.Request)
			if err == nil {
				c.Set(cfaccess.ContextKey, id)
				return true, 0, ""
			}
			log.WithField("client_ip", clientIP).Debugf("cloudflare access token rejected: %v", err)
		}
	}
	// The panel probes GET /proxx/session without a key on every load to detect an Access login.
	// Answer that probe with 401 without counting it as a failed attempt, so it never trips the
	// IP ban. Any request that carries a key goes through the normal check.
	if provided == "" && c != nil && c.Request != nil && c.Request.Method == http.MethodGet &&
		c.GetHeader(SessionProbeHeader) == "1" && strings.HasSuffix(c.Request.URL.Path, "/proxx/session") {
		return false, http.StatusUnauthorized, "missing management key"
	}
	return h.authenticateManagementKey(snapshot, clientIP, localClient, provided)
}

// SessionProbeHeader marks the panel's keyless login-state probe.
const SessionProbeHeader = "X-Proxx-Session-Probe"

func (h *Handler) proxxCloudflareAccess() config.ProxxCloudflareAccessConfig {
	if h == nil {
		return config.ProxxCloudflareAccessConfig{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return config.ProxxCloudflareAccessConfig{}
	}
	return h.cfg.Proxx.CloudflareAccess
}

// GetProxxSession reports how the current management request was authenticated, so the panel
// can skip its key form behind Cloudflare Access: {"method":"cloudflare-access","email":...}
// or {"method":"key"}.
func (h *Handler) GetProxxSession(c *gin.Context) {
	if v, ok := c.Get(cfaccess.ContextKey); ok {
		if id, okID := v.(cfaccess.Identity); okID {
			c.JSON(http.StatusOK, gin.H{"method": "cloudflare-access", "email": id.Email})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"method": "key"})
}
