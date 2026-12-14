package management

// proxx: device-code approval endpoints (ADR 0009). They sit behind management auth; the public
// half of the flow (code request, polling, pages) is in internal/proxx/deviceauth.

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/deviceauth"
	proxxgroups "github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/groups"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

type deviceDecision struct {
	UserCode string   `json:"user_code"`
	TTLHours int      `json:"ttl_hours"`
	Name     string   `json:"name"`
	Models   []string `json:"models"`
}

type deviceStatus struct {
	deviceauth.Status
	// AvailableModels lists model groups first, then registry model IDs, as suggestions for
	// the allowed-models picker.
	AvailableModels []string `json:"available_models"`
}

// GetProxxDevice returns settings, pending device codes, active temporary keys and the models a
// key can be limited to.
func (h *Handler) GetProxxDevice(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, deviceStatus{Status: deviceauth.GetStatus(), AvailableModels: deviceAvailableModels()})
}

func deviceAvailableModels() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, g := range proxxgroups.List() {
		if !seen[g.Name] {
			seen[g.Name] = true
			out = append(out, g.Name)
		}
	}
	ids := []string{}
	for _, m := range registry.GetGlobalRegistry().GetAvailableModels("openai") {
		if id, _ := m["id"].(string); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return strings.ToLower(ids[i]) < strings.ToLower(ids[j]) })
	return append(out, ids...)
}

// PostProxxDeviceApprove issues a temporary key for a pending user code.
func (h *Handler) PostProxxDeviceApprove(c *gin.Context) {
	var body deviceDecision
	if err := c.ShouldBindJSON(&body); err != nil || body.UserCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_code is required"})
		return
	}
	tok, err := deviceauth.ApproveCode(body.UserCode, body.TTLHours, body.Name, body.Models)
	if err != nil {
		c.JSON(deviceErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tok)
}

// PostProxxDeviceDeny rejects a pending user code.
func (h *Handler) PostProxxDeviceDeny(c *gin.Context) {
	var body deviceDecision
	if err := c.ShouldBindJSON(&body); err != nil || body.UserCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_code is required"})
		return
	}
	if err := deviceauth.DenyCode(body.UserCode); err != nil {
		c.JSON(deviceErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// PatchProxxDeviceToken replaces a temporary key's allowed models ({"models": []} = all).
func (h *Handler) PatchProxxDeviceToken(c *gin.Context) {
	var body struct {
		Models *[]string `json:"models"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Models == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "models is required (empty list = all models)"})
		return
	}
	tok, ok, err := deviceauth.UpdateTokenModels(c.Param("id"), *body.Models)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown token"})
		return
	}
	c.JSON(http.StatusOK, tok)
}

// DeleteProxxDeviceToken revokes a temporary key by ID.
func (h *Handler) DeleteProxxDeviceToken(c *gin.Context) {
	ok, err := deviceauth.RevokeToken(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown token"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func deviceErrorStatus(err error) int {
	switch {
	case errors.Is(err, deviceauth.ErrDisabled), errors.Is(err, deviceauth.ErrAlreadyDecided):
		return http.StatusConflict
	case errors.Is(err, deviceauth.ErrUnknownCode):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}
