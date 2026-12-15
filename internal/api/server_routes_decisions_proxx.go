package api

import (
	"bytes"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/decisions"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/deviceauth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/embeddings"
)

// openAIDecisionsPath is served by upstream's handler (Copilot/Home accounts) and, through
// proxxDecisionsGate, by the proxx OpenAI passthrough (ADR 0008).
const openAIDecisionsPath = "/v1/decisions"

// registerProxxDecisionRoutes adds the decision-model passthrough (ADR 0008) and the embeddings
// passthrough (ADR 0011) to the client API group, behind the same client-key auth as the other /v1
// routes. It must run before the group's routes are registered: the gate is group middleware, and
// gin applies middleware only to routes added after it.
//
// It also mounts the model-list filter for restricted temporary device keys (ADR 0009), which
// has the same "group middleware before the routes" requirement.
func (s *Server) registerProxxDecisionRoutes(v1 *gin.RouterGroup) {
	v1.Use(deviceauth.ModelListFilter())
	v1.Use(s.proxxDecisionsGate())
	v1.POST(decisions.TypeSafe.Route[len("/v1"):], decisions.NewHandler(decisions.TypeSafe, s.getConfig))
	v1.POST(embeddings.Route[len("/v1"):], embeddings.NewHandler(s.getConfig)) // ADR 0011
}

// proxxDecisionsGate splits POST /v1/decisions between proxx and upstream per request, so hot
// reloads of proxx.decisions.openai.api-keys apply immediately:
//   - no proxx OpenAI keys: upstream handler, body untouched (exact upstream behavior);
//   - a local account publishes the requested model for Decisions (e.g. Copilot's
//     gpt-6-luna-decisions): upstream handler, with the body replayed;
//   - otherwise: proxx passthrough to the OpenAI API with the configured keys.
func (s *Server) proxxDecisionsGate() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost || c.FullPath() != openAIDecisionsPath {
			c.Next()
			return
		}
		cfg := s.getConfig()
		keys := decisions.OpenAI.Keys(cfg)
		if len(keys) == 0 {
			c.Next()
			return
		}
		body, ok := decisions.ReadBody(c)
		if !ok {
			c.Abort()
			return
		}
		model := decisions.PeekModel(c.GetHeader("Content-Type"), c.GetHeader("Content-Encoding"), body)
		if model != "" && s.handlers != nil && s.handlers.AuthManager != nil &&
			len(s.handlers.AuthManager.DecisionsProvidersForModel(model)) > 0 {
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
			c.Request.ContentLength = int64(len(body))
			c.Next()
			return
		}
		decisions.OpenAI.Serve(c, cfg, keys, body)
		c.Abort()
	}
}
