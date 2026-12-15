package api

import "github.com/gin-gonic/gin"

// registerProxxPassthroughKeyRoutes mounts the decision-model (ADR 0008) and embeddings (ADR 0011)
// upstream settings editors under /v8/management/proxx. Keys are returned masked.
func (s *Server) registerProxxPassthroughKeyRoutes(proxx *gin.RouterGroup) {
	proxx.GET("/decisions", s.mgmt.GetProxxDecisions)
	proxx.PUT("/decisions", s.mgmt.PutProxxDecisions)
	proxx.GET("/embeddings", s.mgmt.GetProxxEmbeddings)
	proxx.PUT("/embeddings", s.mgmt.PutProxxEmbeddings)
}
