package api

import (
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/deviceauth"
)

// registerProxxDeviceRoutes mounts the device-code approval endpoints (ADR 0009).
func (s *Server) registerProxxDeviceRoutes(proxx *gin.RouterGroup) {
	proxx.GET("/device", s.mgmt.GetProxxDevice)
	proxx.POST("/device/approve", s.mgmt.PostProxxDeviceApprove)
	proxx.POST("/device/deny", s.mgmt.PostProxxDeviceDeny)
	proxx.PATCH("/device/tokens/:id", s.mgmt.PatchProxxDeviceToken)
	proxx.DELETE("/device/tokens/:id", s.mgmt.DeleteProxxDeviceToken)
}

// registerProxxPublicRoutes mounts unauthenticated proxx routes on the engine root: the device
// login script/page, the approval page and the code/token endpoints (404 while disabled).
func (s *Server) registerProxxPublicRoutes() {
	deviceauth.RegisterPublicRoutes(s.engine)
}
