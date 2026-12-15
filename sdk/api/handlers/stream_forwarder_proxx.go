package handlers

import "github.com/gin-gonic/gin"

// proxxClientCanceled reports a client cancellation that raced with the upstream channel closing.
// Canceling the client request usually closes the upstream stream right after, so the forwarder's
// select can see both at once and pick the closed channel at random; without this check a client
// cancel was recorded as a 502 "upstream stream closed" failure. The cancellation is the cause, so
// it wins.
func proxxClientCanceled(c *gin.Context, cancel func(error)) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if errCtx := c.Request.Context().Err(); errCtx != nil {
		cancel(errCtx)
		return true
	}
	return false
}
