package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
)

// When the client cancels, the upstream stream usually closes right after. Both select cases are
// then ready and Go picks one at random, so a client cancel could be reported as a 502
// "upstream stream closed" failure (flaky TestIssue6332AntigravityResponsesDelivery).
func TestForwardStreamClientCancelWinsOverUpstreamClose(t *testing.T) {
	gin.SetMode(gin.TestMode)
	disabledKeepAlive := time.Duration(0)
	h := &BaseAPIHandler{}
	for i := 0; i < 300; i++ {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		ctx, cancelClient := context.WithCancel(context.Background())
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
		cancelClient()

		data := make(chan []byte)
		close(data)

		var got error
		closeErrorCalled := false
		h.ForwardStream(c, recorder, func(err error) { got = err }, data, nil, StreamForwardOptions{
			KeepAliveInterval: &disabledKeepAlive,
			CloseError: func() *interfaces.ErrorMessage {
				closeErrorCalled = true
				return &interfaces.ErrorMessage{StatusCode: http.StatusBadGateway, Error: errors.New("upstream stream closed before a terminal event")}
			},
		})
		if !errors.Is(got, context.Canceled) {
			t.Fatalf("run %d: cancel(%v), want context.Canceled (closeError called=%v)", i, got, closeErrorCalled)
		}
	}
}
