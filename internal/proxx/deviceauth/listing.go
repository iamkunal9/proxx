package deviceauth

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
)

// ModelListFilter trims GET /v1/models to the models a restricted temporary key may use, so
// clients that pick models from the listing (Codex, Cursor) only offer allowed ones. Other keys
// and routes pass through untouched. Mount it on the /v1 group before the routes.
func ModelListFilter() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodGet || c.FullPath() != "/v1/models" {
			c.Next()
			return
		}
		key, _ := c.Get("userApiKey")
		raw, _ := key.(string)
		if !strings.HasPrefix(raw, TokenPrefix) {
			c.Next()
			return
		}
		models, ok := defaultStore.modelsFor(raw)
		if !ok || len(models) == 0 {
			c.Next()
			return
		}
		orig := c.Writer
		buf := &bufferedWriter{ResponseWriter: orig, status: http.StatusOK}
		c.Writer = buf
		c.Next()
		c.Writer = orig
		body := buf.body.Bytes()
		if buf.status == http.StatusOK {
			body = filterModelList(body, models)
		}
		orig.WriteHeader(buf.status)
		_, _ = orig.Write(body)
	}
}

// filterModelList keeps the entries of the top-level "data" array whose "id" is allowed.
func filterModelList(body []byte, models []string) []byte {
	doc := ojson.NewDoc(body)
	data := doc.Get("data")
	if !data.IsArray() {
		return body
	}
	var kept bytes.Buffer
	kept.WriteByte('[')
	n := 0
	for _, entry := range data.Array() {
		// Claude listings show non-Claude models as claude-fable-5-dd-<reversed>; match the real name.
		if !ModelAllowed(models, claudemodels.ResolveClaudeModelIDPrefix(entry.Get("id").String())) {
			continue
		}
		if n > 0 {
			kept.WriteByte(',')
		}
		kept.WriteString(entry.Raw)
		n++
	}
	kept.WriteByte(']')
	if err := doc.SetRawBytes("data", kept.Bytes()); err != nil {
		return body
	}
	return doc.Bytes()
}

// bufferedWriter holds the response until the filter rewrote it.
type bufferedWriter struct {
	gin.ResponseWriter
	body   bytes.Buffer
	status int
}

func (w *bufferedWriter) WriteHeader(code int)              { w.status = code }
func (w *bufferedWriter) WriteHeaderNow()                   {}
func (w *bufferedWriter) Write(b []byte) (int, error)       { return w.body.Write(b) }
func (w *bufferedWriter) WriteString(s string) (int, error) { return w.body.WriteString(s) }
func (w *bufferedWriter) Status() int                       { return w.status }
func (w *bufferedWriter) Written() bool                     { return w.body.Len() > 0 }
func (w *bufferedWriter) Size() int                         { return w.body.Len() }
