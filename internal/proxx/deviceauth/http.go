package deviceauth

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
)

// Public paths. They answer 404 while proxx.device-auth is disabled.
const (
	LoginPath   = "/proxx/login"
	ApprovePath = "/proxx/approve"
	CodePath    = "/proxx/device/code"
	TokenPath   = "/proxx/device/token"
)

//go:embed assets/login.sh assets/login.html assets/approve.html
var assets embed.FS

// RegisterPublicRoutes mounts the unauthenticated device-flow endpoints on the engine root.
func RegisterPublicRoutes(r gin.IRouter) {
	r.GET(LoginPath, gate(serveLogin))
	r.GET(ApprovePath, gate(servePage("assets/approve.html")))
	r.POST(CodePath, gate(postCode))
	r.POST(TokenPath, gate(postToken))
}

func gate(h gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		if !Enabled() {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		h(c)
	}
}

// serveLogin returns the HTML login page to browsers and the shell script to everything else
// (curl sends Accept: */*).
func serveLogin(c *gin.Context) {
	if strings.Contains(c.GetHeader("Accept"), "text/html") {
		servePage("assets/login.html")(c)
		return
	}
	base := BaseURL(c.Request)
	if base == "" {
		c.String(http.StatusBadRequest, "echo 'proxx: cannot determine the server URL; set proxx.device-auth.public-url' >&2; exit 1\n")
		return
	}
	script, err := assets.ReadFile("assets/login.sh")
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(http.StatusOK, "text/x-shellscript; charset=utf-8", []byte(strings.ReplaceAll(string(script), "{{BASE}}", base)))
}

// servePage serves an embedded page with a per-response CSP nonce for its inline script/style.
func servePage(name string) gin.HandlerFunc {
	return func(c *gin.Context) {
		page, err := assets.ReadFile(name)
		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		nonceBytes := make([]byte, 16)
		if _, err = rand.Read(nonceBytes); err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		nonce := hex.EncodeToString(nonceBytes)
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+
			"'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(strings.ReplaceAll(string(page), "{{NONCE}}", nonce)))
	}
}

func postCode(c *gin.Context) {
	body := readBody(c)
	deviceCode, req, err := defaultStore.CreateRequest(body["name"], c.ClientIP(), c.GetHeader("User-Agent"))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrTooManyPending) {
			status = http.StatusTooManyRequests
		}
		c.JSON(status, gin.H{"error": "slow_down", "error_description": err.Error()})
		return
	}
	verify := ApprovePath
	if base := BaseURL(c.Request); base != "" {
		verify = base + ApprovePath
	}
	c.JSON(http.StatusOK, gin.H{
		"device_code":               deviceCode,
		"user_code":                 req.UserCode,
		"verification_uri":          verify,
		"verification_uri_complete": verify + "?code=" + req.UserCode,
		"expires_in":                int(CodeTTL / time.Second),
		"interval":                  int(PollInterval / time.Second),
	})
}

func postToken(c *gin.Context) {
	body := readBody(c)
	res := defaultStore.Poll(body["device_code"])
	if res.State != PollApproved {
		c.JSON(http.StatusBadRequest, gin.H{"error": res.State})
		return
	}
	out := gin.H{
		"api_key":    res.APIKey,
		"token_type": "bearer",
		"expires_at": res.ExpiresAt.UTC().Format(time.RFC3339),
		"expires_in": int(time.Until(res.ExpiresAt) / time.Second),
	}
	if base := BaseURL(c.Request); base != "" {
		out["base_url"] = base
	}
	if len(res.Models) > 0 {
		out["models"] = res.Models
	}
	c.JSON(http.StatusOK, out)
}

// readBody reads string fields from a small JSON or form body.
func readBody(c *gin.Context) map[string]string {
	out := map[string]string{}
	if c.Request.Body == nil {
		return out
	}
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, 4096))
	if err != nil || len(data) == 0 {
		return out
	}
	if strings.Contains(c.GetHeader("Content-Type"), "application/x-www-form-urlencoded") {
		c.Request.Body = io.NopCloser(strings.NewReader(string(data)))
		if errParse := c.Request.ParseForm(); errParse == nil {
			for k := range c.Request.PostForm {
				out[k] = c.Request.PostForm.Get(k)
			}
		}
		return out
	}
	var raw map[string]any
	if json.Unmarshal(data, &raw) == nil {
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

// BaseURL returns the external base URL: proxx.device-auth.public-url, or one derived from the
// request (X-Forwarded-Proto, Host). It returns "" when the result contains anything outside a
// conservative URL character set, because it is embedded in a shell script.
func BaseURL(r *http.Request) string {
	if u := strings.TrimRight(strings.TrimSpace(Settings().PublicURL), "/"); u != "" {
		if safeURL(u) {
			return u
		}
		return ""
	}
	if r == nil {
		return ""
	}
	proto := "http"
	// proxx's buffered connection exposes an empty tls.ConnectionState on plain connections, so
	// r.TLS alone does not mean TLS.
	if r.TLS != nil && r.TLS.HandshakeComplete {
		proto = "https"
	}
	if fp := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); fp == "http" || fp == "https" {
		proto = fp
	}
	u := proto + "://" + r.Host
	if r.Host == "" || !safeURL(u) {
		return ""
	}
	return u
}

func safeURL(u string) bool {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return false
	}
	for _, ch := range u {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case strings.ContainsRune(".-_:/[]", ch):
		default:
			return false
		}
	}
	return true
}
