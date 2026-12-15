// Package embeddings serves POST /v1/embeddings as an OpenAI-format passthrough to configured
// embedding providers, with key rotation, cooldowns, failover between providers that list the same
// alias, usage records and request logging (ADR 0011). A request is never served by a different
// model than the one it names: vectors from different models are not comparable.
package embeddings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/decisions"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/deviceauth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/keypool"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// ExecutorType marks usage records produced by this route.
const ExecutorType = "proxx-embeddings"

// Route is the client path.
const Route = "/v1/embeddings"

// upstreamPath is appended to a provider's base-url.
const upstreamPath = "/embeddings"

// maxResponseBytes caps a buffered upstream response. Large batches of high-dimensional float
// vectors are big (2048 inputs x 4096 dims is ~100 MB of JSON), so this is well above the 64 MB
// request cap.
var maxResponseBytes int64 = 512 << 20

var (
	nowFunc   = time.Now
	publishFn = usage.PublishRecord
	pools     = newPool()
)

func newPool() *keypool.Pool {
	return keypool.New(func() time.Time { return nowFunc() })
}

// target is one provider that serves the requested alias.
type target struct {
	provider config.ProxxEmbeddingsProvider
	upstream string // upstream model name
	keys     []string
}

// resolve returns, in config order, the providers that list alias, with the upstream model name
// each one uses and its trimmed keys. Providers without keys are kept (they count as "configured"
// but offer no key).
func resolve(cfg *config.Config, alias string) []target {
	if cfg == nil || alias == "" {
		return nil
	}
	var out []target
	for _, p := range cfg.Proxx.Embeddings.Providers {
		for _, m := range p.Models {
			if m.ClientAlias() != alias || strings.TrimSpace(m.Name) == "" {
				continue
			}
			keys := make([]string, 0, len(p.APIKeys))
			for _, k := range p.APIKeys {
				if k = strings.TrimSpace(k); k != "" {
					keys = append(keys, k)
				}
			}
			out = append(out, target{provider: p, upstream: strings.TrimSpace(m.Name), keys: keys})
			break
		}
	}
	return out
}

// errorJSON writes an OpenAI-style error.
func errorJSON(c *gin.Context, status int, errType, code, message string) {
	body := gin.H{"message": message, "type": errType, "param": nil, "code": nil}
	if code != "" {
		body["code"] = code
	}
	c.JSON(status, gin.H{"error": body})
}

func scope(providerName string) string { return "embeddings:" + providerName }

// NewHandler serves POST /v1/embeddings. cfg is read per request, so config changes hot-reload.
func NewHandler(cfg func() *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		current := cfg()
		if current == nil {
			errorJSON(c, http.StatusServiceUnavailable, "server_error", "", "proxx: configuration unavailable")
			return
		}
		raw, ok := decisions.ReadBody(c)
		if !ok {
			return
		}
		body, ok := decisions.DecodeBody(c.GetHeader("Content-Encoding"), raw)
		if !ok {
			errorJSON(c, http.StatusBadRequest, "invalid_request_error", "", "proxx: unsupported Content-Encoding")
			return
		}
		var req struct {
			Model string `json:"model"`
		}
		if errJSON := json.Unmarshal(body, &req); errJSON != nil {
			errorJSON(c, http.StatusBadRequest, "invalid_request_error", "", "proxx: request body must be a JSON object")
			return
		}
		alias := strings.TrimSpace(req.Model)
		if alias == "" {
			errorJSON(c, http.StatusBadRequest, "invalid_request_error", "", "you must provide a model parameter")
			return
		}
		targets := resolve(current, alias)
		if len(targets) == 0 {
			errorJSON(c, http.StatusNotFound, "invalid_request_error", "model_not_found",
				fmt.Sprintf("The model `%s` does not exist or is not an embeddings model on this server", alias))
			return
		}
		if errModel := deviceauth.CheckModel(c.Request.Context(), alias); errModel != nil { // ADR 0009: restricted temporary keys
			errorJSON(c, http.StatusForbidden, "permission_error", "", errModel.Error())
			return
		}
		serve(c, current, alias, body, targets)
	}
}

type upstreamResult struct {
	status int
	header http.Header
	body   []byte
}

// serve tries each provider in config order and each of its available keys in round-robin order.
// Every target serves the same alias, so failover never changes the embedding space.
func serve(c *gin.Context, current *config.Config, alias string, body []byte, targets []target) {
	ctx := context.WithValue(c.Request.Context(), "gin", c)
	var last *upstreamResult
	var lastErr error
	var earliest time.Time
	anyKeys, anyAvailable := false, false
	for _, t := range targets {
		if len(t.keys) == 0 {
			continue
		}
		anyKeys = true
		order, until := pools.Order(scope(t.provider.Name), t.keys)
		if len(order) == 0 {
			if !until.IsZero() && (earliest.IsZero() || until.Before(earliest)) {
				earliest = until
			}
			continue
		}
		anyAvailable = true
		payload, errPayload := rewriteModel(body, t.upstream)
		if errPayload != nil {
			errorJSON(c, http.StatusBadRequest, "invalid_request_error", "", "proxx: "+errPayload.Error())
			return
		}
		baseURL := strings.TrimRight(strings.TrimSpace(t.provider.BaseURL), "/")
		proxyURL := strings.TrimSpace(t.provider.ProxyURL)
		if proxyURL == "" {
			proxyURL = current.ProxyURL
		}
		client := decisions.HTTPClient(proxyURL)
		for _, idx := range order {
			key := t.keys[idx]
			res, errAttempt := attempt(ctx, current, client, t, baseURL, payload, key, idx, alias)
			if errAttempt != nil {
				if ctx.Err() != nil {
					return
				}
				lastErr = errAttempt
				continue
			}
			last = res
			if pools.CoolFor(scope(t.provider.Name), key, res.status, res.header) || keypool.Retryable(res.status) {
				continue
			}
			writeResult(c, res)
			return
		}
	}
	switch {
	case last != nil:
		writeResult(c, last)
	case lastErr != nil:
		errorJSON(c, http.StatusBadGateway, "server_error", "", "proxx: upstream request failed: "+lastErr.Error())
	case anyKeys && !anyAvailable:
		wait := int(math.Ceil(earliest.Sub(nowFunc()).Seconds()))
		if wait < 1 {
			wait = 1
		}
		c.Header("Retry-After", strconv.Itoa(wait))
		errorJSON(c, http.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded",
			fmt.Sprintf("proxx: every API key for embeddings model `%s` is cooling down", alias))
	default:
		errorJSON(c, http.StatusServiceUnavailable, "server_error", "",
			fmt.Sprintf("proxx: no API keys configured for embeddings model `%s` (proxx.embeddings.providers[].api-keys)", alias))
	}
}

// rewriteModel replaces only "model"; every other field is forwarded unchanged.
func rewriteModel(body []byte, upstream string) ([]byte, error) {
	doc := ojson.NewDoc(body)
	if err := doc.Set("model", upstream); err != nil {
		return nil, fmt.Errorf("rewrite model: %w", err)
	}
	return doc.Bytes(), nil
}

func writeResult(c *gin.Context, res *upstreamResult) {
	out := c.Writer.Header()
	for name, values := range res.header {
		if decisions.SkipResponseHeader(name) {
			continue
		}
		out[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
	}
	c.Status(res.status)
	if _, err := c.Writer.Write(res.body); err != nil {
		log.WithError(err).Debug("proxx embeddings: write response")
	}
}

// parseUsage reads the served model and prompt token usage from an embeddings response.
func parseUsage(body []byte) (string, usage.Detail) {
	var v struct {
		Model string `json:"model"`
		Usage *struct {
			PromptTokens int64 `json:"prompt_tokens"`
			TotalTokens  int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &v) != nil || v.Usage == nil {
		return strings.TrimSpace(v.Model), usage.Detail{}
	}
	// Embeddings have no output tokens; total_tokens equals prompt_tokens in the OpenAI format.
	input := v.Usage.PromptTokens
	if input == 0 {
		input = v.Usage.TotalTokens
	}
	return strings.TrimSpace(v.Model), usage.Detail{
		InputTokens:    input,
		TotalTokens:    input,
		TokenBreakdown: usage.NewSubsetTokenBreakdown(input, 0, 0, 0, 0, input),
	}
}

// attempt performs one upstream call, logs it and publishes its usage record.
func attempt(ctx context.Context, cfg *config.Config, client *http.Client, t target, baseURL string,
	payload []byte, key string, idx int, alias string) (*upstreamResult, error) {
	upstreamURL := baseURL + upstreamPath
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	headers.Set("Authorization", "Bearer "+key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	authID := scope(t.provider.Name) + ":" + keypool.KeyHash(key)
	helps.RecordAPIRequest(ctx, cfg, helps.UpstreamRequestLog{
		URL:       upstreamURL,
		Method:    http.MethodPost,
		Headers:   headers.Clone(),
		Body:      payload,
		Provider:  t.provider.Name,
		AuthID:    authID,
		AuthLabel: fmt.Sprintf("%s#%d", t.provider.Name, idx+1),
		AuthType:  "api_key",
		AuthValue: key,
	})
	record := usage.Record{
		Provider:     t.provider.Name,
		BaseURL:      baseURL,
		ExecutorType: ExecutorType,
		Model:        t.upstream,
		Alias:        alias,
		AuthID:       authID,
		AuthType:     "api_key",
		RequestedAt:  nowFunc(),
	}
	started := time.Now()
	fail := func(errFail error) (*upstreamResult, error) {
		helps.RecordAPIResponseError(ctx, cfg, errFail)
		record.Latency = time.Since(started)
		record.Failed = true
		record.Fail = usage.Failure{StatusCode: http.StatusBadGateway, Body: errFail.Error()}
		publishFn(ctx, record)
		return nil, errFail
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.WithError(errClose).Debug("proxx embeddings: close upstream body")
		}
	}()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err == nil && int64(len(respBody)) > maxResponseBytes {
		err = errors.New("upstream response too large")
	}
	helps.RecordAPIResponseMetadata(ctx, cfg, resp.StatusCode, resp.Header.Clone())
	if err != nil {
		return fail(err)
	}
	helps.AppendAPIResponseChunk(ctx, cfg, respBody)
	record.Latency = time.Since(started)
	record.ResponseHeaders = resp.Header.Clone()
	if resp.StatusCode >= http.StatusBadRequest {
		record.Failed = true
		record.Fail = usage.Failure{StatusCode: resp.StatusCode, Body: string(respBody)}
	} else {
		served, detail := parseUsage(respBody)
		if served != "" {
			record.ResponseModel = served
		}
		record.Detail = detail
	}
	publishFn(ctx, record)
	return &upstreamResult{status: resp.StatusCode, header: resp.Header.Clone(), body: respBody}, nil
}
