package decisions

import (
	"net/http"
)

// Helpers shared with the embeddings passthrough (internal/proxx/embeddings, ADR 0011).

// HTTPClient returns the cached upstream client for a proxy URL (no overall timeout).
func HTTPClient(proxyURL string) *http.Client { return httpClient(proxyURL) }

// DecodeBody returns the plain body for identity, gzip and zstd Content-Encoding.
func DecodeBody(encoding string, body []byte) ([]byte, bool) { return decodeBody(encoding, body) }

// SkipResponseHeader reports whether an upstream response header must not reach the client.
func SkipResponseHeader(name string) bool { return skipResponseHeader(name) }
