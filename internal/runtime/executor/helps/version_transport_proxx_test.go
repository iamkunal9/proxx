package helps

import (
	"net/http"
	"testing"
)

// The version updater runs in the background and can outlive the test that started it. Its client
// must not fall back to http.DefaultTransport, which other tests swap.
func TestXAIVersionHTTPClientDoesNotUseDefaultTransport(t *testing.T) {
	client := xaiVersionHTTPClient()
	if client.Transport == nil {
		t.Fatal("xAI version client uses http.DefaultTransport at request time")
	}
	if client.Transport == http.DefaultTransport {
		t.Fatal("xAI version client shares the mutable http.DefaultTransport")
	}
}
