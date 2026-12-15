package misc

import (
	"net/http"
	"testing"
)

// The version updater runs in the background and can outlive the test that started it. Its client
// must not fall back to http.DefaultTransport, which other tests swap.
func TestAntigravityVersionHTTPClientDoesNotUseDefaultTransport(t *testing.T) {
	client, closeIdle, err := antigravityVersionHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if closeIdle != nil {
		defer closeIdle()
	}
	if client.Transport == nil {
		t.Fatal("antigravity version client uses http.DefaultTransport at request time")
	}
	if client.Transport == http.DefaultTransport {
		t.Fatal("antigravity version client shares the mutable http.DefaultTransport")
	}
}
