package management

import "net/http"

// roundTripFunc adapts a function to http.RoundTripper for tests. proxx removed the
// upstream copy from auth_files_targeted_oauth_test.go (c41d1f94a); upstream tests
// added later (auth_files_copilot_oauth_test.go) still use it.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
