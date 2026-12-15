package helps

import "net/http"

// proxxVersionTransport is the transport of the background Grok CLI version updater when no proxy is
// configured. It is cloned once at package init, so the updater never reads http.DefaultTransport
// at request time. Tests swap that global, and an updater goroutine left running by an earlier test
// raced with the swap (data race under -race in sdk/cliproxy).
var proxxVersionTransport = cloneDefaultTransport()

func cloneDefaultTransport() http.RoundTripper {
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		return base.Clone()
	}
	return http.DefaultTransport
}
