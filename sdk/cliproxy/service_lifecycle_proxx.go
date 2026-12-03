package cliproxy

import "context"

// proxxStartAntigravityModelRefresh starts the Antigravity model refresh loop and returns a func that
// cancels it and waits for it to exit. Upstream started the loop with a bare `go` and never joined
// it, so it could still read package state (antigravityNowFunc) after Run returned; the race detector
// flagged that when a later test changed the state.
func (s *Service) proxxStartAntigravityModelRefresh(ctx context.Context) (stop func()) {
	refreshCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runAntigravityModelRefresh(refreshCtx)
	}()
	return func() {
		cancel()
		<-done
	}
}
