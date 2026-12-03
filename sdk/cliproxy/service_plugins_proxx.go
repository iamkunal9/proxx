package cliproxy

import "sync/atomic"

// proxxTaskHook holds modelRegistrationTaskHook atomically. Tests set it while model registration
// workers started by earlier tests may still be reading it, which the race detector flagged.
type proxxTaskHook struct{ fn atomic.Pointer[func()] }

// Load returns the hook, or nil when none is set.
func (h *proxxTaskHook) Load() func() {
	if fn := h.fn.Load(); fn != nil {
		return *fn
	}
	return nil
}

// Store sets the hook; nil clears it.
func (h *proxxTaskHook) Store(fn func()) {
	if fn == nil {
		h.fn.Store(nil)
		return
	}
	h.fn.Store(&fn)
}
