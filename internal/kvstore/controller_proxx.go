package kvstore

// HomeProvider returns the callback registered with RegisterHomeProvider, so tests that swap it
// can restore the previous one (internal/home registers it at init) instead of clearing it.
func HomeProvider() func() (KVClient, bool, error) {
	controllerMu.RLock()
	defer controllerMu.RUnlock()
	return homeProvider
}
