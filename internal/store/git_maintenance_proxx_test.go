package store

import (
	"testing"

	"github.com/go-git/go-git/v6"
)

// proxxDisableRemoteAutoMaintenance stops native Git (2.56+) from running
// `git maintenance run --auto --detach` in a test remote after each push. That detached process
// rewrote remote.git while go-git read it (fetch failed with "read/write on closed pipe" or
// "server sent no packfile after done") and while t.TempDir removed it. Git's local transport
// drops GIT_CONFIG_* and -c for receive-pack, so this must be repository config.
func proxxDisableRemoteAutoMaintenance(t *testing.T, repo *git.Repository) {
	t.Helper()
	cfg, errConfig := repo.Config()
	if errConfig != nil {
		t.Fatalf("read remote config: %v", errConfig)
	}
	cfg.Raw.Section("receive").SetOption("autogc", "false")
	cfg.Raw.Section("maintenance").SetOption("auto", "false")
	if errSet := repo.SetConfig(cfg); errSet != nil {
		t.Fatalf("disable remote auto maintenance: %v", errSet)
	}
}
