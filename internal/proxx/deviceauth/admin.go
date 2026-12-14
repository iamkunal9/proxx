package deviceauth

import (
	"errors"
	"time"
)

// ErrDisabled is returned by admin operations while proxx.device-auth is disabled.
var ErrDisabled = errors.New("device auth is disabled (proxx.device-auth.enabled)")

// Status is the management view: settings, pending requests and active keys.
type Status struct {
	Enabled         bool      `json:"enabled"`
	DefaultTTLHours int       `json:"default_ttl_hours"`
	MaxTTLHours     int       `json:"max_ttl_hours"`
	Requests        []Request `json:"requests"`
	Tokens          []Token   `json:"tokens"`
}

// GetStatus returns the management view of the default store.
func GetStatus() Status {
	s := Settings()
	def, max := s.TTLHours()
	return Status{
		Enabled:         s.Enabled,
		DefaultTTLHours: def,
		MaxTTLHours:     max,
		Requests:        defaultStore.Pending(),
		Tokens:          defaultStore.Tokens(),
	}
}

// ApproveCode approves a user code for ttlHours (0 = default, capped at max-ttl-hours), limited to
// models (empty = all).
func ApproveCode(userCode string, ttlHours int, name string, models []string) (Token, error) {
	s := Settings()
	if !s.Enabled {
		return Token{}, ErrDisabled
	}
	def, max := s.TTLHours()
	if ttlHours <= 0 {
		ttlHours = def
	}
	if ttlHours > max {
		ttlHours = max
	}
	return defaultStore.Approve(userCode, time.Duration(ttlHours)*time.Hour, name, models)
}

// DenyCode denies a user code.
func DenyCode(userCode string) error {
	if !Enabled() {
		return ErrDisabled
	}
	return defaultStore.Deny(userCode)
}

// UpdateTokenModels replaces a key's allowed models (empty = all).
func UpdateTokenModels(id string, models []string) (Token, bool, error) {
	return defaultStore.UpdateModels(id, models)
}

// RevokeToken deletes an issued key by ID. It works while disabled too.
func RevokeToken(id string) (bool, error) { return defaultStore.Revoke(id) }
