// Package deviceauth implements phone-approved temporary client keys (ADR 0009): a machine asks for
// a device code, an admin approves the matching user code with the management key, and the machine
// receives a temporary client API key that expires on its own and can be revoked.
package deviceauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/proxx/usagestats"
)

const (
	// TokenPrefix marks issued temporary keys, so the access provider only handles its own keys.
	TokenPrefix = "sk-proxx-tmp-"
	// CodeTTL is how long a device code can be approved and picked up.
	CodeTTL = 10 * time.Minute
	// PollInterval is the minimum poll interval announced to clients.
	PollInterval = 5 * time.Second
	// DefaultFileName stores issued keys next to the config file.
	DefaultFileName = "proxx-device-tokens.json"

	maxPending      = 20
	maxPendingPerIP = 3
	maxNameLen      = 64
	userCodeChars   = "BCDFGHJKLMNPQRSTVWXZ" // no vowels: no accidental words, no 0/O or 1/I mixups
	userCodeLen     = 8
	fileVersion     = 1
)

// Errors returned by Store operations.
var (
	ErrTooManyPending = errors.New("too many pending device codes, try again in a few minutes")
	ErrUnknownCode    = errors.New("unknown or expired code")
	ErrAlreadyDecided = errors.New("code was already approved or denied")
)

// Poll states, using the RFC 8628 error names.
const (
	PollPending  = "authorization_pending"
	PollSlowDown = "slow_down"
	PollDenied   = "access_denied"
	PollExpired  = "expired_token"
	PollApproved = "approved"
)

// Request is a pending device code as shown to the approver.
type Request struct {
	UserCode  string    `json:"user_code"`
	Name      string    `json:"name"`
	ClientIP  string    `json:"client_ip"`
	UserAgent string    `json:"user_agent"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Token is an issued temporary key. The raw key is never stored, only its SHA-256.
type Token struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Hash       string     `json:"hash"`
	UsageKey   string     `json:"usage_key"`        // the key as shown in usage stats (usagestats.MaskAPIKey)
	Models     []string   `json:"models,omitempty"` // allowed models (see ModelAllowed); empty = all
	ClientIP   string     `json:"client_ip"`
	UserAgent  string     `json:"user_agent"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PollResult is the outcome of a token poll.
type PollResult struct {
	State     string
	APIKey    string
	ExpiresAt time.Time
	Models    []string
}

type pending struct {
	Request
	deviceHash string
	decided    bool
	denied     bool
	rawKey     string // held only until delivered once
	tokenID    string
	lastPoll   time.Time
}

// Store holds pending device codes (memory only) and issued tokens (persisted).
type Store struct {
	mu       sync.Mutex
	saveMu   sync.Mutex
	now      func() time.Time
	path     string
	pending  map[string]*pending // by user code
	byDevice map[string]string   // device code hash -> user code
	tokens   map[string]*Token   // by token hash
	usedDirt bool
}

// NewStore returns an empty store; now is the clock (time.Now when nil).
func NewStore(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{
		now:      now,
		pending:  map[string]*pending{},
		byDevice: map[string]string{},
		tokens:   map[string]*Token{},
	}
}

// CreateRequest starts a device authorization and returns the secret device code with the request.
func (s *Store) CreateRequest(name, clientIP, userAgent string) (string, Request, error) {
	deviceCode, err := randomHex(32)
	if err != nil {
		return "", Request{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if len(s.pending) >= maxPending {
		return "", Request{}, ErrTooManyPending
	}
	perIP := 0
	for _, p := range s.pending {
		if p.ClientIP == clientIP && !p.decided {
			perIP++
		}
	}
	if perIP >= maxPendingPerIP {
		return "", Request{}, ErrTooManyPending
	}
	userCode := ""
	for range 10 {
		code, errCode := randomUserCode()
		if errCode != nil {
			return "", Request{}, errCode
		}
		if _, taken := s.pending[code]; !taken {
			userCode = code
			break
		}
	}
	if userCode == "" {
		return "", Request{}, ErrTooManyPending
	}
	p := &pending{
		Request: Request{
			UserCode:  userCode,
			Name:      cleanText(name, maxNameLen),
			ClientIP:  cleanText(clientIP, 64),
			UserAgent: cleanText(userAgent, 200),
			CreatedAt: now,
			ExpiresAt: now.Add(CodeTTL),
		},
		deviceHash: hashHex(deviceCode),
	}
	s.pending[userCode] = p
	s.byDevice[p.deviceHash] = userCode
	return deviceCode, p.Request, nil
}

// Poll reports the state of a device code. An approved key is returned exactly once.
func (s *Store) Poll(deviceCode string) PollResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	userCode, ok := s.byDevice[hashHex(deviceCode)]
	if !ok {
		return PollResult{State: PollExpired}
	}
	p := s.pending[userCode]
	if p.decided {
		s.removePendingLocked(p)
		if p.denied {
			return PollResult{State: PollDenied}
		}
		tok := s.findTokenByIDLocked(p.tokenID)
		if tok == nil {
			return PollResult{State: PollDenied} // revoked before pickup
		}
		return PollResult{State: PollApproved, APIKey: p.rawKey, ExpiresAt: tok.ExpiresAt, Models: tok.clone().Models}
	}
	if !p.lastPoll.IsZero() && now.Sub(p.lastPoll) < PollInterval-time.Second {
		p.lastPoll = now
		return PollResult{State: PollSlowDown}
	}
	p.lastPoll = now
	return PollResult{State: PollPending}
}

// Lookup finds the user code's pending request.
func (s *Store) Lookup(userCode string) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	p, ok := s.pending[NormalizeUserCode(userCode)]
	if !ok || p.decided {
		return Request{}, false
	}
	return p.Request, true
}

// Pending lists undecided requests, newest first.
func (s *Store) Pending() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	out := make([]Request, 0, len(s.pending))
	for _, p := range s.pending {
		if !p.decided {
			out = append(out, p.Request)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Approve issues a key for the user code, valid for ttl and limited to models (empty = all).
// name overrides the device's name when set.
func (s *Store) Approve(userCode string, ttl time.Duration, name string, models []string) (Token, error) {
	raw, err := randomHex(24)
	if err != nil {
		return Token{}, err
	}
	raw = TokenPrefix + raw
	id, err := randomHex(6)
	if err != nil {
		return Token{}, err
	}
	s.mu.Lock()
	now := s.now()
	s.pruneLocked(now)
	p, ok := s.pending[NormalizeUserCode(userCode)]
	if !ok {
		s.mu.Unlock()
		return Token{}, ErrUnknownCode
	}
	if p.decided {
		s.mu.Unlock()
		return Token{}, ErrAlreadyDecided
	}
	if name = cleanText(name, maxNameLen); name == "" {
		name = p.Name
	}
	tok := &Token{
		ID:        id,
		Name:      name,
		Hash:      hashHex(raw),
		UsageKey:  usagestats.MaskAPIKey(raw),
		Models:    NormalizeModels(models),
		ClientIP:  p.ClientIP,
		UserAgent: p.UserAgent,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	s.tokens[tok.Hash] = tok
	p.decided, p.rawKey, p.tokenID = true, raw, id
	out := tok.clone()
	s.mu.Unlock()
	return out, s.save()
}

// UpdateModels replaces a token's allowed models (empty = all).
func (s *Store) UpdateModels(id string, models []string) (Token, bool, error) {
	s.mu.Lock()
	tok := s.findTokenByIDLocked(id)
	if tok == nil || !s.now().Before(tok.ExpiresAt) {
		s.mu.Unlock()
		return Token{}, false, nil
	}
	tok.Models = NormalizeModels(models)
	out := tok.clone()
	s.mu.Unlock()
	return out, true, s.save()
}

// modelsFor returns the allowed models of an unexpired token.
func (s *Store) modelsFor(raw string) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.tokens[hashHex(raw)]
	if !ok || !s.now().Before(tok.ExpiresAt) {
		return nil, false
	}
	return tok.Models, true // never mutated in place (UpdateModels swaps the slice)
}

// clone copies the token, including its slices and pointers.
func (t *Token) clone() Token {
	out := *t
	out.Models = append([]string(nil), t.Models...)
	if len(out.Models) == 0 {
		out.Models = nil
	}
	if t.LastUsedAt != nil {
		used := *t.LastUsedAt
		out.LastUsedAt = &used
	}
	return out
}

// Deny rejects the user code.
func (s *Store) Deny(userCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	p, ok := s.pending[NormalizeUserCode(userCode)]
	if !ok {
		return ErrUnknownCode
	}
	if p.decided {
		return ErrAlreadyDecided
	}
	p.decided, p.denied = true, true
	return nil
}

// Tokens lists unexpired tokens, newest first.
func (s *Store) Tokens() []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]Token, 0, len(s.tokens))
	for _, t := range s.tokens {
		if now.Before(t.ExpiresAt) {
			out = append(out, t.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Revoke deletes a token by ID.
func (s *Store) Revoke(id string) (bool, error) {
	s.mu.Lock()
	tok := s.findTokenByIDLocked(id)
	if tok != nil {
		delete(s.tokens, tok.Hash)
	}
	s.mu.Unlock()
	if tok == nil {
		return false, nil
	}
	return true, s.save()
}

// Authenticate returns the token for a raw key when it is issued and unexpired.
func (s *Store) Authenticate(raw string) (Token, bool) {
	if !strings.HasPrefix(raw, TokenPrefix) {
		return Token{}, false
	}
	hash := hashHex(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.tokens[hash]
	if !ok { // keyed by SHA-256, so lookup timing reveals nothing about the raw key
		return Token{}, false
	}
	now := s.now()
	if !now.Before(tok.ExpiresAt) {
		return Token{}, false
	}
	if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= time.Minute {
		used := now
		tok.LastUsedAt = &used
		s.usedDirt = true
	}
	return tok.clone(), true
}

func (s *Store) findTokenByIDLocked(id string) *Token {
	if id == "" {
		return nil
	}
	for _, t := range s.tokens {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func (s *Store) removePendingLocked(p *pending) {
	delete(s.pending, p.UserCode)
	delete(s.byDevice, p.deviceHash)
}

// pruneLocked drops expired codes (revoking keys that were approved but never picked up) and
// expired tokens.
func (s *Store) pruneLocked(now time.Time) {
	for _, p := range s.pending {
		if now.Before(p.ExpiresAt) {
			continue
		}
		if p.decided && !p.denied {
			if tok := s.findTokenByIDLocked(p.tokenID); tok != nil {
				delete(s.tokens, tok.Hash)
			}
		}
		s.removePendingLocked(p)
	}
	for hash, t := range s.tokens {
		if !now.Before(t.ExpiresAt) {
			delete(s.tokens, hash)
		}
	}
}

type tokenFile struct {
	Version int     `json:"version"`
	Tokens  []Token `json:"tokens"`
}

// Load replaces the issued tokens with the contents of path (a missing file means none) and
// remembers path for later saves.
func (s *Store) Load(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read device tokens: %w", err)
	}
	var f tokenFile
	if err = json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parse device tokens: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = make(map[string]*Token, len(f.Tokens))
	for i := range f.Tokens {
		t := f.Tokens[i]
		if t.Hash != "" {
			s.tokens[t.Hash] = &t
		}
	}
	s.pruneLocked(s.now())
	return nil
}

// Flush writes last-used times when they changed.
func (s *Store) Flush() error {
	s.mu.Lock()
	dirty := s.usedDirt
	s.mu.Unlock()
	if !dirty {
		return nil
	}
	return s.save()
}

// save writes the issued tokens atomically (0600).
func (s *Store) save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	path := s.path
	f := tokenFile{Version: fileVersion, Tokens: make([]Token, 0, len(s.tokens))}
	for _, t := range s.tokens {
		f.Tokens = append(f.Tokens, t.clone())
	}
	s.usedDirt = false
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	sort.Slice(f.Tokens, func(i, j int) bool { return f.Tokens[i].CreatedAt.Before(f.Tokens[j].CreatedAt) })
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode device tokens: %w", err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create device tokens dir: %w", err)
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write device tokens: %w", err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace device tokens: %w", err)
	}
	return nil
}

// NormalizeUserCode turns user input ("kxqp mtvz", "KXQPMTVZ") into the dashed display form
// ("KXQP-MTVZ") used as the map key.
func NormalizeUserCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if strings.ContainsRune(userCodeChars, r) {
			b.WriteRune(r)
		}
	}
	c := b.String()
	if len(c) != userCodeLen {
		return c
	}
	return c[:4] + "-" + c[4:]
}

func randomUserCode() (string, error) {
	buf := make([]byte, userCodeLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate user code: %w", err)
	}
	out := make([]byte, 0, userCodeLen+1)
	for i, b := range buf {
		if i == 4 {
			out = append(out, '-')
		}
		// 256 % 20 = 16: a tiny bias, irrelevant for a short-lived code only an admin types.
		out = append(out, userCodeChars[int(b)%len(userCodeChars)])
	}
	return string(out), nil
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// cleanText keeps printable characters and truncates to max runes.
func cleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if n == max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
