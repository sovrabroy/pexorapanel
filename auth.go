package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// PBKDF2-HMAC-SHA256 implemented with stdlib only (no x/crypto dependency).
func pbkdf2(password, salt []byte, iterations, keyLen int) []byte {
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

const pbkdf2Iterations = 210000

type adminRecord struct {
	Username       string   `json:"username"`
	Salt           string   `json:"salt"` // base64
	Hash           string   `json:"hash"` // base64 PBKDF2-HMAC-SHA256
	Iterations     int      `json:"iterations"`
	CreatedAt      string   `json:"createdAt"`
	TOTPSecret     string   `json:"totpSecret,omitempty"`
	TOTPPending    string   `json:"totpPending,omitempty"`
	TOTPEnabled    bool     `json:"totpEnabled,omitempty"`
	RecoveryHashes []string `json:"recoveryHashes,omitempty"`
}

func hashPassword(password string) (saltB64, hashB64 string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	hash := pbkdf2([]byte(password), salt, pbkdf2Iterations, 32)
	return base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(hash), nil
}

func verifyPassword(rec *adminRecord, password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(rec.Salt)
	want, err2 := base64.StdEncoding.DecodeString(rec.Hash)
	if err1 != nil || err2 != nil || rec.Iterations <= 0 {
		return false
	}
	got := pbkdf2([]byte(password), salt, rec.Iterations, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func randomToken(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func generatePassword() (string, error) {
	// 18 random bytes -> 24-char base64url-ish password, printed once on first run.
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// loadOrCreateAdmin reads data/admin.json, creating it on first run.
// Password source: PEXORA_ADMIN_PASSWORD env, else generated and returned
// in generatedPassword so main can print it exactly once. Never logged again.
func loadOrCreateAdmin(dataDir, username, envPassword string) (rec *adminRecord, generatedPassword string, err error) {
	path := filepath.Join(dataDir, "admin.json")
	data, readErr := os.ReadFile(path)
	if readErr == nil {
		var r adminRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, "", fmt.Errorf("admin.json is corrupt: %w", err)
		}
		return &r, "", nil
	}
	if !errors.Is(readErr, os.ErrNotExist) {
		return nil, "", readErr
	}
	password := envPassword
	if password == "" {
		password, err = generatePassword()
		if err != nil {
			return nil, "", err
		}
		generatedPassword = password
	}
	salt, hash, err := hashPassword(password)
	if err != nil {
		return nil, "", err
	}
	r := &adminRecord{
		Username:   username,
		Salt:       salt,
		Hash:       hash,
		Iterations: pbkdf2Iterations,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, "", err
	}
	return r, generatedPassword, nil
}

// --- Sessions (in-memory; restart = everyone logs in again) ---

type session struct {
	Username string
	Role     string // admin | user
	CSRF     string
	Expires  time.Time
}

type sessionStore struct {
	mu sync.Mutex
	m  map[string]*session
}

func newSessionStore() *sessionStore { return &sessionStore{m: map[string]*session{}} }

// create starts a session. Role defaults to admin for back-compat with
// existing callers/tests; user logins pass "user" explicitly.
func (s *sessionStore) create(username string, role ...string) (token string, sess *session, err error) {
	token, err = randomToken(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	r := "admin"
	if len(role) > 0 && role[0] != "" {
		r = role[0]
	}
	sess = &session{Username: username, Role: r, CSRF: csrf, Expires: time.Now().Add(12 * time.Hour)}
	s.mu.Lock()
	s.m[token] = sess
	s.mu.Unlock()
	return token, sess, nil
}

func (s *sessionStore) get(token string) *session {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[token]
	if !ok {
		return nil
	}
	if time.Now().After(sess.Expires) {
		delete(s.m, token)
		return nil
	}
	return sess
}

// deleteUserSessions ends every session of a user (suspend/delete/reset),
// optionally keeping one token (the caller's own password change).
func (s *sessionStore) deleteUserSessions(username, keepToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for token, sess := range s.m {
		if sess.Username == username && token != keepToken {
			delete(s.m, token)
		}
	}
}

func (s *sessionStore) delete(token string) {
	s.mu.Lock()
	delete(s.m, token)
	s.mu.Unlock()
}

// --- Login rate limiting: max 5 failures per IP per 5 minutes ---

type loginLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{failures: map[string][]time.Time{}} }

func (l *loginLimiter) allowed(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-5 * time.Minute)
	kept := l.failures[ip][:0]
	for _, t := range l.failures[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.failures[ip] = kept
	return len(kept) < 5
}

func (l *loginLimiter) recordFailure(ip string) {
	l.mu.Lock()
	l.failures[ip] = append(l.failures[ip], time.Now())
	l.mu.Unlock()
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.failures, ip)
	l.mu.Unlock()
}

// verifyPanelPassword checks a panel user's PBKDF2 hash.
func verifyPanelPassword(u *PanelUser, password string) bool {
	rec := &adminRecord{Salt: u.Salt, Hash: u.Hash, Iterations: u.Iterations}
	return verifyPassword(rec, password)
}

// saveAdmin rewrites data/admin.json (admin password change), mode 0600.
func saveAdmin(dataDir string, rec *adminRecord) error {
	out, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dataDir, "admin.json.tmp")
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dataDir, "admin.json"))
}
