package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const passwordIterations = 600000

type passwordRecord struct {
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"hash"`
	Iterations int    `json:"iterations"`
}
type loginState struct {
	mu          sync.Mutex
	dir         string
	record      passwordRecord
	sessions    map[string]time.Time
	nextAttempt time.Time
	recentKey   [32]byte
	recentMAC   []byte
	recentUntil time.Time
}

func makePassword(password string) (passwordRecord, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return passwordRecord{}, err
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	return passwordRecord{salt, hash, passwordIterations}, err
}
func (s *loginState) matches(password string) bool {
	hash, err := pbkdf2.Key(sha256.New, password, s.record.Salt, s.record.Iterations, 32)
	return err == nil && subtle.ConstantTimeCompare(hash, s.record.Hash) == 1
}

// Only populated after PBKDF2 verification. Process-local, never persisted.
// Caller holds mu. Password changes always require full verification.
func (s *loginState) loginMatches(password string) bool {
	if time.Now().Before(s.recentUntil) {
		h := hmac.New(sha256.New, s.recentKey[:])
		h.Write([]byte(password))
		return hmac.Equal(h.Sum(nil), s.recentMAC)
	}
	s.clearRecent()
	if !s.matches(password) {
		return false
	}
	if _, err := rand.Read(s.recentKey[:]); err == nil {
		h := hmac.New(sha256.New, s.recentKey[:])
		h.Write([]byte(password))
		s.recentMAC = h.Sum(nil)
		s.recentUntil = time.Now().Add(30 * time.Minute)
		deadline := s.recentUntil
		time.AfterFunc(30*time.Minute, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.recentUntil == deadline {
				s.clearRecent()
			}
		})
	}
	return true
}
func (s *loginState) clearRecent() {
	clear(s.recentKey[:])
	clear(s.recentMAC)
	s.recentMAC = nil
	s.recentUntil = time.Time{}
}
func loadLogin(dir string) (*loginState, error) {
	s := &loginState{dir: dir, sessions: make(map[string]time.Time)}
	path := filepath.Join(dir, "dashboard-password.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		record, e := makePassword("admin")
		if e != nil {
			return nil, e
		}
		data, e := json.Marshal(record)
		if e != nil {
			return nil, e
		}
		if e = privateNewIdentity(path, data); e != nil && !os.IsExist(e) {
			return nil, e
		}
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(b, &s.record) != nil || len(s.record.Salt) != 32 || len(s.record.Hash) != 32 || s.record.Iterations != passwordIterations {
		return nil, errors.New("invalid dashboard password file; preserved")
	}
	return s, nil
}
func (s *loginState) authorized(r *http.Request) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	expiry, ok := s.sessions[key]
	if !ok {
		return false
	}
	if time.Now().After(expiry) {
		delete(s.sessions, key)
		return false
	}
	return true
}
func decodeLogin(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func (a *app) loginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeLogin(w, r, &v) {
		return
	}
	if a.login == nil {
		http.Error(w, "login unavailable", 503)
		return
	}
	s := a.login
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.nextAttempt) {
		http.Error(w, "Wait a moment before trying again.", 429)
		return
	}
	if v.Username != "admin" || len(v.Password) > 256 || !s.loginMatches(v.Password) {
		s.nextAttempt = time.Now().Add(time.Second)
		http.Error(w, "Username or password not accepted.", 401)
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		http.Error(w, "login unavailable", 503)
		return
	}
	now := time.Now()
	for k, expiry := range s.sessions {
		if now.After(expiry) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 16 {
		http.Error(w, "Too many open sessions. Sign out of another dashboard or wait for expiry.", 429)
		return
	}
	key := hex.EncodeToString(b)
	s.sessions[key] = now.Add(8 * time.Hour)
	respond(w, map[string]string{"session": key, "username": "admin"})
}
func (a *app) logoutAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	a.login.mu.Lock()
	delete(a.login.sessions, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	a.login.mu.Unlock()
	respond(w, map[string]bool{"signed_out": true})
}
func (a *app) passwordAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decodeLogin(w, r, &v) {
		return
	}
	if len(v.New) < 1 || len(v.New) > 256 || !utf8.ValidString(v.New) || len(v.Current) > 256 {
		http.Error(w, "Password must contain 1 to 256 UTF-8 bytes.", 400)
		return
	}
	s := a.login
	s.mu.Lock()
	defer s.mu.Unlock()
	// Recheck after acquiring the lock: password changes revoke every old session.
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if expiry, ok := s.sessions[key]; !ok || time.Now().After(expiry) {
		http.Error(w, "Sign in again.", 401)
		return
	}
	if time.Now().Before(s.nextAttempt) {
		http.Error(w, "Wait a moment before trying again.", 429)
		return
	}
	if !s.matches(v.Current) {
		s.nextAttempt = time.Now().Add(time.Second)
		http.Error(w, "Current password not accepted.", 401)
		return
	}
	record, err := makePassword(v.New)
	if err != nil {
		http.Error(w, "cannot change password", 500)
		return
	}
	data, err := json.Marshal(record)
	if err != nil || privateAtomic(filepath.Join(s.dir, "dashboard-password.json"), data) != nil {
		http.Error(w, "cannot save password; previous password retained", 500)
		return
	}
	s.clearRecent()
	s.record = record
	s.sessions = make(map[string]time.Time)
	respond(w, map[string]string{"message": "Password changed. Sign in as admin with your new password."})
}
