package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"
)

func (a *app) identityAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.identity == nil {
		http.Error(w, "identity unavailable", 503)
		return
	}
	active := a.identity.active(a.dir)
	result := map[string]any{"unix_ms": time.Now().UnixMilli(), "active": active, "request": a.identity.request()}
	if active {
		result["recipient_key"] = a.identity.recipient()
		result["device_id"] = a.identity.hwid
		result["id_kind"] = "persistent installation key fingerprint"
		result["key_protection"] = "private router filesystem; not hardware-backed"
	}
	respond(w, result)
}
func (a *app) activationAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.identity == nil {
		http.Error(w, "identity unavailable", 503)
		return
	}
	var v struct {
		Token string `json:"token"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		http.Error(w, "invalid activation request", 400)
		return
	}
	if d.Decode(new(any)) != io.EOF {
		http.Error(w, "unexpected trailing content", 400)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.identity.accept(a.dir, v.Token); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	respond(w, map[string]any{"active": true})
}
func (a *app) lockedImportAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.identity == nil {
		http.Error(w, "identity unavailable", 503)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lockedLimit+321))
	if err != nil {
		http.Error(w, "locked profile is too large", 400)
		return
	}
	cleartext, err := a.identity.decryptProfile(b)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	defer clear(cleartext)
	if !utf8.Valid(cleartext) {
		http.Error(w, "profile contains invalid UTF-8", 400)
		return
	}
	// Locked profiles never expose decrypted credentials through browser APIs.
	// Conversion stays server-side; unsupported representations fail closed.
	p, err := parseLockedNative(cleartext)
	if err != nil {
		http.Error(w, "This Vload export contains an unsupported format or invalid options. No profile was imported.", 422)
		return
	}
	p.LockedImport = true
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := filepath.Join(a.dir, "profiles")
	if os.MkdirAll(dir, 0700) != nil {
		http.Error(w, "cannot access profile library", 500)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) >= 100 {
		http.Error(w, "profile library unavailable or full", 409)
		return
	}
	idBytes := make([]byte, 16)
	if _, err = rand.Read(idBytes); err != nil {
		http.Error(w, "cannot allocate profile", 500)
		return
	}
	id := hex.EncodeToString(idBytes)
	if writePrivateJSON(filepath.Join(dir, id+".json"), p) != nil {
		http.Error(w, "cannot save locked profile", 500)
		return
	}
	respond(w, map[string]string{"id": id, "name": p.Name, "message": "Locked profile imported into library. Editing and export are disabled. Nothing has been started."})
}

func parseLockedNative(data []byte) (profile, error) {
	if bytes.Contains(data, []byte("://")) && len(bytes.TrimSpace(data)) > 0 && bytes.TrimSpace(data)[0] != '{' {
		return lockedLink(data)
	}
	if p, e := parseProfile(bytes.NewReader(data)); e == nil {
		return p, nil
	}
	var config map[string]json.RawMessage
	if e := json.Unmarshal(data, &config); e != nil {
		return profile{}, e
	}
	b, e := json.Marshal(profile{Name: "Locked profile", Config: data})
	if e != nil {
		return profile{}, e
	}
	return parseProfile(bytes.NewReader(b))
}

// Plain .vload exports use the same server-side converter as decrypted exports.
// Encrypted bytes are never decrypted by this preview endpoint.
func (a *app) importPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lockedLimit))
	if err != nil || !utf8.Valid(b) || bytes.HasPrefix(b, []byte("VLDP")) {
		http.Error(w, "invalid plain profile", 400)
		return
	}
	p, err := parseLockedNative(b)
	if err != nil {
		http.Error(w, "This Vload export contains an unsupported format or option. Nothing was imported.", 422)
		return
	}
	p.LockedImport = false
	respond(w, map[string]any{"profiles": []profile{p}})
}
