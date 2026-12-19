package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
)

// Only the router inbound is changed. Locked remote credentials stay private.
func (a *app) lockedLAN(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil || a.runtime.helper == "" {
		http.Error(w, "LAN routing is unavailable", 409)
		return
	}
	if a.profileChangeBlocked() {
		http.Error(w, "stop the proxy and complete cleanup first", 409)
		return
	}
	path := filepath.Join(a.dir, "profile.json")
	b, err := os.ReadFile(path)
	var p profile
	if err != nil || json.Unmarshal(b, &p) != nil || !p.LockedImport {
		http.Error(w, "select a locked profile first", 409)
		return
	}
	var c map[string]json.RawMessage
	if json.Unmarshal(p.Config, &c) != nil || c == nil {
		http.Error(w, "stored profile is invalid", 500)
		return
	}
	c["inbounds"] = json.RawMessage(`[{"type":"tproxy","tag":"lan","listen":"127.0.0.1","listen_port":2080}]`)
	p.Config, err = json.Marshal(c)
	if err != nil || writePrivateJSON(path, p) != nil {
		http.Error(w, "cannot save LAN mode", 500)
		return
	}
	respond(w, map[string]string{"message": "Selected locked profile now uses LAN IPv4 routing. Nothing has started. Check the saved profile before starting; forwarded IPv6 is blocked while running."})
}
