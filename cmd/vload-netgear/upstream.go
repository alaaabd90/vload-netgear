package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
)

type upstreamChoice struct {
	Mode string `json:"mode"`

	Restart bool `json:"restart,omitempty"`
}

func upstream(dir string) upstreamChoice {
	b, e := os.ReadFile(filepath.Join(dir, "upstream.json"))
	var u upstreamChoice
	if e != nil || json.Unmarshal(b, &u) != nil || (u.Mode != "netgear" && u.Mode != "direct") {
		return upstreamChoice{Mode: "netgear"}
	}
	return u
}
func (a *app) restoreProfile() error {
	b, e := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	var p profile
	if e != nil || json.Unmarshal(b, &p) != nil {
		return errors.New("profile unavailable")
	}
	config, e := a.effectiveConfig(p.Config)
	if e != nil {
		return e
	}
	if e = a.runtime.start(a.core, a.dir, a.host, config); e != nil {
		return e
	}
	var meta map[string]json.RawMessage
	_ = json.Unmarshal(config, &meta)
	a.activeRouting = meta["vload"]
	return nil
}
func (a *app) upstreamAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	var input struct {
		Mode string `json:"mode"`
	}
	if !decodeLogin(w, r, &input) {
		return
	}
	if input.Mode != "netgear" && input.Mode != "direct" {
		http.Error(w, "Unknown mode", 400)
		return
	}
	if a.runtime == nil || a.runtime.helper == "" {
		http.Error(w, "Netgear only", 409)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	prior := upstream(a.dir)
	if prior.Mode == input.Mode {
		respond(w, map[string]string{"message": "Already selected."})
		return
	}
	next := upstreamChoice{Mode: input.Mode}
	running, _, _ := a.runtime.snapshot()
	next.Restart = next.Mode == "direct" && running
	if running || a.runtime.cleanupRequired() {
		a.runtime.stop()
	}
	if a.runtime.cleanupRequired() {
		http.Error(w, "Network cleanup incomplete. Retry Stop.", 409)
		return
	}
	a.activeRouting = nil
	path := filepath.Join(a.dir, "upstream.json")
	if writePrivateJSON(path, next) != nil {
		if running {
			_ = a.restoreProfile()
		}
		http.Error(w, "Could not save mode. Check VPN status.", 500)
		return
	}
	if next.Mode != "direct" && (running || prior.Restart || prior.Mode == "direct" && a.autostart()) {
		if e := a.restoreProfile(); e != nil {
			if writePrivateJSON(path, prior) != nil {
				http.Error(w, "Could not restore the previous mode. Check settings.", 500)
				return
			}
			if running && a.restoreProfile() != nil {
				http.Error(w, "Previous mode restored but VPN restart failed. Check profile.", 500)
				return
			}
			http.Error(w, "Could not start in this mode. Restored previous settings. Check the profile and device support.", 409)
			return
		}
	}
	respond(w, map[string]string{"message": "Mode saved. Reload any page that was open during the switch."})
}
