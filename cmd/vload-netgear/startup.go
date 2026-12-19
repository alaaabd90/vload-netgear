package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

func (a *app) autostart() bool {
	_, err := os.Stat(filepath.Join(a.dir, "autostart"))
	return err == nil
}
func (a *app) startup(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v struct {
		Enabled *bool `json:"enabled"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Enabled == nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "expected enabled boolean", 400)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	path := filepath.Join(a.dir, "autostart")
	if *v.Enabled {
		if a.runtime == nil {
			http.Error(w, "start the proxy successfully first", 409)
			return
		}
		running, _, _ := a.runtime.snapshot()
		if !running {
			http.Error(w, "start the proxy successfully first", 409)
			return
		}
		if err := os.WriteFile(path, []byte("enabled\n"), 0600); err != nil {
			http.Error(w, "cannot save startup preference", 500)
			return
		}
	} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		http.Error(w, "cannot save startup preference", 500)
		return
	}
	respond(w, map[string]any{"enabled": *v.Enabled})
}
func (a *app) resume() {
	if a.identity != nil && !a.identity.active(a.dir) {
		return
	}
	if !a.autostart() || a.runtime == nil || upstream(a.dir).Mode == "direct" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	var p profile
	if err == nil && json.Unmarshal(b, &p) == nil {
		effective, composeErr := a.effectiveConfig(p.Config)
		err = composeErr
		if err == nil {
			err = a.runtime.start(a.core, a.dir, a.host, effective)
			if err == nil {
				var running map[string]json.RawMessage
				_ = json.Unmarshal(effective, &running)
				a.activeRouting = running["vload"]
			}
		}
		if err != nil {
			a.runtime.mu.Lock()
			a.runtime.lastError = "Saved profile did not start. Edit the profile and start manually."
			a.runtime.mu.Unlock()
		}
	}
}
