package main

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// Clock repair is available before owner activation, but only through the
// existing authenticated, Host/Origin-checked management handler. It does not
// change the activation signature or freshness rules.
func (a *app) clockAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		respond(w, map[string]any{"unix_ms": time.Now().UnixMilli()})
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v struct {
		UnixMS int64 `json:"unix_ms"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.UnixMS < 1704067200000 || v.UnixMS >= 2145916800000 {
		http.Error(w, "provide a UTC timestamp between 2024 and 2038", 400)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime != nil {
		a.runtime.mu.Lock()
		busy := a.runtime.cmd != nil || a.runtime.dirty
		a.runtime.mu.Unlock()
		if busy {
			http.Error(w, "stop the proxy and complete network cleanup before changing time", 409)
			return
		}
	}
	set := a.setClock
	if set == nil {
		set = setSystemClock
	}
	if err := set(time.UnixMilli(v.UnixMS)); err != nil {
		http.Error(w, "router clock could not be changed; system time permission is required", 503)
		return
	}
	respond(w, map[string]any{"unix_ms": time.Now().UnixMilli(), "message": "Router system time updated. Generate a fresh activation code. Recheck time after reboot; this does not configure persistent network time."})
}
