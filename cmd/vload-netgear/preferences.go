package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Routing preferences apply to the next start. Other sections seed new
// profiles. Saving never rewrites profiles or interrupts a running connection.
func (a *app) preferencesAPI(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := filepath.Join(a.dir, "profile-defaults.json")
	switch r.Method {
	case "GET":
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			data, _ := web.ReadFile("web/android-global-defaults.json")
			var defaults map[string]json.RawMessage
			if json.Unmarshal(data, &defaults) != nil {
				http.Error(w, "default settings unavailable", 500)
				return
			}
			respond(w, defaults)
			return
		}
		if err != nil {
			http.Error(w, "cannot read settings", 500)
			return
		}
		var v map[string]json.RawMessage
		if json.Unmarshal(b, &v) != nil {
			http.Error(w, "stored settings are invalid", 500)
			return
		}
		respond(w, v)
	case "PUT":
		var v map[string]json.RawMessage
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if d.Decode(&v) != nil || v == nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid settings", 400)
			return
		}
		for k, value := range v {
			if k != "log" && k != "dns" && k != "route" && k != "ntp" && k != "certificate" && k != "vload" && k != "connection" {
				http.Error(w, "unsupported global settings section", 400)
				return
			}
			var obj map[string]json.RawMessage
			if json.Unmarshal(value, &obj) != nil || obj == nil {
				http.Error(w, "settings section must be an object", 400)
				return
			}
		}
		if raw, ok := v["connection"]; ok {
			var connection map[string]json.RawMessage
			_ = json.Unmarshal(raw, &connection)
			var mode string
			if raw, ok := connection["large_tcp"]; ok {
				if string(raw) != "true" && string(raw) != "false" {
					http.Error(w, "invalid TCP buffer preference", 400)
					return
				}
				delete(connection, "large_tcp")
			}
			if len(connection) != 1 || json.Unmarshal(connection["mode"], &mode) != nil || (mode != "lan" && mode != "profile") {
				http.Error(w, "choose LAN sharing or the profile inbound", 400)
				return
			}
		}
		if raw, ok := v["vload"]; ok {
			var settings map[string]json.RawMessage
			_ = json.Unmarshal(raw, &settings)
			for k, value := range settings {
				valid := false
				if k == "fake_dns" || k == "prefer_bbr" {
					var b bool
					valid = string(value) != "null" && json.Unmarshal(value, &b) == nil
				}
				if k == "traffic_sniffing" {
					var mode string
					_ = json.Unmarshal(value, &mode)
					valid = mode == "off" || mode == "routing" || mode == "destination" || mode == "static-quic"
				}
				if !valid {
					http.Error(w, "invalid routing preference", 400)
					return
				}
			}
		}
		if writePrivateJSON(path, v) != nil {
			http.Error(w, "cannot save settings", 500)
			return
		}
		respond(w, map[string]string{"message": "Settings saved. Sharing mode, FakeDNS, traffic sniffing and BBR apply on the next Start, including imported profiles. A running connection is unchanged. Other defaults apply to new profiles."})
	default:
		http.Error(w, "method not allowed", 405)
	}
}
