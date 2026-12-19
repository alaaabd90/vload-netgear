package main

import (
	"net/http"
	"os"
)

// Each VPN start enables pacing. A manual change lasts for this session.
const pacingOn = "/run/vload-pacing-on"

func pacingEnabled(path string) bool { _, err := os.Lstat(path); return err == nil }
func enablePacing(path string) error {
	err := os.Mkdir(path, 0700)
	if os.IsExist(err) {
		if info, e := os.Lstat(path); e == nil && info.IsDir() {
			return nil
		}
	}
	return err
}
func pacingHandler(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		var err error
		switch r.URL.RawQuery {
		case "on":
			err = enablePacing(path)
		case "off":
			err = os.Remove(path)
			if os.IsNotExist(err) {
				err = nil
			}
		default:
			http.Error(w, "Unknown pacing setting", 400)
			return
		}
		enabled := pacingEnabled(path)
		if err != nil || enabled != (r.URL.RawQuery == "on") {
			http.Error(w, "Could not change CPU pacing", 503)
			return
		}
		respond(w, map[string]bool{"cpu_pacing": enabled})
	}
}
