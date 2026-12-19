package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPassthroughSwitch(t *testing.T) {
	dir := t.TempDir()
	a := &app{dir: dir, runtime: &coreRuntime{helper: "/synthetic"}}
	call := func(mode string) int {
		r := httptest.NewRequest("POST", "/api/upstream", strings.NewReader(`{"mode":"`+mode+`"}`))
		w := httptest.NewRecorder()
		a.upstreamAPI(w, r)
		return w.Code
	}
	if upstream(dir).Mode != "netgear" || call("invalid") != 400 || call("direct") != 200 || upstream(dir).Mode != "direct" {
		t.Fatal("mode")
	}
	if err := a.runtime.start("/invalid", dir, "", nil); err == nil || !strings.Contains(err.Error(), "Netgear VPN") {
		t.Fatal("direct start")
	}
	if call("netgear") != 200 || upstream(dir).Mode != "netgear" {
		t.Fatal("return")
	}
	if err := os.WriteFile(filepath.Join(dir, "autostart"), []byte("enabled"), 0600); err != nil {
		t.Fatal(err)
	}
	if call("direct") != 200 || !a.autostart() {
		t.Fatal("preference lost")
	}
	a.resume()
	if a.runtime.cmd != nil || a.runtime.lastError != "" {
		t.Fatal("autostart not paused")
	}
	if call("netgear") != 409 || upstream(dir).Mode != "direct" {
		t.Fatal("rollback")
	}
}
func TestRemovedMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "upstream.json"), []byte(`{"mode":"peer"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if upstream(dir).Mode != "netgear" {
		t.Fatal("old mode not normalized")
	}
	a := &app{dir: dir, runtime: &coreRuntime{helper: "/synthetic"}}
	w := httptest.NewRecorder()
	a.upstreamAPI(w, httptest.NewRequest("POST", "/api/upstream", strings.NewReader(`{"mode":"peer"}`)))
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
}
