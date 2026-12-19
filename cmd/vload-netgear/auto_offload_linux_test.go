package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoOffloadSession(t *testing.T) {
	dir := t.TempDir()
	helper := filepath.Join(dir, "helper")
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$1\" >>'" + log + "'\ncase $1 in gro-restore) echo restored;; hw-enable) echo unsupported;; tx-enable) echo unavailable;; wifi-enable) echo 'wlan0 testing';; *) echo testing;; esac\n"
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	c := &coreRuntime{helper: helper, done: done, ready: true, transparent: true, restored: make(map[string]bool)}
	for _, k := range []string{"gro", "hw", "tx", "wifi"} {
		if c.tryOffload(done, k) != (k == "tx" || k == "wifi") {
			t.Fatal(k)
		}
	}
	a := &app{runtime: c}
	w := httptest.NewRecorder()
	a.batching(w, httptest.NewRequest("POST", "/api/batching?restore", nil))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	c.tryOffload(done, "gro")
	c.tryOffload(make(chan struct{}), "hw")
	c.transparent = false
	c.tryOffload(done, "tx")
	c.transparent = true
	c.ready = false
	c.tryOffload(done, "wifi")
	b, err := os.ReadFile(log)
	if err != nil || strings.TrimSpace(string(b)) != "gro-enable\nhw-enable\ntx-enable\nwifi-enable\ngro-restore" {
		t.Fatal(string(b), err)
	}
}
