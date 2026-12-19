//go:build linux

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartSerializesSavedProfileReplacement(t *testing.T) {
	dir := t.TempDir()
	// Keep the mock mixed inbound. This test has no LAN helper.
	if err := os.WriteFile(filepath.Join(dir, "profile-defaults.json"), []byte(`{"connection":{"mode":"profile"},"vload":{"fake_dns":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(dir, "core")
	// The core check pauses while a second request tries replacing the saved profile.
	script := "#!/bin/sh\ntouch '" + dir + "/checking'\nwhile [ ! -f '" + dir + "/release' ]; do sleep 0.02; done\nexit 1\n"
	if e := os.WriteFile(core, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	a := &app{dir: dir, core: core, host: "127.0.0.1:8787", runtime: &coreRuntime{}}
	body := `{"name":"original","config":{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19879}],"outbounds":[{"type":"direct"}]}}`
	os.WriteFile(filepath.Join(dir, "profile.json"), []byte(body), 0600)
	startDone := make(chan struct{})
	go func() {
		defer close(startDone)
		a.connection(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/start", nil))
	}()
	defer os.WriteFile(filepath.Join(dir, "release"), nil, 0600)
	end := time.Now().Add(3 * time.Second)
	for {
		if _, e := os.Stat(filepath.Join(dir, "checking")); e == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("core check did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	saveDone := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/api/profile", strings.NewReader(strings.Replace(body, "original", "replacement", 1)))
		r.Header.Set("Content-Type", "application/json")
		a.profile(w, r)
		saveDone <- w.Code
	}()
	select {
	case <-saveDone:
		t.Fatal("saved profile changed during core startup")
	case <-time.After(100 * time.Millisecond):
	}
	os.WriteFile(filepath.Join(dir, "release"), nil, 0600)
	select {
	case <-startDone:
	case <-time.After(3 * time.Second):
		t.Fatal("start did not finish")
	}
	select {
	case code := <-saveDone:
		if code != 200 {
			t.Fatal(code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("save did not resume")
	}
}
