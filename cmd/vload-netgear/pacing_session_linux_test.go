package main

import (
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSessionPacing(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("test listener requires Python")
	}
	d := t.TempDir()
	core := filepath.Join(d, "listener")
	if err := os.WriteFile(core, []byte(`#!/usr/bin/env python3
import sys,socket,json,time
if sys.argv[1]=="check":sys.exit(0)
s=socket.socket()
s.bind(('127.0.0.1',json.load(open(sys.argv[-1]))['inbounds'][0]['listen_port']))
s.listen()
time.sleep(60)
`), 0700); err != nil {
		t.Fatal(err)
	}
	c := coreRuntime{pacingPath: filepath.Join(d, "pace")}
	defer c.stop()
	for i := 0; i < 3; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		cfg := []byte(fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}]}`, port))
		if err = c.start(core, d, "127.0.0.1:8787", cfg); err != nil {
			t.Fatal(err)
		}
		if !pacingEnabled(c.pacingPath) {
			t.Fatal("not enabled on start")
		}
		for _, op := range []string{"off", "on", "off"} {
			w := httptest.NewRecorder()
			pacingHandler(c.pacingPath)(w, httptest.NewRequest("POST", "/api/cpu-pacing?"+op, nil))
			c.snapshot()
			if w.Code != 200 || pacingEnabled(c.pacingPath) != (op == "on") {
				t.Fatal(op, w.Code)
			}
			if op == "off" && (c.start(core, d, "127.0.0.1:8787", cfg) == nil || pacingEnabled(c.pacingPath)) {
				t.Fatal("duplicate start reset switch")
			}
		}
		c.stop()
	}
}
