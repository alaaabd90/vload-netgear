package main

import (
	"errors"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestClockRepairBoundary(t *testing.T) {
	calls := 0
	a := &app{dir: t.TempDir(), token: "test", login: testLogin("test"), host: "router.test", identity: testIdentity(t), runtime: &coreRuntime{}, setClock: func(v time.Time) error {
		calls++
		if v.UnixMilli() != 1800000000000 {
			t.Fatal("wrong timestamp")
		}
		return nil
	}}
	h := a.handler()
	request := func(method, body, auth, origin string) int {
		r := httptest.NewRequest(method, "http://router.test/api/clock", strings.NewReader(body))
		r.Header.Set("Authorization", auth)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	valid := `{"unix_ms":1800000000000}`
	for _, tc := range []struct {
		method, body, auth, origin string
		code                       int
	}{
		{"GET", "", "", "", 401},
		{"POST", valid, "Bearer test", "http://foreign.test", 403},
		{"GET", "", "Bearer test", "", 200},
		{"PUT", valid, "Bearer test", "", 405},
		{"POST", `{}`, "Bearer test", "", 400},
		{"POST", `{"unix_ms":1}`, "Bearer test", "", 400},
		{"POST", `{"unix_ms":2145916800000}`, "Bearer test", "", 400},
		{"POST", `{"unix_ms":1800000000000.5}`, "Bearer test", "", 400},
		{"POST", valid + `{}`, "Bearer test", "", 400},
		{"POST", `{"unix_ms":1800000000000,"extra":1}`, "Bearer test", "", 400},
		{"POST", strings.Repeat(" ", 129) + valid, "Bearer test", "", 400},
	} {
		if got := request(tc.method, tc.body, tc.auth, tc.origin); got != tc.code {
			t.Fatalf("%s: %d want %d", tc.method, got, tc.code)
		}
	}
	if calls != 0 {
		t.Fatal("invalid request changed clock")
	}
	if got := request("POST", valid, "Bearer test", ""); got != 200 || calls != 1 {
		t.Fatalf("valid repair: %d / %d", got, calls)
	}
	a.runtime.cmd = &exec.Cmd{}
	if got := request("POST", valid, "Bearer test", ""); got != 409 {
		t.Fatal("changed clock while running")
	}
	a.runtime.cmd = nil
	a.runtime.dirty = true
	if got := request("POST", valid, "Bearer test", ""); got != 409 {
		t.Fatal("changed clock with cleanup pending")
	}
	a.runtime.dirty = false
	a.setClock = func(time.Time) error { return errors.New("synthetic denial") }
	if got := request("POST", valid, "Bearer test", ""); got != 503 {
		t.Fatal("permission failure reported success")
	}
	if a.identity.active(a.dir) {
		t.Fatal("clock repair bypassed activation")
	}
}
