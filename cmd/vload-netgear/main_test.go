package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testApp(t *testing.T) *app {
	t.Helper()
	return &app{login: testLogin(strings.Repeat("a", 64)), dir: t.TempDir(), token: strings.Repeat("a", 64), host: "127.0.0.1:8787"}
}
func request(a *app, method, path, body, token, origin, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	r.Host = host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", token)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	return w
}
func TestAccessBoundary(t *testing.T) {
	a := testApp(t)
	for _, c := range []struct {
		token, origin, host string
		code                int
	}{
		{"", "", a.host, 401}, {"Bearer wrong", "", a.host, 401},
		{"Bearer " + a.token, "http://evil.example", a.host, 403},
		{"Bearer " + a.token, "", "evil.example", 403},
		{"Bearer " + a.token, "http://" + a.host, a.host, 200},
	} {
		w := request(a, "GET", "/api/status", "", c.token, c.origin, c.host)
		if w.Code != c.code {
			t.Fatalf("got %d want %d", w.Code, c.code)
		}
	}
}
func TestProfileRoundTripAndFailedSavePreservesDraft(t *testing.T) {
	a := testApp(t)
	auth := "Bearer " + a.token
	body := `{"name":"Reality test","config":{"outbounds":[{"type":"vless","tag":"proxy","uuid":"synthetic-only","tls":{"enabled":true,"reality":{"enabled":true,"public_key":"test"}},"snispoof":{"enabled":true,"future_field":17}}],"future_config":{"preserve":true}}}`
	if w := request(a, "PUT", "/api/profile", body, auth, "", a.host); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	before, _ := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	for _, bad := range []string{`{"name":"bad","config":null}`, `{"name":"bad","config":{"outbounds":[]}}`, body + ` {}`, strings.Repeat("x", (1<<20)+1)} {
		if w := request(a, "PUT", "/api/profile", bad, auth, "", a.host); w.Code != 400 {
			t.Fatalf("invalid body accepted: %d", w.Code)
		}
	}
	after, _ := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	if string(before) != string(after) {
		t.Fatal("failed save changed stored draft")
	}
	w := request(a, "GET", "/api/profile", "", auth, "", a.host)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var v struct {
		Profile profile `json:"profile"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v.Profile.Config), "future_field") || !strings.Contains(string(v.Profile.Config), "future_config") {
		t.Fatal("unknown native options lost")
	}
	// Replacing an existing profile must also work on the preview host.
	if w := request(a, "PUT", "/api/profile", strings.Replace(body, "Reality test", "WS test", 1), auth, "", a.host); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
func TestNoFalseRuntimeClaim(t *testing.T) {
	a := testApp(t)
	w := request(a, "GET", "/api/status", "", "Bearer "+a.token, "", a.host)
	var s map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s["vpn_running"] != false || s["core_integrated"] != false || s["management_running"] != true {
		t.Fatal("preview claimed runtime access")
	}
	w = request(a, "GET", "/", "", "", "", a.host)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("missing page or CSP")
	}
}

func testLogin(session string) *loginState {
	return &loginState{sessions: map[string]time.Time{session: time.Now().Add(time.Hour)}}
}
