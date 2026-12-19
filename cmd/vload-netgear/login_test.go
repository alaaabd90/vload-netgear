package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordLoginAndPersistence(t *testing.T) {
	dir := t.TempDir()
	state, err := loadLogin(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{dir: dir, host: "127.0.0.1:8787", login: state, identity: testIdentity(t)}
	send := func(path, body, session string) int { return request(a, "POST", path, body, session, "", a.host).Code }
	login := func(password string) string {
		b, _ := json.Marshal(map[string]string{"username": "admin", "password": password})
		w := request(a, "POST", "/api/login", string(b), "", "", a.host)
		if w.Code != 200 {
			t.Fatalf("login status %d", w.Code)
		}
		var d map[string]string
		json.Unmarshal(w.Body.Bytes(), &d)
		if len(d["session"]) != 64 {
			t.Fatal("bad session")
		}
		return "Bearer " + d["session"]
	}
	first := login("admin")
	second := login("admin")
	if w := request(a, "GET", "/api/identity", "", first, "", a.host); w.Code != 200 || strings.Contains(w.Body.String(), "recipient_key") || strings.Contains(w.Body.String(), "device_id") {
		t.Fatal("pre-activation identity disclosure")
	}
	if request(a, "GET", "/api/status", "", "Bearer old-setup-token", "", a.host).Code != 401 {
		t.Fatal("legacy token accepted")
	}
	if send("/api/password", `{"current_password":"admin","new_password":"changed test password","username":"other"}`, first) != 400 {
		t.Fatal("username mutation accepted")
	}
	if send("/api/password", `{"current_password":"admin","new_password":""}`, first) != 400 {
		t.Fatal("empty password accepted")
	}
	if send("/api/password", `{"current_password":"wrong","new_password":"changed test password"}`, first) != 401 {
		t.Fatal("wrong current password accepted")
	}
	state.nextAttempt = time.Time{}
	if send("/api/password", `{"current_password":"admin","new_password":"changed test password"}`, first) != 200 {
		t.Fatal("password change failed")
	}
	for _, old := range []string{first, second} {
		if request(a, "GET", "/api/status", "", old, "", a.host).Code != 401 {
			t.Fatal("old session survived password change")
		}
	}
	saved, err := os.ReadFile(filepath.Join(dir, "dashboard-password.json"))
	if err != nil || strings.Contains(string(saved), "changed test password") {
		t.Fatal("plaintext password stored")
	}
	state, err = loadLogin(dir)
	if err != nil {
		t.Fatal(err)
	}
	a.login = state
	if send("/api/login", `{"username":"admin","password":"admin"}`, "") != 401 {
		t.Fatal("default password restored after reload")
	}
	if send("/api/login", `{"username":"admin","password":"wrong"}`, "") != 429 {
		t.Fatal("login rate limit missing")
	}
	state.nextAttempt = time.Time{}
	session := login("changed test password")
	if send("/api/logout", "", session) != 200 || request(a, "GET", "/api/status", "", session, "", a.host).Code != 401 {
		t.Fatal("logout failed")
	}
	if send("/api/login", `{"username":"other","password":"changed test password"}`, "") != 401 {
		t.Fatal("username not fixed")
	}
	if w := request(a, "POST", "/api/login", `{"username":"admin","password":"changed test password"}`, "", "http://foreign.test", a.host); w.Code != 403 {
		t.Fatal("login accepted foreign origin")
	}
	os.WriteFile(filepath.Join(dir, "dashboard-password.json"), []byte("broken"), 0600)
	if _, err = loadLogin(dir); err == nil {
		t.Fatal("corrupt password reset to default")
	}
}
