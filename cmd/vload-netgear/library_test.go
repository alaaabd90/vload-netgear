package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLibraryKeepsCredentialsOutOfListingAndPreservesFields(t *testing.T) {
	a := testApp(t)
	auth := "Bearer " + a.token
	body := `{"name":"Saved profile","config":{"outbounds":[{"type":"trojan","password":"synthetic-private-password","future_field":42}]}}`
	w := request(a, "POST", "/api/library", body, auth, "", a.host)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var saved map[string]string
	json.Unmarshal(w.Body.Bytes(), &saved)
	id := saved["id"]
	if !validProfileID(id) {
		t.Fatal("bad id")
	}
	w = request(a, "GET", "/api/library", "", auth, "", a.host)
	if w.Code != 200 || strings.Contains(w.Body.String(), "synthetic-private-password") {
		t.Fatal("listing leaks credentials")
	}
	w = request(a, "GET", "/api/library/"+id, "", auth, "", a.host)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "future_field") {
		t.Fatal("profile lost options")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "profile.json")); !os.IsNotExist(err) {
		t.Fatal("library changed active draft")
	}
	if w = request(a, "GET", "/api/library/"+id, "", "", "", a.host); w.Code != 401 {
		t.Fatal("unauthenticated library")
	}
	if w = request(a, "DELETE", "/api/library/invalid", "", auth, "", a.host); w.Code != 400 {
		t.Fatal("invalid id accepted")
	}
	if w = request(a, "DELETE", "/api/library/"+id, "", auth, "", a.host); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = request(a, "GET", "/api/library/"+id, "", auth, "", a.host); w.Code != 404 {
		t.Fatal("deleted profile remained")
	}
}
func TestRunningOrDirtyProxyProtectsStartupProfile(t *testing.T) {
	a := testApp(t)
	a.runtime = &coreRuntime{cmd: &exec.Cmd{}}
	body := `{"name":"new","config":{"outbounds":[{"type":"direct"}]}}`
	for _, dirty := range []bool{false, true} {
		if dirty {
			a.runtime.cmd = nil
			a.runtime.dirty = true
		}
		w := request(a, "PUT", "/api/profile", body, "Bearer "+a.token, "", a.host)
		if w.Code != 409 {
			t.Fatal("running/dirty profile overwrite", w.Code)
		}
	}
}
