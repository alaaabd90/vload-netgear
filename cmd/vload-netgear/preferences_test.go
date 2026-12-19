package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreferencesPersistWithoutChangingSelectedProfile(t *testing.T) {
	a := testApp(t)
	auth := "Bearer " + a.token
	w := request(a, "GET", "/api/preferences", "", auth, "", a.host)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "freedns.controld.com") || !strings.Contains(w.Body.String(), "debug") {
		t.Fatal("Android defaults missing")
	}
	body := `{"log":{"level":"info"},"dns":{"strategy":"ipv4_only"}}`
	if request(a, "PUT", "/api/preferences", body, auth, "", a.host).Code != 200 {
		t.Fatal("save failed")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "profile.json")); !os.IsNotExist(err) {
		t.Fatal("settings changed selected profile")
	}
	if request(a, "PUT", "/api/preferences", `{"experimental":{}}`, auth, "", a.host).Code != 400 {
		t.Fatal("unsupported manager setting accepted")
	}
	if request(a, "PUT", "/api/preferences", `{"dns":null}`, auth, "", a.host).Code != 400 {
		t.Fatal("invalid setting accepted")
	}
	w = request(a, "GET", "/api/preferences", "", auth, "", a.host)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "info") {
		t.Fatal("failed save changed stored preferences")
	}
}
func TestLibraryFieldEditorUpdateAndLock(t *testing.T) {
	a := testApp(t)
	auth := "Bearer " + a.token
	original := `{"name":"Test","config":{"outbounds":[{"type":"vless","server":"example.invalid","server_port":443,"uuid":"synthetic"}]}}`
	w := request(a, "POST", "/api/library", original, auth, "", a.host)
	var result map[string]string
	json.Unmarshal(w.Body.Bytes(), &result)
	id := result["id"]
	changed := strings.Replace(original, "443", "8443", 1)
	if request(a, "PUT", "/api/library/"+id, changed, auth, "", a.host).Code != 200 {
		t.Fatal("update failed")
	}
	w = request(a, "GET", "/api/library/"+id, "", auth, "", a.host)
	if !strings.Contains(w.Body.String(), "8443") {
		t.Fatal("port not saved")
	}
	if request(a, "PUT", "/api/library/"+id, `{}`, auth, "", a.host).Code != 400 {
		t.Fatal("invalid replacement accepted")
	}
	var p profile
	json.Unmarshal([]byte(changed), &p)
	p.LockedImport = true
	writePrivateJSON(filepath.Join(a.dir, "profiles", id+".json"), p)
	if request(a, "PUT", "/api/library/"+id, original, auth, "", a.host).Code != 403 {
		t.Fatal("locked profile changed")
	}
}
