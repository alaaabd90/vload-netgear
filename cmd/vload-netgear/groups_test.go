package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGroupsOrganizationDoesNotExposeOrRewriteLockedProfiles(t *testing.T) {
	a := testApp(t)
	auth := "Bearer " + a.token
	if request(a, "GET", "/api/groups", "", "", "", a.host).Code != 401 {
		t.Fatal("groups require authentication")
	}
	id := "0123456789abcdef0123456789abcdef"
	os.MkdirAll(filepath.Join(a.dir, "profiles"), 0700)
	p := profile{Name: "Locked fixture", LockedImport: true, Config: json.RawMessage(`{"outbounds":[{"type":"vless","server":"hidden.example","uuid":"private-fixture"}]}`)}
	path := filepath.Join(a.dir, "profiles", id+".json")
	writePrivateJSON(path, p)
	before, _ := os.ReadFile(path)
	body := `{"groups":[{"id":"default","name":"Default"},{"id":"work","name":"Work"}],"members":{"` + id + `":"work"}}`
	if w := request(a, "PUT", "/api/groups", body, auth, "", a.host); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w := request(a, "GET", "/api/groups", "", auth, "", a.host)
	var got profileGroups
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Members[id] != "work" {
		t.Fatal("membership not persisted")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("group update rewrote locked profile")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "profile.json")); !os.IsNotExist(err) {
		t.Fatal("group update selected a profile")
	}
	for _, invalid := range []string{`{"groups":[{"id":"../escape","name":"x"}],"members":{}}`, `{"groups":[{"id":"default","name":"x"},{"id":"default","name":"y"}],"members":{}}`, `{"groups":[{"id":"default","name":"x"}],"members":{"bad":"default"}}`} {
		if request(a, "PUT", "/api/groups", invalid, auth, "", a.host).Code != 400 {
			t.Fatal("invalid group accepted")
		}
	}
}
