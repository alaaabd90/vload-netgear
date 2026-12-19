package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type profileGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type profileGroups struct {
	Groups  []profileGroup    `json:"groups"`
	Members map[string]string `json:"members"`
}

var groupID = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Organization metadata is separate from profile contents and runtime state.
func (a *app) groupsAPI(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := filepath.Join(a.dir, "groups.json")
	switch r.Method {
	case "GET":
		v := profileGroups{Groups: []profileGroup{{ID: "default", Name: "Ungrouped"}}, Members: map[string]string{}}
		b, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			http.Error(w, "cannot read groups", 500)
			return
		}
		if err == nil && json.Unmarshal(b, &v) != nil {
			http.Error(w, "invalid stored groups", 500)
			return
		}
		// Deleted library entries must not prevent a later group edit.
		for id := range v.Members {
			if !validProfileID(id) {
				delete(v.Members, id)
				continue
			}
			if _, err := os.Stat(filepath.Join(a.dir, "profiles", id+".json")); os.IsNotExist(err) {
				delete(v.Members, id)
			}
		}
		respond(w, v)
	case "PUT":
		var v profileGroups
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		d.DisallowUnknownFields()
		if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || len(v.Groups) < 1 || len(v.Groups) > 32 || v.Members == nil || len(v.Members) > 100 {
			http.Error(w, "invalid groups", 400)
			return
		}
		ids := map[string]bool{}
		for i, g := range v.Groups {
			g.Name = strings.TrimSpace(g.Name)
			if !groupID.MatchString(g.ID) || ids[g.ID] || g.Name == "" || len(g.Name) > 128 {
				http.Error(w, "invalid group name or ID", 400)
				return
			}
			ids[g.ID] = true
			v.Groups[i] = g
		}
		if !ids["default"] {
			http.Error(w, "Default group must remain", 400)
			return
		}
		for id, group := range v.Members {
			if !validProfileID(id) || !ids[group] {
				http.Error(w, "invalid group membership", 400)
				return
			}
			if _, err := os.Stat(filepath.Join(a.dir, "profiles", id+".json")); err != nil {
				http.Error(w, "profile no longer exists; refresh groups", 409)
				return
			}
		}
		if writePrivateJSON(path, v) != nil {
			http.Error(w, "cannot save groups", 500)
			return
		}
		respond(w, map[string]string{"message": "Groups saved. Profiles and the running connection are unchanged."})
	default:
		http.Error(w, "method not allowed", 405)
	}
}
