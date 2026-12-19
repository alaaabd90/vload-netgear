package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

func writePrivateJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".save-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}
func validProfileID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && id == strings.ToLower(id)
}
func (a *app) profileChangeBlocked() bool {
	if a.runtime == nil {
		return false
	}
	a.runtime.mu.Lock()
	defer a.runtime.mu.Unlock()
	return a.runtime.cmd != nil || a.runtime.dirty
}
func (a *app) library(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := filepath.Join(a.dir, "profiles")
	if err := os.MkdirAll(dir, 0700); err != nil {
		http.Error(w, "cannot access profile library", 500)
		return
	}
	suffix := strings.TrimPrefix(r.URL.Path, "/api/library")
	if suffix == "" || suffix == "/" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			http.Error(w, "cannot read library", 500)
			return
		}
		switch r.Method {
		case "GET":
			rows := []map[string]string{}
			var selected profile
			selectedBytes, _ := os.ReadFile(filepath.Join(a.dir, "profile.json"))
			_ = json.Unmarshal(selectedBytes, &selected)
			var selectedConfig any
			_ = json.Unmarshal(selected.Config, &selectedConfig)
			for _, e := range entries {
				id := strings.TrimSuffix(e.Name(), ".json")
				if !validProfileID(id) || e.IsDir() {
					continue
				}
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				var p profile
				if err != nil || json.Unmarshal(b, &p) != nil {
					continue
				}
				row := map[string]string{"id": id, "name": p.Name}
				if p.LockedImport {
					row["locked_import"] = "true"
				}
				var candidate any
				_ = json.Unmarshal(p.Config, &candidate)
				if selected.Name == p.Name && candidate != nil && reflect.DeepEqual(candidate, selectedConfig) {
					row["selected"] = "true"
				}
				rows = append(rows, row)
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i]["name"] < rows[j]["name"] })
			respond(w, map[string]any{"profiles": rows})
			return
		case "POST":
			if len(entries) >= 100 {
				http.Error(w, "profile library limit reached (100)", 409)
				return
			}
			if r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "JSON content type required", 415)
				return
			}
			p, err := parseProfile(http.MaxBytesReader(w, r.Body, lockedLimit+4096))
			if err != nil {
				http.Error(w, "invalid profile", 400)
				return
			}
			idBytes := make([]byte, 16)
			if _, err = rand.Read(idBytes); err != nil {
				http.Error(w, "cannot allocate profile", 500)
				return
			}
			id := hex.EncodeToString(idBytes)
			if err = writePrivateJSON(filepath.Join(dir, id+".json"), p); err != nil {
				http.Error(w, "cannot save library profile", 500)
				return
			}
			respond(w, map[string]string{"id": id, "message": "Saved to library. Active draft is unchanged."})
			return
		default:
			http.Error(w, "method not allowed", 405)
			return
		}
	}
	id := strings.TrimPrefix(suffix, "/")
	if !validProfileID(id) {
		http.Error(w, "invalid profile ID", 400)
		return
	}
	path := filepath.Join(dir, id+".json")
	switch r.Method {
	case "PUT":
		b, err := os.ReadFile(path)
		var existing profile
		if err != nil || json.Unmarshal(b, &existing) != nil {
			http.Error(w, "cannot read library profile", 404)
			return
		}
		if existing.LockedImport {
			http.Error(w, "locked profiles cannot be edited", 403)
			return
		}
		p, err := parseProfile(http.MaxBytesReader(w, r.Body, lockedLimit+4096))
		if err != nil {
			http.Error(w, "invalid profile", 400)
			return
		}
		if writePrivateJSON(path, p) != nil {
			http.Error(w, "cannot save profile", 500)
			return
		}
		respond(w, map[string]string{"id": id, "message": "Profile updated. Select it to use the changes."})
	case "GET":
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		var p profile
		if err != nil || json.Unmarshal(b, &p) != nil {
			http.Error(w, "cannot read profile", 500)
			return
		}
		if p.LockedImport {
			respond(w, map[string]any{"name": p.Name, "locked_import": true})
			return
		}
		respond(w, p)
	case "POST":
		if a.profileChangeBlocked() {
			http.Error(w, "stop the proxy and complete cleanup first", 409)
			return
		}
		b, err := os.ReadFile(path)
		var p profile
		if err != nil || json.Unmarshal(b, &p) != nil {
			http.Error(w, "cannot read library profile", 400)
			return
		}
		if err = writePrivateJSON(filepath.Join(a.dir, "profile.json"), p); err != nil {
			http.Error(w, "cannot select profile", 500)
			return
		}
		respond(w, map[string]string{"message": "Profile selected. Nothing has been started."})
	case "DELETE":
		if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
		} else if err != nil {
			http.Error(w, "cannot delete profile", 500)
		} else {
			respond(w, map[string]string{"message": "Library copy deleted. Active draft is unchanged."})
		}
	default:
		http.Error(w, "method not allowed", 405)
	}
}
