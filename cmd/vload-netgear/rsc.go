package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"

	"strings"
	"sync"
)

const stockDigest = "bb1b2b73683128be7dc31cd462abcac137a09dbe9eb75d487a8302c1e68adbbe"

type rscPaths struct{ config, persistent, trial, marker string }

var rscFiles = rscPaths{"/etc/data/netmgr_config.xml", "/systemrw/data/netmgr_config.xml", "/run/vload-rsc-0322.xml", "/systemrw/vload-rsc-0322.once"}
var rscLock sync.Mutex

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func xmlAttr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// Index raw text tokens so comments, whitespace and unrelated vendor fields
// survive exactly. The firmware puts a comment before its XML declaration.
func rscPlan(data []byte) ([]byte, string) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	out := bytes.Clone(data)
	seen := map[string]bool{}
	depth, roots, changes := 0, 0, 0
	profile := ""
	for {

		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "xml"
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, "xml"
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return nil, "xml"
			}
		case xml.StartElement:
			if len(t.Attr) > 64 || depth >= 64 {
				return nil, "layout"
			}
			for i, a := range t.Attr {
				for _, prev := range t.Attr[:i] {
					if prev.Name == a.Name {
						return nil, "duplicate"
					}
				}
			}
			depth++
			if depth == 1 {
				roots++
				if roots != 1 || t.Name.Local != "list" || t.Name.Space != "" || xmlAttr(t, "name") != "netmgr_config" {
					return nil, "layout"
				}
			}
			if depth == 2 {
				profile = ""
				if t.Name.Local == "listitem" && t.Name.Space == "" {
					n := xmlAttr(t, "name")
					if n == "olympic" || n == "prairie" {
						if _, ok := seen[n]; ok {
							return nil, "duplicate"
						}
						seen[n] = false
						profile = n
					}
				}
			}
			if profile != "" && depth == 3 && t.Name.Local == "data" && xmlAttr(t, "name") == "rsc" {
				if seen[profile] {
					return nil, "duplicate"
				}
				if t.Name.Space != "" || xmlAttr(t, "type") != "int" {
					return nil, "layout"
				}
				seen[profile] = true
				start := dec.InputOffset()
				v, e := dec.Token()
				if e != nil {
					return nil, "xml"
				}
				if _, ok := v.(xml.CharData); !ok {
					return nil, "value"
				}
				raw := data[start:dec.InputOffset()]
				trimmed := bytes.TrimSpace(raw)
				if len(trimmed) != 1 || (trimmed[0] != '0' && trimmed[0] != '1') {
					return nil, "value"
				}
				if trimmed[0] == '0' {
					out[int(start)+bytes.IndexByte(raw, '0')] = '1'
					changes++
				}
				end, e := dec.Token()
				if _, ok := end.(xml.EndElement); e != nil || !ok {
					return nil, "value"
				}
				depth--
			}
		case xml.EndElement:
			if depth == 2 {
				profile = ""
			}
			depth--
		}
	}
	if depth != 0 || roots != 1 {
		return nil, "xml"
	}
	if !seen["olympic"] || !seen["prairie"] {
		return nil, "missing"
	}
	if changes == 0 {
		return nil, "enabled"
	}
	if digest(data) == stockDigest {
		return out, "stock"
	}
	return out, "runtime"
}
func readRSC(path string) ([]byte, string) {
	f, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil, "absent"
	}
	if os.IsPermission(e) {
		return nil, "denied"
	}
	if e != nil || !f.Mode().IsRegular() || f.Size() < 1 || f.Size() > 512*1024 {
		return nil, "file"
	}
	b, e := os.ReadFile(path)
	if e != nil || int64(len(b)) != f.Size() {
		return nil, "read"
	}
	return b, ""
}
func (p rscPaths) state() string {
	if m, e := os.Lstat(p.marker); e == nil {
		if m.Mode().IsRegular() {
			return "armed"
		}
		return "marker"
	} else if !os.IsNotExist(e) {
		return "marker"
	}
	b, why := readRSC(p.config)
	if why != "" {
		return why
	}
	live, e := os.Stat(p.config)
	if tmp, err := os.Stat(p.trial); err == nil && e == nil && os.SameFile(live, tmp) {
		return "overlay"
	}
	_, state := rscPlan(b)
	return state
}
func (p rscPaths) arm() error {
	b, why := readRSC(p.config)
	if why != "" {
		return fmt.Errorf("read failed")
	}
	if out, _ := rscPlan(b); out == nil {
		return fmt.Errorf("unverified config")
	}
	f, e := os.OpenFile(p.marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(digest(b))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = p.syncParent()
	}
	if e != nil {
		os.Remove(p.marker)
	}
	return e
}

// The per-file copybind service can run before or after this service.
// Only use a file matching the exact bytes approved on the previous boot.
func (p rscPaths) consume(bind func(string, string) error) error {
	request, why := readRSC(p.marker)
	if why == "absent" {
		return nil
	}
	if why != "" {
		return fmt.Errorf("marker")
	}
	if os.Remove(p.marker) != nil || p.syncParent() != nil {
		return fmt.Errorf("consume")
	}
	live, why := readRSC(p.config)
	if why != "" {
		return fmt.Errorf("read")
	}
	data := live
	if digest(data) != string(request) {
		if digest(live) != stockDigest {
			return fmt.Errorf("changed")
		}
		saved, reason := readRSC(p.persistent)
		if reason != "" || digest(saved) != string(request) {
			return fmt.Errorf("changed")
		}
		data = saved
	}
	if digest(data) == stockDigest {
		if saved, reason := readRSC(p.persistent); reason != "absent" && (reason != "" || !bytes.Equal(saved, data)) {
			return fmt.Errorf("changed")
		}
	}
	out, _ := rscPlan(data)
	if out == nil {
		return fmt.Errorf("invalid")
	}
	f, e := os.OpenFile(p.trial, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return fmt.Errorf("write")
	}
	_, e = f.Write(out)
	ce := f.Close()
	if e != nil || ce != nil || os.Chmod(p.trial, 0444) != nil {
		return fmt.Errorf("write")
	}
	if copyRSCLabel(p.config, p.trial) != nil {
		return fmt.Errorf("label")
	}
	check, e := os.ReadFile(p.trial)
	if e != nil || !bytes.Equal(check, out) {
		return fmt.Errorf("verify")
	}
	current, why := readRSC(p.config)
	if why != "" || (!bytes.Equal(current, live) && !bytes.Equal(current, data)) {
		return fmt.Errorf("changed")
	}
	if bind(p.trial, p.config) != nil {
		return fmt.Errorf("mount")
	}
	return nil
}
func applyRSC() error {
	e := rscFiles.consume(func(source, dest string) error { return exec.Command("/bin/mount", "-n", "--bind", source, dest).Run() })
	if e != nil {
		_ = os.WriteFile(rscFiles.trial+".error", []byte(e.Error()), 0600)
	}
	return e
}
func (p rscPaths) lastError() string {
	data, _ := os.ReadFile(p.trial + ".error")
	switch strings.TrimSpace(string(data)) {
	case "marker", "consume", "read", "changed", "invalid", "write", "label", "verify", "mount":
		return strings.TrimSpace(string(data))
	}
	if _, e := os.Stat(p.trial); e == nil && p.state() != "overlay" {
		return "displaced"
	}
	return ""
}
func (a *app) rscAPI(w http.ResponseWriter, r *http.Request) {
	if a.runtime == nil || a.runtime.helper == "" {
		http.Error(w, "Router only", 409)
		return
	}
	rscLock.Lock()
	defer rscLock.Unlock()
	p := rscFiles
	switch r.Method {
	case "GET":
	case "POST":
		if r.Header.Get("X-Vload-Trial") != "one-boot" {
			http.Error(w, "Confirmation required", 400)
			return
		}
		var e error
		switch r.URL.RawQuery {
		case "arm":
			if current := p.state(); current != "stock" && current != "runtime" {
				http.Error(w, "Check current trial status first.", 409)
				return
			}
			e = p.arm()
		case "cancel":
			if p.state() != "armed" {
				http.Error(w, "No pending trial.", 409)
				return
			}
			e = os.Remove(p.marker)
		default:
			http.Error(w, "Invalid action", 400)
			return
		}
		if e == nil {
			e = p.syncParent()
		}
		if e != nil {
			http.Error(w, "Could not confirm the change. Check status before rebooting.", 503)
			return
		}
	default:
		http.Error(w, "Method not allowed", 405)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, map[string]string{"state": p.state(), "boot_error": p.lastError()})
}
