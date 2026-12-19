package main

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLockedLANPreservesSecretsAndLock(t *testing.T) {
	a := &app{dir: t.TempDir(), runtime: &coreRuntime{helper: "test-helper"}}
	p := profile{Name: "Locked test", LockedImport: true, Config: json.RawMessage(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2080}],"outbounds":[{"type":"trojan","server":"hidden.example","password":"secret-test"}],"route":{"final":"proxy"}}`)}
	path := filepath.Join(a.dir, "profile.json")
	if e := writePrivateJSON(path, p); e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	a.lockedLAN(w, httptest.NewRequest("POST", "/api/profile/locked-lan", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), "secret-test") {
		t.Fatal("LAN mode failed or leaked secrets")
	}
	b, _ := os.ReadFile(path)
	var after profile
	json.Unmarshal(b, &after)
	if !after.LockedImport {
		t.Fatal("lock removed")
	}
	var beforeMap, afterMap map[string]json.RawMessage
	json.Unmarshal(p.Config, &beforeMap)
	json.Unmarshal(after.Config, &afterMap)
	for _, k := range []string{"outbounds", "route"} {
		var left, right any
		json.Unmarshal(beforeMap[k], &left)
		json.Unmarshal(afterMap[k], &right)
		if !reflect.DeepEqual(left, right) {
			t.Fatal("remote settings modified", k)
		}
	}
	if !strings.Contains(string(afterMap["inbounds"]), "tproxy") {
		t.Fatal("LAN mode not selected")
	}
	a.runtime.dirty = true
	w = httptest.NewRecorder()
	a.lockedLAN(w, httptest.NewRequest("POST", "/api/profile/locked-lan", nil))
	if w.Code != 409 {
		t.Fatal("dirty network did not block mutation")
	}
	a.runtime.dirty = false
	a.runtime.helper = ""
	w = httptest.NewRecorder()
	a.lockedLAN(w, httptest.NewRequest("POST", "/api/profile/locked-lan", nil))
	if w.Code != 409 {
		t.Fatal("missing helper accepted")
	}
}
func TestTransparentReadinessDoesNotConnect(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TPROXY bind readiness is a Linux-only runtime path")
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if !listenerReady(l.Addr().String(), true) {
		t.Fatal("bound listener not detected")
	}
	l.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	c, e := l.Accept()
	if e == nil {
		c.Close()
		t.Fatal("readiness connected to transparent inbound and could cause recursion")
	}
	if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
		t.Fatal(e)
	}
	l.Close()
	if listenerReady(l.Addr().String(), true) {
		t.Fatal("unused port reported ready")
	}
}
func TestLANRequiresBothProtocols(t *testing.T) {
	for _, network := range []string{`"tcp"`, `"udp"`, `["tcp"]`, `["udp"]`} {
		config := []byte(`{"inbounds":[{"type":"tproxy","listen":"127.0.0.1","listen_port":2080,"network":` + network + `}]}`)
		if _, e := proxyEndpoint(config, "192.168.69.1:8787"); e == nil {
			t.Fatal("partial network accepted", network)
		}
	}
}
func TestMalformedStartupCannotDisableAutostart(t *testing.T) {
	a := &app{dir: t.TempDir()}
	path := filepath.Join(a.dir, "autostart")
	os.WriteFile(path, []byte("enabled"), 0600)
	for _, body := range []string{`{}`, `null`, `{"enabled":null}`, `{"enabled":false}{"enabled":true}`, `{"enabled":"false"}`} {
		w := httptest.NewRecorder()
		a.startup(w, httptest.NewRequest("POST", "/api/startup", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatalf("accepted malformed startup: %s", body)
		}
		if !a.autostart() {
			t.Fatal("invalid request changed startup")
		}
	}
}
func TestLockedLinkMalformedQueryRejected(t *testing.T) {
	for _, suffix := range []string{"&snispoofEnabled=%zz", "&unknown=x;y"} {
		if _, e := lockedLink([]byte("vless://test@vpn.example:443?security=tls" + suffix)); e == nil {
			t.Fatal("silently dropped malformed query")
		}
	}
}
func TestBrowserAndLockedLinkParity(t *testing.T) {
	data, e := os.ReadFile("../../validation/locked-link-parity.json")
	if e != nil {
		t.Fatal("generate synthetic fixtures with scripts/import_security_test.js first")
	}
	var cases []struct {
		Link     string         `json:"link"`
		Outbound map[string]any `json:"outbound"`
	}
	if json.Unmarshal(data, &cases) != nil {
		t.Fatal("invalid fixture")
	}
	for i, c := range cases {
		p, e := lockedLink([]byte(c.Link))
		if e != nil {
			t.Fatalf("fixture %d: %v", i, e)
		}
		var cfg struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		json.Unmarshal(p.Config, &cfg)
		// An omitted insecure option and explicit false have the same default.
		tls := c.Outbound["tls"].(map[string]any)
		if tls["insecure"] == nil {
			tls["insecure"] = false
		}
		if !reflect.DeepEqual(c.Outbound, cfg.Outbounds[0]) {
			t.Fatalf("fixture %d: browser and locked converter disagree", i)
		}
	}
}
