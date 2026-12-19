package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProxyRuntimeBoundary(t *testing.T) {
	cases := []struct {
		listen, typ, password string
		port                  int
		ok                    bool
	}{
		{"127.0.0.1", "mixed", "", 2080, true},
		{"192.168.69.1", "mixed", "long-private-secret", 2080, true},
		{"192.168.69.1", "mixed", "", 2080, false},
		{"0.0.0.0", "mixed", "long-private-secret", 2080, false},
		{"192.168.69.2", "mixed", "long-private-secret", 2080, false},
		{"127.0.0.1", "tun", "", 2080, false},
		{"127.0.0.1", "redirect", "", 2080, false},
		{"192.168.69.1", "mixed", "long-private-secret", 8787, false},
	}
	for _, c := range cases {
		in := map[string]any{"listen": c.listen, "type": c.typ, "listen_port": c.port}
		if c.password != "" {
			in["users"] = []any{map[string]string{"username": "test", "password": c.password}}
		}
		b, _ := json.Marshal(map[string]any{"inbounds": []any{in}})
		_, err := proxyEndpoint(b, "192.168.69.1:8787")
		if (err == nil) != c.ok {
			t.Fatalf("unexpected result for %s/%s: %v", c.listen, c.typ, err)
		}
	}
}
func TestTLSOriginAndRuntimeAuth(t *testing.T) {
	a := testApp(t)
	a.tls = true
	a.runtime = &coreRuntime{}
	for _, path := range []string{"/api/start", "/api/stop", "/api/startup"} {
		if w := request(a, "POST", path, `{"enabled":true}`, "", "", a.host); w.Code != 401 {
			t.Fatal("unauthenticated mutation", path, w.Code)
		}
		if w := request(a, "POST", path, `{"enabled":true}`, "Bearer "+a.token, "http://"+a.host, a.host); w.Code != 403 {
			t.Fatal("downgraded origin accepted")
		}
	}
	if w := request(a, "GET", "/api/status", "", "Bearer "+a.token, "https://"+a.host, a.host); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(a, "POST", "/api/startup", `{"enabled":true}`, "Bearer "+a.token, "", a.host); w.Code != 409 {
		t.Fatal("enabled startup without working proxy")
	}
	if a.autostart() {
		t.Fatal("failed startup request changed preferences")
	}
	if w := request(a, "POST", "/api/start", "", "Bearer "+a.token, "", a.host); w.Code != 409 || strings.Contains(w.Body.String(), a.token) {
		t.Fatal("bad start response")
	}
}
