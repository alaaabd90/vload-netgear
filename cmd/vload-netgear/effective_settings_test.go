package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"vload-netgear/internal/pluginplan"
)

func TestGlobalRoutingImportedProfile(t *testing.T) {
	a := testApp(t)
	input := json.RawMessage(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2080}],"outbounds":[{"type":"vless","tag":"custom-egress","server":"example.invalid","uuid":"synthetic","tls":{"enabled":true}}],"route":{"final":"custom-egress","rules":[{"domain":"lan.example","action":"reject"}]}}`)
	original := string(input)
	effective, err := a.effectiveConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	compiled, settings, err := pluginplan.ApplySettings(effective, filepath.Join(t.TempDir(), "fake.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !settings.FakeDNS || settings.TrafficSniffing != "static-quic" || !settings.PreferBBR {
		t.Fatal("Android defaults not applied")
	}
	if !strings.Contains(string(compiled), `"detour":"custom-egress"`) || !strings.Contains(string(compiled), "lan.example") || !strings.Contains(string(compiled), "hijack-dns") {
		t.Fatal("egress, custom rule or managed DNS lost")
	}
	if original != string(input) {
		t.Fatal("input mutated")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "profile.json")); !os.IsNotExist(err) {
		t.Fatal("profile persisted during composition")
	}
	// A preference change overrides stale per-profile flags only for the next copy.
	prefs := map[string]any{"vload": map[string]any{"fake_dns": false, "traffic_sniffing": "off", "prefer_bbr": false}}
	if err := writePrivateJSON(filepath.Join(a.dir, "profile-defaults.json"), prefs); err != nil {
		t.Fatal(err)
	}
	effective, err = a.effectiveConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	compiled, settings, err = pluginplan.ApplySettings(effective, "unused")
	if err != nil {
		t.Fatal(err)
	}
	if settings.FakeDNS || settings.PreferBBR || strings.Contains(string(compiled), "hijack-dns") {
		t.Fatal("disabled preferences not honored")
	}
}

func TestGlobalRoutingPreservesCustomDNS(t *testing.T) {
	a := testApp(t)
	input := json.RawMessage(`{"inbounds":[{"type":"mixed"}],"outbounds":[{"type":"direct","tag":"custom"}],"dns":{"final":"mine","servers":[{"type":"local","tag":"mine"},{"type":"local","tag":"dns-direct"}],"rules":[{"domain":"lan.example","server":"mine"}]}}`)
	effective, err := a.effectiveConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	json.Unmarshal(effective, &root)
	dns := root["dns"].(map[string]any)
	if dns["final"] != "mine" || len(dns["rules"].([]any)) != 1 {
		t.Fatal("custom DNS overwritten")
	}
	count := 0
	for _, v := range dns["servers"].([]any) {
		s := v.(map[string]any)
		if s["tag"] == "dns-direct" {
			count++
			if s["type"] != "local" {
				t.Fatal("custom server replaced")
			}
		}
	}
	if count != 1 {
		t.Fatal("duplicate tag")
	}
}

func TestRoutingPreferenceValidation(t *testing.T) {
	a := testApp(t)
	for _, body := range []string{`{"vload":{"fake_dns":"false"}}`, `{"vload":{"prefer_bbr":null}}`, `{"vload":{"traffic_sniffing":"invalid"}}`, `{"vload":{"unknown":true}}`} {
		if request(a, "PUT", "/api/preferences", body, "Bearer "+a.token, "", a.host).Code != 400 {
			t.Fatal("invalid setting accepted")
		}
	}
}

func TestDefaultLANSharingAndExplicitOptOut(t *testing.T) {
	a := testApp(t)
	input := json.RawMessage(`{"inbounds":[{"type":"mixed","tag":"imported-in","listen":"127.0.0.1","listen_port":2080}],"outbounds":[{"type":"direct","tag":"proxy"}]}`)
	effective, err := a.effectiveConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	_ = json.Unmarshal(effective, &root)
	in := root["inbounds"].([]any)[0].(map[string]any)
	if in["type"] != "tproxy" || in["tag"] != "imported-in" || in["listen"] != "127.0.0.1" {
		t.Fatal("Start would not enable managed LAN sharing")
	}
	if _, err = proxyEndpoint(effective, "192.168.69.1:8787"); err != nil {
		t.Fatal(err)
	}
	if _, leaked := root["connection"]; leaked {
		t.Fatal("manager preference leaked into native configuration")
	}
	prefs := map[string]any{"connection": map[string]any{"mode": "profile"}, "vload": map[string]any{"fake_dns": false}}
	if err = writePrivateJSON(filepath.Join(a.dir, "profile-defaults.json"), prefs); err != nil {
		t.Fatal(err)
	}
	effective, err = a.effectiveConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(effective, &root)
	if root["inbounds"].([]any)[0].(map[string]any)["type"] != "mixed" {
		t.Fatal("explicit opt-out ignored")
	}
	if request(a, "PUT", "/api/preferences", `{"connection":{"mode":"invalid"}}`, "Bearer "+a.token, "", a.host).Code != 400 {
		t.Fatal("invalid sharing mode accepted")
	}
}

// Opt-in integration with a real engine; never contacts an external server.
func TestEffectiveSettingsCore(t *testing.T) {
	engine := os.Getenv("VLOAD_TEST_ENGINE")
	if engine == "" {
		t.Skip("set VLOAD_TEST_ENGINE for core validation")
	}
	a := testApp(t)
	raw, err := web.ReadFile("web/android-profile-defaults.json")
	if err != nil {
		t.Fatal(err)
	}
	var templates map[string]json.RawMessage
	json.Unmarshal(raw, &templates)
	for _, name := range []string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard"} {
		t.Run(name, func(t *testing.T) {
			input, ok := templates[name]
			if !ok {
				t.Fatalf("missing template %s", name)
			}
			var fixture map[string]any
			_ = json.Unmarshal(input, &fixture)
			if name == "shadowsocks" {
				fixture["outbounds"].([]any)[0].(map[string]any)["password"] = "synthetic-test-password"
			}
			if name == "wireguard" {
				endpoint := fixture["endpoints"].([]any)[0].(map[string]any)
				endpoint["private_key"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
				endpoint["address"] = []string{"10.88.0.2/32"}
				endpoint["peers"] = []any{map[string]any{"address": "127.0.0.1", "port": 51820, "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": []string{"0.0.0.0/0"}}}
			}
			input, _ = json.Marshal(fixture)
			effective, err := a.effectiveConfig(input)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err = os.WriteFile(path, effective, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(engine, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("synthetic fixture rejected: %s %v", out, err)
			}
		})
	}
}
