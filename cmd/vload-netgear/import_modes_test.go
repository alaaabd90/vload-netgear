package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"vload-netgear/internal/pluginplan"
)

func androidExportLinks() map[string]string {
	return map[string]string{
		"vless-http":     "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=tls&type=http&host=front.example&path=%2Fpath#Fixture",
		"vless-tcp-http": "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?type=tcp&headerType=http&host=front.example&path=%2Fpath#Fixture",
		"vmess":          "vmess://eyJ2IjogIjIiLCAicHMiOiAiRml4dHVyZSIsICJhZGQiOiAiMTI3LjAuMC4xIiwgInBvcnQiOiAiNDQzIiwgImlkIjogIjExMTExMTExLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSIsICJhaWQiOiAiMCIsICJuZXQiOiAid3MiLCAidHlwZSI6ICJub25lIiwgInBhdGgiOiAiL3BhdGgiLCAidGxzIjogInRscyIsICJzbmkiOiAidnBuLmV4YW1wbGUiLCAiZW5hYmxlTXV4IjogdHJ1ZSwgIm11eFR5cGUiOiAyLCAic25pc3Bvb2ZFbmFibGVkIjogZmFsc2V9",
		"vless-reality":  "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&type=tcp&enableMux=1&muxType=2&muxConcurrency=2#Fixture",
		"vless-ws":       "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=tls&sni=vpn.example&type=ws&path=%2Fpath&host=front.example&tcpFastOpen=1&snispoofEnabled=1&enableMux=1&muxType=0#Fixture",
		"trojan":         "trojan://synthetic-password@127.0.0.1:443?security=tls&type=ws&path=%2Fpath#Fixture",
		"ss":             "ss://YWVzLTI1Ni1nY206c3ludGhldGljLXBhc3N3b3Jk@127.0.0.1:443?sUoT=1#Fixture",
		"socks":          "socks5://synthetic-user:synthetic-password@127.0.0.1:1080?sUoT=1#Fixture",
		"https":          "https://synthetic-user:synthetic-password@127.0.0.1:443?sni=vpn.example&snispoofEnabled=1#Fixture",
		"anytls":         "anytls://synthetic-password@127.0.0.1:443?sni=vpn.example&fp=chrome#Fixture",
		"naive":          "naive+https://synthetic-user:synthetic-password@127.0.0.1:443?insecure-concurrency=2&sUoT=1&extra-headers=X-Test%3A%20fixture#Fixture",
		"trojan-go":      "trojan-go://synthetic-password@127.0.0.1:443?type=ws&path=%2Fpath&sni=vpn.example&allowInsecure=0#Fixture",
		"hysteria2":      "hy2://synthetic-password@127.0.0.1:443?sni=vpn.example&upmbps=10&downmbps=20&bbr-profile=standard#Fixture",
		"hysteria":       "hysteria://127.0.0.1:443?peer=vpn.example&auth=synthetic-password&authType=1&upmbps=10&downmbps=20#Fixture",
		"tuic":           "tuic://11111111-1111-4111-8111-111111111111:synthetic-password@127.0.0.1:443?congestion_control=cubic&udp_relay_mode=native&reduce_rtt=1#Fixture",
	}
}

func TestAndroidFileLockModesAndRedaction(t *testing.T) {
	a := &app{dir: t.TempDir(), identity: testIdentity(t)}
	for name, text := range androidExportLinks() {
		t.Run(name, func(t *testing.T) {
			plain, err := parseLockedNative([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			if engine := os.Getenv("VLOAD_TEST_ENGINE"); engine != "" {
				effective, e := a.effectiveConfig(plain.Config)
				if e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(t.TempDir(), "config.json")
				os.WriteFile(path, effective, 0600)
				if out, e := exec.Command(engine, "check", "-c", path).CombinedOutput(); e != nil {
					t.Fatalf("synthetic standard fixture rejected: %s %v", out, e)
				}
			}

			w := httptest.NewRecorder()
			a.importPreviewAPI(w, httptest.NewRequest("POST", "/api/import/preview", strings.NewReader(text)))
			if w.Code != 200 || !strings.Contains(w.Body.String(), "config") {
				t.Fatal("plain file preview failed", w.Code)
			}
			for _, version := range []byte{2, 3} {
				encrypted := lockedFixtureText(a.identity, version, []byte(text))
				w = httptest.NewRecorder()
				a.lockedImportAPI(w, httptest.NewRequest("POST", "/api/import/locked", bytes.NewReader(encrypted)))
				if w.Code != 200 {
					t.Fatal("locked import failed", version, w.Code, w.Body.String())
				}
				var result map[string]string
				json.Unmarshal(w.Body.Bytes(), &result)
				if strings.Contains(w.Body.String(), "synthetic-password") || strings.Contains(w.Body.String(), "11111111") {
					t.Fatal("import response exposed credentials")
				}
				stored, _ := os.ReadFile(filepath.Join(a.dir, "profiles", result["id"]+".json"))
				var p profile
				json.Unmarshal(stored, &p)
				var original, actual any
				json.Unmarshal(plain.Config, &original)
				json.Unmarshal(p.Config, &actual)
				b1, _ := json.Marshal(original)
				b2, _ := json.Marshal(actual)
				if !p.LockedImport || !bytes.Equal(b1, b2) {
					t.Fatal("lock mode changed profile semantics")
				}
				for _, method := range []string{"GET", "POST", "PUT"} {
					w = httptest.NewRecorder()
					a.library(w, httptest.NewRequest(method, "/api/library/"+result["id"], strings.NewReader(`{}`)))
					if method == "PUT" && w.Code != 403 {
						t.Fatal("locked edit accepted")
					}
					if strings.Contains(w.Body.String(), "config") || strings.Contains(w.Body.String(), "synthetic-password") {
						t.Fatal("library exposed locked config")
					}
				}
				w = httptest.NewRecorder()
				a.profile(w, httptest.NewRequest("GET", "/api/profile", nil))
				if strings.Contains(w.Body.String(), "config") || !strings.Contains(w.Body.String(), "locked_import") {
					t.Fatal("selected profile not redacted")
				}
				w = httptest.NewRecorder()
				a.profile(w, httptest.NewRequest("PUT", "/api/profile", strings.NewReader(`{}`)))
				if w.Code != 403 {
					t.Fatal("selected locked profile editable")
				}
				effective, err := a.effectiveConfig(p.Config)
				if err != nil || !bytes.Contains(effective, []byte(`"type":"tproxy"`)) {
					t.Fatal("locked profile does not compose into automatic LAN mode", err)
				}
			}
		})
	}
}

func TestAndroidBinaryExports(t *testing.T) {
	dir := os.Getenv("VLOAD_BEAN_FIXTURES")
	if dir == "" {
		t.Skip("requires Java/Kryo generated fixtures")
	}
	for _, kind := range []string{"mieru", "wg", "ssh", "snell", "openvpn", "openconnect", "config"} {
		t.Run(kind, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join(dir, kind+".vload"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := parseLockedNative(b)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(p.Name, "\u0627\U0001f600") {
				t.Fatal("Unicode name not preserved")
			}
			d := testIdentity(t)
			for _, v := range []byte{2, 3} {
				clear, err := d.decryptProfile(lockedFixtureText(d, v, b))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = parseLockedNative(clear); err != nil {
					t.Fatal(err)
				}
			}
			if engine := os.Getenv("VLOAD_TEST_ENGINE"); engine != "" {
				a := testApp(t)
				effective, err := a.effectiveConfig(p.Config)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "config.json")
				os.WriteFile(path, effective, 0600)
				if out, err := exec.Command(engine, "check", "-c", path).CombinedOutput(); err != nil {
					compiled, _, _ := pluginplan.ApplySettings(effective, filepath.Join(filepath.Dir(path), "cache.db"))
					os.WriteFile(path, compiled, 0600)
					detail, _ := exec.Command(filepath.Join(filepath.Dir(engine), "vload-netgear-core"), "check", "-c", path).CombinedOutput()
					t.Fatalf("synthetic binary fixture rejected: %s %v %s", out, err, detail)
				}
			}
		})
	}
}

func TestDisabledAndroidSNIPreferencesPreserved(t *testing.T) {
	q := url.Values{"security": {"tls"}, "snispoofEnabled": {"0"}, "snispoofSettings": {`{"fake_sni":"custom.example","fragment_size":9}`}}
	p, err := lockedLink([]byte("vless://id@vpn.example:443?" + q.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(p.Config, []byte(`"snispoof"`)) || !bytes.Contains(p.EditorSettings, []byte("custom.example")) {
		t.Fatal("disabled SNI settings lost or enabled")
	}
}

func TestAndroidCustomMergeOrderAndBinaryBounds(t *testing.T) {
	dst := map[string]any{"route": map[string]any{"rules": []any{float64(1)}}}
	if err := mergeAndroidJSON(dst, `{"route":{"rules":[2],"+rules":[3],"rules+":[4]}}`); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(dst)
	if string(b) != `{"route":{"rules":[3,2,4]}}` {
		t.Fatal("Android ordered custom merge differs", string(b))
	}
	for _, raw := range [][]byte{{0xff, 0xff, 0xff, 0xff, 0x7f}, {0x82, 0xe0}, {'a'}, {0x80, 1}} {
		r := beanReader{data: raw}
		_ = r.text()
		if r.err == nil && r.pos == len(raw) {
			t.Fatal("malformed string accepted")
		}
	}
}
