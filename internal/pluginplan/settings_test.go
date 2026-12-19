package pluginplan

import (
	"encoding/json"
	"testing"
)

func TestAndroidSniffingModes(t *testing.T) {
	for _, mode := range []string{"off", "routing", "destination", "static-quic"} {
		for _, fake := range []bool{false, true} {
			cfg := map[string]any{"inbounds": []any{map[string]any{"type": "tproxy", "listen": "127.0.0.1", "listen_port": 2080}}, "outbounds": []any{map[string]any{"type": "direct", "tag": "proxy"}}, "dns": map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "dns-direct"}, map[string]any{"type": "local", "tag": "dns-remote"}}}, "vload": Settings{FakeDNS: fake, TrafficSniffing: mode, PreferBBR: false}}
			raw, _ := json.Marshal(cfg)
			b, settings, err := ApplySettings(raw, "/private/fakeip-cache.db")
			if err != nil {
				t.Fatal(err)
			}
			if settings.PreferBBR {
				t.Fatal("BBR off lost")
			}
			var result map[string]any
			json.Unmarshal(b, &result)
			if _, exists := result["vload"]; exists {
				t.Fatal("manager settings leaked into core")
			}
			rules := result["route"].(map[string]any)["rules"].([]any)
			sniff, portMatch := false, false
			for _, r := range rules {
				rule := r.(map[string]any)
				if rule["action"] == "sniff" {
					sniff = true
					if mode == "destination" && rule["override_destination"] != true {
						t.Fatal("destination mode lost")
					}
				}
				if rule["udp_timeout"] == "90s" {
					portMatch = true
				}
			}
			if sniff != (mode == "routing" || mode == "destination" || (mode == "static-quic" && !fake)) {
				t.Fatal("wrong sniff behavior", mode, fake)
			}
			if portMatch != (mode == "static-quic") {
				t.Fatal("static matching leaked into another mode")
			}
			if fake {
				cache := result["experimental"].(map[string]any)["cache_file"].(map[string]any)
				if cache["path"] != "/private/fakeip-cache.db" || cache["store_fakeip"] != true {
					t.Fatal("cache persistence lost")
				}
			}
		}
	}
}
