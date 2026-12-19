package pluginplan

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAndroidPluginMappings(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"mieru-tcp", `{"type":"mieru","tag":"proxy","server":"example.test","server_port":443,"username":"user","password":"secret","protocol":"TCP","mtu":1400}`},
		{"mieru-udp", `{"type":"mieru","tag":"proxy","server":"127.0.0.1","server_port":443,"username":"user","password":"secret","protocol":"UDP","mtu":1280}`},
		{"trojan-go-ws", `{"type":"trojan-go","tag":"proxy","server":"example.test","server_port":443,"password":"secret","tls":{"server_name":"front.test"},"transport":{"type":"ws","host":"front.test","path":"/socket"},"shadowsocks":{"enabled":true,"method":"AES-128-GCM","password":"second"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(`{"route":{"final":"proxy","future":true},"outbounds":[` + tc.raw + `,{"type":"direct","tag":"untouched"}]}`)
			result, plugins, err := Translate(input, func() (int, error) { return 23456, nil })
			if err != nil {
				t.Fatal(err)
			}
			if len(plugins) != 1 || plugins[0].Port != 23456 {
				t.Fatal("wrong plugin plan")
			}
			var got map[string]any
			json.Unmarshal(result, &got)
			if got["route"].(map[string]any)["future"] != true {
				t.Fatal("route options lost")
			}
			obs := got["outbounds"].([]any)
			if obs[0].(map[string]any)["server"] != "127.0.0.1" || obs[1].(map[string]any)["tag"] != "untouched" {
				t.Fatal("translation changed unrelated outbound")
			}
			var plugin map[string]any
			json.Unmarshal(plugins[0].Config, &plugin)
			if strings.HasPrefix(tc.name, "mieru") {
				profile := plugin["profiles"].([]any)[0].(map[string]any)
				if profile["user"].(map[string]any)["name"] != "user" {
					t.Fatal("lost username")
				}
				if plugin["socks5ListenLAN"] != false {
					t.Fatal("exposed listener")
				}
			} else {
				if plugin["ssl"].(map[string]any)["verify"] != true || plugin["websocket"].(map[string]any)["path"] != "/socket" || plugin["shadowsocks"].(map[string]any)["password"] != "second" {
					t.Fatal("lost security/transport options")
				}
			}
		})
	}
}
func TestRejectUnmappedPluginOptions(t *testing.T) {
	for _, extra := range []string{`,"detour":"other"`, `,"multiplex":{"enabled":true}`, `,"tls":{"snispoof":{}}`, `,"transport":{"type":"grpc"}`} {
		input := []byte(`{"outbounds":[{"type":"trojan-go","tag":"proxy","server":"example.test","server_port":443,"password":"secret"` + extra + `}]}`)
		if _, _, err := Translate(input, func() (int, error) { return 23456, nil }); err == nil {
			t.Fatal("silently accepted unmapped settings", extra)
		}
	}
}
