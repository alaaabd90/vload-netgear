package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Compose a private runtime copy. Saved/imported profiles are never rewritten.
// Only the three Android routing preferences are global overrides. Other
// sections remain profile-specific; global DNS supplies missing managed tags.
func (a *app) effectiveConfig(input json.RawMessage) (json.RawMessage, error) {
	var root map[string]any
	if json.Unmarshal(input, &root) != nil || root == nil {
		return nil, errors.New("invalid profile")
	}
	data, err := os.ReadFile(filepath.Join(a.dir, "profile-defaults.json"))
	if os.IsNotExist(err) {
		data, err = web.ReadFile("web/android-global-defaults.json")
	}
	if err != nil {
		return nil, errors.New("cannot read global settings")
	}
	var prefs map[string]any
	if json.Unmarshal(data, &prefs) != nil {
		return nil, errors.New("invalid global settings")
	}
	mode := "lan"
	if connection, ok := prefs["connection"].(map[string]any); ok {
		if saved, ok := connection["mode"].(string); ok {
			mode = saved
		}
	}
	switch mode {
	case "lan":
		// Capture LAN traffic through the reversible network helper. Keep the
		// existing tag so imported rules referring to that inbound still match.
		tag := "lan"
		if inbounds, ok := root["inbounds"].([]any); ok && len(inbounds) == 1 {
			if inbound, ok := inbounds[0].(map[string]any); ok {
				if existing, ok := inbound["tag"].(string); ok && existing != "" {
					tag = existing
				}
			}
		}
		root["inbounds"] = []any{map[string]any{"type": "tproxy", "tag": tag, "listen": "127.0.0.1", "listen_port": 2080}}
	case "profile":
		// Advanced opt-out: preserve the profile's own inbound verbatim.
	default:
		return nil, errors.New("unknown connection mode")
	}
	settings := map[string]any{"fake_dns": true, "traffic_sniffing": "static-quic", "prefer_bbr": true}
	if saved, ok := prefs["vload"].(map[string]any); ok {
		for k, v := range saved {
			settings[k] = v
		}
	}
	root["vload"] = settings
	if settings["fake_dns"] == true {
		route, _ := root["route"].(map[string]any)
		if route == nil {
			route = map[string]any{}
			root["route"] = route
		}
		// Follow the profile's actual egress, including selector and endpoint tags.
		target, _ := route["final"].(string)
		if target == "" {
			for _, group := range []string{"endpoints", "outbounds"} {
				entries, _ := root[group].([]any)
				if len(entries) > 0 {
					o, _ := entries[0].(map[string]any)
					if o == nil {
						return nil, errors.New("invalid profile egress")
					}
					target, _ = o["tag"].(string)
					if target == "" {
						target = "vload-egress"
						// Avoid changing an existing tag's meaning.
						for _, group := range []string{"endpoints", "outbounds"} {
							items, _ := root[group].([]any)
							for _, item := range items {
								if other, ok := item.(map[string]any); ok && other["tag"] == target {
									return nil, errors.New("tag vload-egress is reserved for an untagged egress")
								}
							}
						}
						o["tag"] = target
					}
					break
				}
			}
		}
		if target == "" {
			return nil, errors.New("FakeDNS requires a profile egress")
		}
		dns, _ := root["dns"].(map[string]any)
		if dns == nil {
			dns = map[string]any{}
			root["dns"] = dns
		}
		servers, _ := dns["servers"].([]any)
		found := map[string]bool{}
		for _, v := range servers {
			if s, ok := v.(map[string]any); ok {
				tag, _ := s["tag"].(string)
				found[tag] = true
			}
		}
		defaults, _ := prefs["dns"].(map[string]any)
		candidates, _ := defaults["servers"].([]any)
		for _, v := range candidates {
			s, ok := v.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := s["tag"].(string)
			if found[tag] {
				continue
			}
			if s["detour"] == "proxy" {
				s["detour"] = target
			}
			servers = append(servers, s)
			found[tag] = true
		}
		if !found["dns-remote"] || !found["dns-direct"] {
			return nil, errors.New("FakeDNS needs dns-remote and dns-direct in Settings or this profile")
		}
		dns["servers"] = servers
		if _, ok := dns["final"]; !ok {
			dns["final"] = "dns-remote"
		}
	}
	return json.Marshal(root)
}
