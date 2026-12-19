package pluginplan

import (
	"bytes"
	"encoding/json"
	"errors"
)

type Settings struct {
	FakeDNS         bool   `json:"fake_dns"`
	TrafficSniffing string `json:"traffic_sniffing"`
	PreferBBR       bool   `json:"prefer_bbr"`
}

// ApplySettings implements the Android routing modes. The caller supplies the
// private cache location; profile data cannot select a filesystem destination.
func ApplySettings(input []byte, cachePath string) ([]byte, *Settings, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(input, &root); err != nil {
		return nil, nil, err
	}
	raw, ok := root["vload"]
	if !ok {
		return input, nil, nil
	}
	settings := Settings{FakeDNS: false, TrafficSniffing: "static-quic", PreferBBR: true}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return nil, nil, errors.New("invalid Vload settings")
	}
	switch settings.TrafficSniffing {
	case "off", "routing", "destination", "static-quic":
	default:
		return nil, nil, errors.New("unknown traffic sniffing mode")
	}
	delete(root, "vload")
	var route map[string]any
	if b := root["route"]; len(b) > 0 {
		if json.Unmarshal(b, &route) != nil {
			return nil, nil, errors.New("invalid routing settings")
		}
	}
	if route == nil {
		route = map[string]any{}
	}
	rules := []any{}
	if settings.FakeDNS {
		rules = append(rules, map[string]any{"port": 53, "action": "hijack-dns"})
	}
	if settings.TrafficSniffing == "routing" || settings.TrafficSniffing == "destination" || (settings.TrafficSniffing == "static-quic" && !settings.FakeDNS) {
		sniff := map[string]any{"action": "sniff"}
		if settings.TrafficSniffing == "destination" {
			sniff["override_destination"] = true
		}
		rules = append(rules, sniff)
	}
	if settings.TrafficSniffing == "static-quic" {
		rules = append(rules, map[string]any{"network": "udp", "port": 443, "action": "route-options", "udp_timeout": "90s"})
	}
	if previous, ok := route["rules"].([]any); ok {
		rules = append(rules, previous...)
	}
	route["rules"] = rules
	root["route"], _ = json.Marshal(route)
	if settings.FakeDNS {
		if _, ok := root["experimental"]; ok {
			return nil, nil, errors.New("managed FakeDNS owns its cache settings")
		}
		var dns map[string]any
		if json.Unmarshal(root["dns"], &dns) != nil || dns == nil {
			return nil, nil, errors.New("FakeDNS requires configured remote and direct DNS servers")
		}
		servers, ok := dns["servers"].([]any)
		if !ok {
			return nil, nil, errors.New("FakeDNS requires DNS servers")
		}
		found := map[string]bool{}
		for _, v := range servers {
			if server, ok := v.(map[string]any); ok {
				tag, _ := server["tag"].(string)
				found[tag] = true
			}
		}
		if !found["dns-remote"] || !found["dns-direct"] || found["vload-fake"] {
			return nil, nil, errors.New("FakeDNS requires dns-remote and dns-direct; vload-fake is reserved")
		}
		var inbounds []map[string]any
		if json.Unmarshal(root["inbounds"], &inbounds) != nil || len(inbounds) != 1 {
			return nil, nil, errors.New("FakeDNS requires one managed inbound")
		}
		tag, _ := inbounds[0]["tag"].(string)
		if tag == "" {
			tag = "vload-in"
			inbounds[0]["tag"] = tag
		}
		root["inbounds"], _ = json.Marshal(inbounds)
		dns["servers"] = append(servers, map[string]any{"type": "fakeip", "tag": "vload-fake", "inet4_range": "198.18.0.0/15"})
		drules := []any{}
		if _, exists := route["default_domain_resolver"]; !exists {
			route["default_domain_resolver"] = "dns-direct"
			root["route"], _ = json.Marshal(route)
		}
		if prior, ok := dns["rules"].([]any); ok {
			drules = append(drules, prior...)
		}
		drules = append(drules, map[string]any{"inbound": tag, "domain_regex": "^[^.]+\\.?$", "server": "dns-remote"}, map[string]any{"inbound": tag, "server": "vload-fake", "disable_cache": true})
		dns["rules"] = drules
		dns["strategy"] = "ipv4_only"
		root["dns"], _ = json.Marshal(dns)
		root["experimental"], _ = json.Marshal(map[string]any{"cache_file": map[string]any{"enabled": true, "store_fakeip": true, "path": cachePath}})
	}
	result, err := json.Marshal(root)
	return result, &settings, err
}
