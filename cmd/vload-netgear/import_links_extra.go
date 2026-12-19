package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

func importedOutbound(o map[string]any, name string) (profile, error) {
	kind, ok := o["type"].(string)
	if !ok || kind == "" {
		return profile{}, errors.New("missing outbound type")
	}
	if name == "" {
		name = "Imported " + kind
	}
	if len(name) > 120 {
		return profile{}, errors.New("profile name too long")
	}
	o["tag"] = "proxy"
	b, err := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"type": "mixed", "tag": "local-proxy", "listen": "127.0.0.1", "listen_port": 2080}}, "outbounds": []any{o}, "route": map[string]any{"final": "proxy"}})
	return profile{Name: name, Config: b}, err
}

// Android standard exports for the remaining built-in/router plugin protocols.
// Options are consumed explicitly; anything unmapped fails without importing.
func extraImportLink(text string) (profile, error) {
	fail := errors.New("unsupported profile link option or format")
	u, err := url.Parse(strings.TrimSpace(text))
	if err != nil || u.Hostname() == "" {
		return profile{}, fail
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return profile{}, fail
	}
	for _, v := range q {
		if len(v) != 1 {
			return profile{}, fail
		}
	}
	originalQuery := u.Query()
	take := func(k string) string { v := q.Get(k); q.Del(k); return v }
	yes := func(v string) bool { return v == "1" || strings.EqualFold(v, "true") }
	kind := u.Scheme
	port := 443
	if kind == "http" {
		port = 80
	}
	if strings.HasPrefix(kind, "socks") {
		port = 1080
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return profile{}, fail
		}
	}
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	o := map[string]any{"type": kind, "server": u.Hostname(), "server_port": port}
	tls := map[string]any{"enabled": true, "server_name": u.Hostname()}
	sni := take("sni")
	if sni == "" {
		sni = take("peer")
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if v := take("alpn"); v != "" {
		tls["alpn"] = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' })
	}
	cert := take("cert")
	if cert == "" {
		cert = take("ca")
	}
	if cert != "" {
		tls["certificate"] = strings.Split(cert, "\n")
	}
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure"} {
		if v := take(key); v != "" {
			tls["insecure"] = yes(v)
		}
	}
	if v := take("fp"); v != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": v}
	}
	if v := take("tcpFastOpen"); v != "" {
		o["tcp_fast_open"] = yes(v)
	}
	intOption := func(query, field string) error {
		v := take(query)
		if v == "" {
			return nil
		}
		n, e := strconv.Atoi(v)
		if e != nil || n < 0 {
			return fail
		}
		o[field] = n
		return nil
	}
	password := user
	if pass != "" {
		password += ":" + pass
	}
	switch kind {
	case "socks", "socks4", "socks4a", "socks5":
		o["type"] = "socks"
		version := "5"
		if kind == "socks4" {
			version = "4"
		}
		if kind == "socks4a" || take("protocol") == "1" {
			version = "4a"
		}
		o["version"] = version
		o["username"] = user
		o["password"] = pass
		if yes(take("sUoT")) {
			o["udp_over_tcp"] = map[string]any{"enabled": true, "version": 2}
		}
	case "ss":
		cred := password
		if pass == "" {
			b, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(user, "="))
			if e != nil {
				b, e = base64.RawStdEncoding.DecodeString(strings.TrimRight(user, "="))
			}
			if e != nil {
				return profile{}, fail
			}
			cred = string(b)
		}
		parts := strings.SplitN(cred, ":", 2)
		if len(parts) != 2 {
			return profile{}, fail
		}
		o["type"] = "shadowsocks"
		o["method"] = parts[0]
		o["password"] = parts[1]
		if v := take("plugin"); v != "" {
			return profile{}, fail
		}
		if yes(take("sUoT")) {
			o["udp_over_tcp"] = map[string]any{"enabled": true, "version": 2}
		}
	case "http", "https":
		o["type"] = "http"
		o["username"] = user
		o["password"] = pass
		if kind == "https" {
			o["tls"] = tls
		}
		if v := take("pbk"); v != "" {
			tls["reality"] = map[string]any{"enabled": true, "public_key": v, "short_id": take("sid")}
		}
		if yes(take("sniFragment")) {
			tls["fragment"] = true
		}
		enabled := yes(take("enableECH"))
		ech := take("echConfig")
		if enabled {
			tls["ech"] = echOption(ech)
		}
		// Use the existing verified SNISpoof translator, keeping credentials server-side.
		fake := take("snispoofEnabled")
		settings := take("snispoofSettings")
		if yes(fake) {
			if kind != "https" {
				return profile{}, fail
			}
			v := url.Values{"security": {"tls"}, "sni": {tls["server_name"].(string)}, "snispoofEnabled": {"1"}}
			if settings != "" {
				v.Set("snispoofSettings", settings)
			}
			pseudo := &url.URL{Scheme: "vless", Host: u.Host, User: url.User("synthetic"), RawQuery: v.Encode()}
			translated, e := lockedLink([]byte(pseudo.String()))
			if e != nil {
				return profile{}, e
			}
			var c map[string]any
			json.Unmarshal(translated.Config, &c)
			converted := c["outbounds"].([]any)[0].(map[string]any)["tls"].(map[string]any)
			if tls["reality"] != nil {
				return profile{}, fail
			}
			tls["snispoof"] = converted["snispoof"]
			tls["insecure"] = false
			delete(tls, "fragment")
			delete(tls, "ech")
			if converted["ech"] != nil {
				tls["ech"] = converted["ech"]
			}
		}
	case "anytls":
		o["password"] = password
		o["tls"] = tls
		if v := take("echConfig"); v != "" {
			tls["ech"] = echOption(v)
		}
	case "naive+https", "naive+quic":
		o["type"] = "naive"
		o["username"] = user
		o["password"] = pass
		o["quic"] = kind == "naive+quic"
		o["tls"] = tls
		if err := intOption("insecure-concurrency", "insecure_concurrency"); err != nil {
			return profile{}, err
		}
		o["udp_over_tcp"] = map[string]any{"enabled": yes(take("sUoT")) || yes(take("uot"))}
		if v := take("extra-headers"); v != "" {
			headers := map[string][]string{}
			for _, line := range strings.Split(strings.ReplaceAll(v, "\r\n", "\n"), "\n") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
					return profile{}, fail
				}
				key := strings.TrimSpace(parts[0])
				headers[key] = append(headers[key], strings.TrimSpace(parts[1]))
			}
			o["extra_headers"] = headers
		}
	case "trojan-go":
		o["password"] = password
		delete(tls, "enabled")
		o["tls"] = tls
		typ := take("type")
		if typ == "" {
			typ = "original"
		}
		if typ != "original" && typ != "ws" {
			return profile{}, fail
		}
		tr := map[string]any{"type": typ}
		if typ == "ws" {
			tr["host"] = take("host")
			path := take("path")
			if path == "" {
				path = "/"
			}
			tr["path"] = path
		}
		o["transport"] = tr
		if v := take("encryption"); v != "" && v != "none" {
			parts := strings.SplitN(strings.TrimPrefix(v, "ss;"), ":", 2)
			if !strings.HasPrefix(v, "ss;") || len(parts) != 2 {
				return profile{}, fail
			}
			o["shadowsocks"] = map[string]any{"enabled": true, "method": strings.ToUpper(parts[0]), "password": parts[1]}
		}
		if take("plugin") != "" {
			return profile{}, fail
		}
	case "tuic":
		o["uuid"] = user
		o["password"] = pass
		o["tls"] = tls
		for _, k := range []string{"congestion_control", "udp_relay_mode"} {
			if v := take(k); v != "" {
				o[k] = v
			}
		}
		tls["disable_sni"] = yes(take("disable_sni"))
		o["zero_rtt_handshake"] = yes(take("reduce_rtt"))
		// Android's native sing-box builder does not apply the legacy external-core
		// mtu/fast_connect options. Reject non-default values rather than discard.
		if v := take("mtu"); v != "" && v != "1400" {
			return profile{}, fail
		}
		if yes(take("fast_connect")) {
			return profile{}, fail
		}
		if v := take("custom_json"); v != "" && v != "{}" {
			return profile{}, fail
		}
	case "hy2", "hysteria2", "hysteria":
		o["tls"] = tls
		if kind != "hysteria" {
			o["type"] = "hysteria2"
			o["password"] = password
		} else {
			auth := take("auth")
			typ := take("authType")
			if typ == "2" {
				o["auth"] = auth
			} else if typ == "" || typ == "1" {
				o["auth_str"] = auth
			} else if typ != "0" {
				return profile{}, fail
			}
			if protocol := take("protocol"); protocol != "" && protocol != "udp" {
				return profile{}, fail
			}
		}
		for query, field := range map[string]string{"upmbps": "up_mbps", "downmbps": "down_mbps", "recvWindowConn": "stream_receive_window", "recvWindow": "connection_receive_window"} {
			if err := intOption(query, field); err != nil {
				return profile{}, err
			}
		}
		if v := take("peer"); v != "" {
			tls["server_name"] = v
		}
		if yes(take("disableMtuDiscovery")) {
			o["disable_path_mtu_discovery"] = true
		}
		if v := take("mport"); v != "" {
			o["server_ports"] = strings.Split(v, ",")
		}
		if v := take("hopInterval"); v != "" {
			n, e := strconv.Atoi(v)
			if e != nil || n <= 0 {
				return profile{}, fail
			}
			o["hop_interval"] = v + "s"
		}
		if v := take("bbr-profile"); v != "" {
			o["bbr_profile"] = v
		}
		if obfs := take("obfs"); obfs != "" {
			if kind == "hysteria" {
				if obfs != "xplus" {
					return profile{}, fail
				}
				o["obfs"] = take("obfsParam")
			} else {
				if obfs != "salamander" && obfs != "gecko" {
					return profile{}, fail
				}
				ob := map[string]any{"type": obfs, "password": take("obfs-password")}
				for query, field := range map[string]string{"obfs-min-packet-size": "min_packet_size", "obfs-max-packet-size": "max_packet_size"} {
					if v := take(query); v != "" {
						n, e := strconv.Atoi(v)
						if e != nil || n < 0 {
							return profile{}, fail
						}
						ob[field] = n
					}
				}
				o["obfs"] = ob
			}
		}
	default:
		return profile{}, fail
	}
	if strings.HasPrefix(kind, "socks") || kind == "ss" || kind == "http" {
		for _, k := range []string{"sni", "peer", "alpn", "cert", "ca", "insecure", "allowInsecure", "allow_insecure", "fp", "sniFragment", "enableECH", "echConfig", "pbk", "sid"} {
			if originalQuery.Get(k) != "" && originalQuery.Get(k) != "0" {
				return profile{}, fail
			}
		}
	}
	if len(q) != 0 {
		return profile{}, fail
	}
	p, e := importedOutbound(o, u.Fragment)
	if originalQuery.Has("snispoofEnabled") || originalQuery.Has("snispoofSettings") {
		raw, _ := web.ReadFile("web/sni-defaults.json")
		var settings map[string]any
		_ = json.Unmarshal(raw, &settings)
		if custom := originalQuery.Get("snispoofSettings"); custom != "" {
			var values map[string]any
			if json.Unmarshal([]byte(custom), &values) != nil || values == nil {
				return profile{}, fail
			}
			for k, v := range values {
				settings[k] = v
			}
		}
		p.EditorSettings, _ = json.Marshal(map[string]any{"snispoof": map[string]any{"outbound:proxy": map[string]any{"enabled": yes(originalQuery.Get("snispoofEnabled")), "settings": settings}}})
	}
	return p, e
}
