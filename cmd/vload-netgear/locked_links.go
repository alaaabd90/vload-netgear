package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// This converter stays on the router so locked credentials never reach the UI.
// Reject every unhandled option instead of changing a locked profile silently.
func lockedLink(data []byte) (profile, error) {
	fail := errors.New("unsupported locked profile representation")
	text := strings.TrimSpace(string(data))
	if strings.ContainsAny(text, "\r\n\t ") {
		return profile{}, fail
	}
	if strings.HasPrefix(text, "sn://") {
		return importUniversal(text)
	}
	if len(text) > lockedLimit {
		return profile{}, fail
	}
	if !strings.HasPrefix(text, "vmess://") && !strings.HasPrefix(text, "vless://") && !strings.HasPrefix(text, "trojan://") {
		return extraImportLink(text)
	}
	q := url.Values{}
	var name, kind, host, user, password string
	port := 443
	if strings.HasPrefix(text, "vmess://") {
		raw := strings.TrimPrefix(text, "vmess://")
		b, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
		if e != nil {
			b, e = base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "="))
		}
		if e != nil {
			return profile{}, fail
		}
		var v map[string]any
		if json.Unmarshal(b, &v) != nil {
			return profile{}, fail
		}
		get := func(k string) string {
			switch x := v[k].(type) {
			case string:
				return x
			case float64:
				return strconv.FormatFloat(x, 'f', -1, 64)
			case bool:
				if x {
					return "1"
				}
				return "0"
			}
			return ""
		}
		mapped := map[string]string{"net": "type", "path": "path", "host": "host", "sni": "sni", "alpn": "alpn", "fp": "fp", "scy": "scy", "aid": "aid"}
		for k := range v {
			if _, ok := mapped[k]; ok {
				q.Set(mapped[k], get(k))
				continue
			}
			switch k {
			case "v", "ps", "add", "port", "id", "tls":
			case "type":
				if get(k) == "http" {
					q.Set("headerType", "http")
				} else if get(k) != "" && get(k) != "none" {
					return profile{}, fail
				}
			default:
				q.Set(k, get(k))
			}
		}
		kind = "vmess"
		host = get("add")
		user = get("id")
		name = get("ps")
		port, e = strconv.Atoi(get("port"))
		if e != nil {
			return profile{}, fail
		}
		if get("tls") == "tls" || get("tls") == "reality" {
			q.Set("security", "tls")
			if get("pbk") != "" {
				q.Set("security", "reality")
			}
			if get("tls") == "reality" && get("pbk") == "" {
				return profile{}, fail
			}
			if q.Get("sni") == "" {
				q.Set("sni", get("host"))
			}
		} else if get("tls") != "" && get("tls") != "none" {
			return profile{}, fail
		}
	} else {
		u, e := url.Parse(text)
		if e != nil || u.User == nil {
			return profile{}, fail
		}
		kind = u.Scheme
		if kind != "vless" && kind != "trojan" {
			return profile{}, fail
		}
		host = u.Hostname()
		user = u.User.Username()
		password, _ = u.User.Password()
		name = u.Fragment
		q, e = url.ParseQuery(u.RawQuery)
		if e != nil {
			return profile{}, fail
		}
		if u.Port() != "" {
			port, e = strconv.Atoi(u.Port())
			if e != nil {
				return profile{}, fail
			}
		}
	}
	allowed := strings.Fields("security sni peer fp alpn type headerType path host serviceName pbk sid flow encryption packetEncoding snispoofEnabled snispoofSettings enableECH echConfig enableMux muxPadding muxType muxConcurrency tcpFastOpen sniFragment allowInsecure cert ed eh scy aid")
	for k, v := range q {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
			}
		}
		if !found || len(v) != 1 {
			return profile{}, fail
		}
	}
	if host == "" || user == "" || port < 1 || port > 65535 {
		return profile{}, fail
	}
	o := map[string]any{"type": kind, "tag": "proxy", "server": host, "server_port": port}
	yes := func(k string) bool { return q.Get(k) == "1" || q.Get(k) == "true" }
	if kind == "trojan" {
		o["password"] = user
		if password != "" {
			o["password"] = user + ":" + password
		}
	} else {
		o["uuid"] = user
	}
	if kind == "vless" {
		if q.Get("encryption") != "" && q.Get("encryption") != "none" {
			return profile{}, fail
		}
		packet := q.Get("packetEncoding")
		if packet == "" {
			packet = "xudp"
		}
		if packet == "packet" {
			packet = "packetaddr"
		}
		if packet != "packetaddr" && packet != "xudp" {
			return profile{}, fail
		}
		o["packet_encoding"] = packet
		if q.Get("flow") != "" {
			o["flow"] = q.Get("flow")
		}
	}
	if kind == "vmess" {
		packet := q.Get("packetEncoding")
		if packet == "" {
			packet = "xudp"
		}
		if packet == "packet" {
			packet = "packetaddr"
		}
		if packet != "xudp" && packet != "packetaddr" {
			return profile{}, fail
		}
		o["packet_encoding"] = packet
		scy := q.Get("scy")
		if scy == "" {
			scy = "auto"
		}
		o["security"] = scy
		aid := 0
		if q.Get("aid") != "" {
			var e error
			aid, e = strconv.Atoi(q.Get("aid"))
			if e != nil {
				return profile{}, fail
			}
		}
		o["alter_id"] = aid
	}
	security := q.Get("security")
	if security == "" && kind == "trojan" {
		security = "tls"
	}
	tls := map[string]any{}
	if security != "" && security != "none" {
		if security != "tls" && security != "reality" {
			return profile{}, fail
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("peer")
		}
		if sni == "" {
			sni = host
		}
		tls = map[string]any{"enabled": true, "server_name": sni, "insecure": yes("allowInsecure")}
		if q.Get("alpn") != "" {
			tls["alpn"] = strings.Split(q.Get("alpn"), ",")
		}
		if q.Get("fp") != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": q.Get("fp")}
		}
		if security == "reality" {
			if (kind != "vless" && kind != "vmess") || q.Get("pbk") == "" {
				return profile{}, fail
			}
			tls["reality"] = map[string]any{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
			if tls["utls"] == nil {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			}
		}
		if q.Get("cert") != "" {
			tls["certificate"] = strings.Split(q.Get("cert"), "\n")
		}
		if yes("sniFragment") {
			tls["fragment"] = true
		}
		if yes("enableECH") {
			tls["ech"] = echOption(q.Get("echConfig"))
		}
		o["tls"] = tls
	} else if yes("snispoofEnabled") || yes("sniFragment") || yes("enableECH") || yes("allowInsecure") || q.Get("cert") != "" {
		return profile{}, fail
	}
	t := q.Get("type")
	if q.Get("headerType") != "" {
		if q.Get("headerType") != "http" || (t != "tcp" && t != "") {
			return profile{}, fail
		}
		t = "http"
	}
	path := q.Get("path")
	if path == "" {
		path = "/"
	}
	switch t {
	case "", "tcp":
	case "ws":
		tr := map[string]any{"type": "ws", "path": path}
		if q.Get("host") != "" {
			tr["headers"] = map[string]string{"Host": q.Get("host")}
		}
		if bits := strings.SplitN(path, "?ed=", 2); len(bits) == 2 {
			tr["path"] = bits[0]
			n, e := strconv.Atoi(bits[1])
			if e != nil || n == 0 {
				n = 2048
			}
			tr["max_early_data"] = n
			tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if q.Get("ed") != "" {
			n, e := strconv.Atoi(q.Get("ed"))
			if e != nil || n < 0 {
				return profile{}, fail
			}
			tr["max_early_data"] = n
		}
		if q.Get("eh") != "" {
			tr["early_data_header_name"] = q.Get("eh")
		}
		o["transport"] = tr
	case "http", "h2":
		tr := map[string]any{"type": "http", "path": path}
		if host := q.Get("host"); host != "" {
			tr["host"] = splitBeanList(host)
		}
		if security == "" || security == "none" {
			tr["method"] = "GET"
		}
		o["transport"] = tr
	case "quic":
		o["transport"] = map[string]any{"type": "quic"}
	case "grpc":
		service := q.Get("serviceName")
		if kind == "vmess" {
			service = q.Get("path")
		}
		o["transport"] = map[string]any{"type": "grpc", "service_name": service}
	case "httpupgrade":
		o["transport"] = map[string]any{"type": t, "host": q.Get("host"), "path": path}
	default:
		return profile{}, fail
	}
	if t != "ws" && (q.Get("ed") != "" || q.Get("eh") != "") {
		return profile{}, fail
	}
	if q.Has("tcpFastOpen") {
		o["tcp_fast_open"] = yes("tcpFastOpen")
	}
	if yes("enableMux") {
		mt := 0
		mc := 1
		var e error
		if q.Get("muxType") != "" {
			mt, e = strconv.Atoi(q.Get("muxType"))
			if e != nil {
				return profile{}, fail
			}
		}
		if q.Get("muxConcurrency") != "" {
			mc, e = strconv.Atoi(q.Get("muxConcurrency"))
			if e != nil {
				return profile{}, fail
			}
		}
		if mt < 0 || mt > 2 || mc < 1 {
			return profile{}, fail
		}
		o["multiplex"] = map[string]any{"enabled": true, "protocol": []string{"h2mux", "smux", "yamux"}[mt], "padding": yes("muxPadding"), "max_connections": mc, "min_streams": 4}
	}
	if yes("snispoofEnabled") {
		if security != "tls" {
			return profile{}, fail
		}
		defaults, e := web.ReadFile("web/sni-defaults.json")
		if e != nil {
			return profile{}, e
		}
		var s map[string]any
		json.Unmarshal(defaults, &s)
		if q.Get("snispoofSettings") != "" {
			var custom map[string]any
			if json.Unmarshal([]byte(q.Get("snispoofSettings")), &custom) != nil || custom == nil {
				return profile{}, fail
			}
			if v, ok := custom["version"]; ok && v != float64(1) {
				return profile{}, fail
			}
			for k, v := range custom {
				s[k] = v
			}
		}
		native := map[string]any{}
		var keys map[string]any
		json.Unmarshal(defaults, &keys)
		for k := range keys {
			if k != "ech_config" && k != "test_url" && k != "candidate_ips" {
				native[k] = s[k]
			}
		}
		ips, ok := s["candidate_ips"].(string)
		if !ok {
			return profile{}, fail
		}
		native["candidate_ips"] = strings.FieldsFunc(ips, func(r rune) bool { return r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ',' || r == ';' })
		if len(native["candidate_ips"].([]string)) == 0 {
			native["candidate_ips"] = []string{}
		}
		tls["snispoof"] = native
		tls["insecure"] = false
		delete(tls, "fragment")
		delete(tls, "ech")
		if s["require_ech"] == true {
			ech, _ := s["ech_config"].(string)
			tls["ech"] = echOption(ech)
		}
	}
	if name == "" {
		name = "Locked " + kind
	}
	if len(name) > 120 {
		name = "Locked profile"
	}
	config, e := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}}, "outbounds": []any{o}, "route": map[string]any{"final": "proxy"}})
	p := profile{Name: name, Config: config, LockedImport: true}
	if q.Has("snispoofEnabled") || q.Has("snispoofSettings") {
		raw, _ := web.ReadFile("web/sni-defaults.json")
		var settings map[string]any
		_ = json.Unmarshal(raw, &settings)
		if custom := q.Get("snispoofSettings"); custom != "" {
			var values map[string]any
			if json.Unmarshal([]byte(custom), &values) != nil || values == nil {
				return profile{}, fail
			}
			for k, v := range values {
				settings[k] = v
			}
		}
		p.EditorSettings, _ = json.Marshal(map[string]any{"snispoof": map[string]any{"outbound:proxy": map[string]any{"enabled": yes("snispoofEnabled"), "settings": settings}}})
	}
	return p, e
}
func echOption(raw string) map[string]any {
	out := map[string]any{"enabled": true}
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if strings.HasPrefix(raw, "-----BEGIN") {
			out["config"] = strings.Split(raw, "\n")
		} else {
			out["config"] = []string{"-----BEGIN ECH CONFIGS-----", strings.Join(strings.Fields(raw), ""), "-----END ECH CONFIGS-----"}
		}
	}
	return out
}
