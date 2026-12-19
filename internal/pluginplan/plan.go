// Package pluginplan translates Android external-protocol profiles into
// private, supervised plugin configurations and loopback core outbounds.
package pluginplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

type Plugin struct {
	Kind   string
	Port   int
	Config []byte
}
type Options struct {
	Type        string       `json:"type"`
	Tag         string       `json:"tag"`
	Server      string       `json:"server"`
	Port        int          `json:"server_port"`
	Username    string       `json:"username,omitempty"`
	Password    string       `json:"password"`
	Protocol    string       `json:"protocol,omitempty"`
	MTU         int          `json:"mtu,omitempty"`
	TLS         *TLS         `json:"tls,omitempty"`
	Transport   *Transport   `json:"transport,omitempty"`
	Shadowsocks *Shadowsocks `json:"shadowsocks,omitempty"`
}
type TLS struct {
	ServerName  string `json:"server_name,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"`
	Certificate string `json:"certificate,omitempty"`
}
type Transport struct {
	Type string `json:"type"`
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
}
type Shadowsocks struct {
	Enabled  bool   `json:"enabled"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

func Translate(input []byte, allocate func() (int, error)) ([]byte, []Plugin, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(input, &root); err != nil {
		return nil, nil, err
	}
	var outbounds []json.RawMessage
	if err := json.Unmarshal(root["outbounds"], &outbounds); err != nil {
		return nil, nil, err
	}
	var plugins []Plugin
	for i, raw := range outbounds {
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &kind); err != nil {
			return nil, nil, err
		}
		if kind.Type != "mieru" && kind.Type != "trojan-go" {
			continue
		}
		if len(plugins) >= 8 {
			return nil, nil, errors.New("at most eight external protocol connections are supported")
		}
		var o Options
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&o); err != nil {
			return nil, nil, fmt.Errorf("%s has unsupported options", kind.Type)
		}
		if o.Tag == "" || strings.TrimSpace(o.Server) == "" || o.Port < 1 || o.Port > 65535 || o.Password == "" {
			return nil, nil, errors.New("external protocol requires tag, server, port and password")
		}
		port, err := allocate()
		if err != nil {
			return nil, nil, err
		}
		config, err := configuration(o, port)
		if err != nil {
			return nil, nil, err
		}
		plugins = append(plugins, Plugin{o.Type, port, config})
		outbounds[i], _ = json.Marshal(map[string]any{"type": "socks", "tag": o.Tag, "server": "127.0.0.1", "server_port": port, "version": "5"})
	}
	root["outbounds"], _ = json.Marshal(outbounds)
	output, err := json.Marshal(root)
	return output, plugins, err
}
func configuration(o Options, port int) ([]byte, error) {
	if o.Type == "mieru" {
		if o.Username == "" {
			return nil, errors.New("Mieru requires a username")
		}
		if o.TLS != nil || o.Transport != nil || o.Shadowsocks != nil {
			return nil, errors.New("Mieru does not use Trojan-Go TLS or transport settings")
		}
		if o.Protocol == "" {
			o.Protocol = "TCP"
		}
		if o.Protocol != "TCP" && o.Protocol != "UDP" {
			return nil, errors.New("Mieru transport must be TCP or UDP")
		}
		if o.MTU == 0 {
			o.MTU = 1400
		}
		if o.MTU < 1280 || o.MTU > 1500 {
			return nil, errors.New("Mieru MTU must be between 1280 and 1500")
		}
		server := map[string]any{"portBindings": []any{map[string]any{"port": o.Port, "protocol": o.Protocol}}}
		if net.ParseIP(o.Server) != nil {
			server["ipAddress"] = o.Server
		} else {
			server["domainName"] = o.Server
		}
		return json.Marshal(map[string]any{"activeProfile": "default", "socks5Port": port, "socks5ListenLAN": false, "loggingLevel": "INFO", "profiles": []any{map[string]any{"profileName": "default", "user": map[string]any{"name": o.Username, "password": o.Password}, "servers": []any{server}, "mtu": o.MTU}}})
	}
	if o.Username != "" || o.Protocol != "" || o.MTU != 0 {
		return nil, errors.New("Trojan-Go does not use Mieru settings")
	}
	ssl := map[string]any{"verify": true, "verify_hostname": true}
	if o.TLS != nil {
		ssl["verify"] = !o.TLS.Insecure
		ssl["verify_hostname"] = !o.TLS.Insecure
		if o.TLS.ServerName != "" {
			ssl["sni"] = o.TLS.ServerName
		}
		if o.TLS.Certificate != "" {
			return nil, errors.New("Trojan-Go inline certificate loading is not implemented")
		}
	}
	config := map[string]any{"run_type": "client", "local_addr": "127.0.0.1", "local_port": port, "remote_addr": o.Server, "remote_port": o.Port, "password": []string{o.Password}, "log_level": 0, "ssl": ssl, "tcp": map[string]any{"prefer_ipv4": true}, "mux": map[string]any{"enabled": false}}
	if o.Transport != nil {
		switch o.Transport.Type {
		case "original", "":
			if o.Transport.Host != "" || o.Transport.Path != "" {
				return nil, errors.New("WebSocket Host and Path require WebSocket transport")
			}
		case "ws":
			if !strings.HasPrefix(o.Transport.Path, "/") {
				return nil, errors.New("Trojan-Go WebSocket path must start with /")
			}
			config["websocket"] = map[string]any{"enabled": true, "host": o.Transport.Host, "path": o.Transport.Path}
		default:
			return nil, errors.New("Trojan-Go transport must be original or ws")
		}
	}
	if o.Shadowsocks != nil && o.Shadowsocks.Enabled {
		if o.Shadowsocks.Password == "" {
			return nil, errors.New("Shadowsocks encryption requires a password")
		}
		switch strings.ToLower(o.Shadowsocks.Method) {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305":
		default:
			return nil, errors.New("unsupported Trojan-Go encryption method")
		}
		config["shadowsocks"] = map[string]any{"enabled": true, "method": strings.ToUpper(o.Shadowsocks.Method), "password": o.Shadowsocks.Password}
	}
	return json.Marshal(config)
}
