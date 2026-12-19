package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Bounded decoder for the exact Kryo 5 ByteBufferOutput bean format used by
// Android's toUniversalLink. This is data decoding, never Java deserialization.
type beanReader struct {
	data []byte
	pos  int
	err  error
}

func (r *beanReader) byte() byte {
	if r.pos >= len(r.data) {
		r.err = io.ErrUnexpectedEOF
		return 0
	}
	v := r.data[r.pos]
	r.pos++
	return v
}
func (r *beanReader) integer() int {
	if len(r.data)-r.pos < 4 {
		r.err = io.ErrUnexpectedEOF
		return 0
	}
	v := int(int32(binary.LittleEndian.Uint32(r.data[r.pos:])))
	r.pos += 4
	return v
}
func (r *beanReader) boolean() bool {
	v := r.byte()
	if v > 1 {
		r.err = errors.New("invalid boolean")
	}
	return v == 1
}
func (r *beanReader) text() string {
	first := r.byte()
	if r.err != nil {
		return ""
	}
	if first&128 == 0 {
		out := []byte{first}
		for len(out) <= lockedLimit {
			v := r.byte()
			if r.err != nil {
				return ""
			}
			out = append(out, v&127)
			if v&128 != 0 {
				return string(out)
			}
		}
		r.err = errors.New("string too long")
		return ""
	}
	length := uint64(first & 63)
	if first&64 != 0 {
		shift := 6
		for i := 0; i < 4; i++ {
			v := r.byte()
			length |= uint64(v&127) << shift
			if v&128 == 0 {
				break
			}
			if i == 3 {
				r.err = errors.New("invalid string length")
			}
			shift += 7
		}
	}
	if length > uint64(lockedLimit)+1 {
		r.err = errors.New("string too long")
		return ""
	}
	n := int(length)
	if n <= 1 {
		return ""
	}
	n--
	if n > lockedLimit || n > len(r.data)-r.pos {
		r.err = errors.New("invalid string length")
		return ""
	}
	chars := make([]uint16, 0, n)
	for i := 0; i < n && r.err == nil; i++ {
		b := r.byte()
		var c uint16
		switch {
		case b < 128:
			c = uint16(b)
		case b&224 == 192:
			c = uint16(b&31) << 6
			v := r.byte()
			if v&192 != 128 {
				r.err = errors.New("invalid UTF8")
			}
			c |= uint16(v & 63)
		case b&240 == 224:
			c = uint16(b&15) << 12
			v, w := r.byte(), r.byte()
			if v&192 != 128 || w&192 != 128 {
				r.err = errors.New("invalid UTF8")
			}
			c |= uint16(v&63)<<6 | uint16(w&63)
		default:
			r.err = errors.New("invalid UTF8")
		}
		chars = append(chars, c)
	}
	return string(utf16.Decode(chars))
}
func splitBeanList(v string) []string {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}
func importUniversal(text string) (profile, error) {
	fail := errors.New("unsupported or damaged universal profile")
	rest := strings.TrimPrefix(text, "sn://")
	kind, payload, compressed := "", "", false
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		kind, payload, compressed = rest[:i], rest[i+1:], true
	} else if i := strings.IndexByte(rest, ':'); i >= 0 {
		kind, payload = rest[:i], rest[i+1:]
	} else {
		return profile{}, fail
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(payload, "="))
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(payload, "="))
	}
	if err != nil || len(data) > lockedLimit {
		return profile{}, fail
	}
	if compressed {
		z, e := zlib.NewReader(bytes.NewReader(data))
		if e != nil {
			return profile{}, fail
		}
		data, e = io.ReadAll(io.LimitReader(z, lockedLimit+1))
		z.Close()
		if e != nil || len(data) > lockedLimit {
			return profile{}, fail
		}
	}
	r := &beanReader{data: data}
	version := r.integer()
	host := r.text()
	port := r.integer()
	o := map[string]any{"type": kind, "server": host, "server_port": port}
	var fullConfig map[string]any
	endpoint := false
	put := func(m map[string]any, key, value string) {
		if value != "" {
			m[key] = value
		}
	}
	switch kind {
	case "config":
		if version != 0 {
			return profile{}, fail
		}
		typ, raw := r.integer(), r.text()
		var value map[string]any
		if json.Unmarshal([]byte(raw), &value) != nil || value == nil {
			return profile{}, fail
		}
		if typ == 0 {
			fullConfig = value
		} else if typ == 1 {
			o = value
		} else {
			return profile{}, fail
		}
	case "mieru":
		if version != 0 {
			return profile{}, fail
		}
		o["protocol"] = r.text()
		o["username"] = r.text()
		o["password"] = r.text()
		o["mtu"] = 1400
		if o["protocol"] == "UDP" {
			o["mtu"] = r.integer()
		}
	case "wg":
		if version != 2 {
			return profile{}, fail
		}
		endpoint = true
		o["type"] = "wireguard"
		delete(o, "server")
		delete(o, "server_port")
		o["address"] = splitBeanList(r.text())
		o["private_key"] = r.text()
		peer := map[string]any{"address": host, "port": port, "public_key": r.text(), "allowed_ips": []string{"0.0.0.0/0", "::/0"}}
		put(peer, "pre_shared_key", r.text())
		o["mtu"] = r.integer()
		reserved := r.text()
		if reserved != "" {
			vals := splitBeanList(strings.Trim(strings.TrimSpace(reserved), "[]"))
			if len(vals) != 3 {
				decoded, e := base64.StdEncoding.DecodeString(reserved)
				if e != nil || len(decoded) != 3 {
					return profile{}, fail
				}
				vals = []string{strconv.Itoa(int(decoded[0])), strconv.Itoa(int(decoded[1])), strconv.Itoa(int(decoded[2]))}
			}
			nums := []int{}
			for _, v := range vals {
				n, e := strconv.Atoi(strings.TrimSpace(v))
				if e != nil || n < 0 || n > 255 {
					return profile{}, fail
				}
				nums = append(nums, n)
			}
			reservedBytes := []byte{byte(nums[0]), byte(nums[1]), byte(nums[2])}
			peer["reserved"] = base64.StdEncoding.EncodeToString(reservedBytes)
		}
		o["peers"] = []any{peer}
	case "ssh":
		if version < 0 || version > 1 {
			return profile{}, fail
		}
		o["user"] = r.text()
		auth := r.integer()
		switch auth {
		case 0:
		case 1:
			o["password"] = r.text()
		case 2:
			o["private_key"] = strings.Split(r.text(), "\n")
			o["private_key_passphrase"] = r.text()
		default:
			return profile{}, fail
		}
		if v := r.text(); v != "" {
			o["host_key"] = splitBeanList(v)
		}
		if version == 1 {
			for _, k := range []string{"cipher", "mac", "kex_algorithm"} {
				if v := r.text(); v != "" {
					o[k] = splitBeanList(v)
				}
			}
		}
	case "snell":
		if version != 0 {
			return profile{}, fail
		}
		v := r.integer()
		o["version"] = v
		o["psk"] = r.text()
		put(o, "userkey", r.text())
		o["reuse"] = r.boolean()
		obfs, obfsHost, mode := r.text(), r.text(), r.text()
		if v == 6 {
			if mode != "default" {
				put(o, "mode", mode)
			}
		} else if obfs != "none" {
			put(o, "obfs_mode", obfs)
			put(o, "obfs_host", obfsHost)
		}
	case "openvpn":
		if version != 0 {
			return profile{}, fail
		}
		endpoint = true
		o["type"] = "openvpn-client"
		o["mode"] = r.text()
		put(o, "network", r.text())
		put(o, "username", r.text())
		put(o, "password", r.text())
		ca, cert, key, sni := r.text(), r.text(), r.text(), r.text()
		static, direction, wrap, wrapKey := r.text(), r.text(), r.text(), r.text()
		cipher := r.text()
		if cipher != "" {
			if o["mode"] == "static_key" {
				o["cipher"] = cipher
			} else {
				o["data_ciphers"] = []string{cipher}
			}
		}
		put(o, "auth", r.text())
		compression := r.text()
		if compression != "" {
			o["compression"] = compression
		}
		if n := r.integer(); n != 0 {
			o["mss_fix"] = n
		}
		if o["mode"] == "static_key" {
			put(o, "static_key", static)
			put(o, "key_direction", direction)
		} else {
			if sni == "" {
				sni = host
			}
			tls := map[string]any{"server_name": sni}
			put(tls, "certificate", ca)
			put(tls, "client_certificate", cert)
			put(tls, "client_key", key)
			if wrap != "" && wrapKey != "" {
				cw := map[string]any{"type": wrap, "key": wrapKey}
				put(cw, "direction", direction)
				tls["control_wrap"] = cw
			}
			o["tls"] = tls
		}
	case "openconnect":
		if version != 0 {
			return profile{}, fail
		}
		endpoint = true
		o["server"] = net.JoinHostPort(host, strconv.Itoa(port))
		delete(o, "server_port")
		for _, k := range []string{"flavor", "username", "password", "auth_group", "cookie", "user_agent"} {
			put(o, k, r.text())
		}
		tls := map[string]any{"insecure": r.boolean()}
		for _, k := range []string{"server_name", "certificate_authority", "client_certificate", "client_key"} {
			put(tls, k, r.text())
		}
		put(tls, "client_key_password", r.text())
		o["tls"] = tls
		o["no_udp"] = r.boolean()
		if n := r.integer(); n != 0 {
			o["mtu"] = n
		}
	default:
		return profile{}, fail
	}
	if r.integer() != 1 {
		return profile{}, fail
	}
	name, customOutbound, customConfig := r.text(), r.text(), r.text()
	if r.err != nil || r.pos != len(data) || host == "" || port < 1 || port > 65535 {
		return profile{}, fail
	}
	if err := mergeAndroidJSON(o, customOutbound); err != nil {
		return profile{}, fail
	}
	p, err := importedOutbound(o, name)
	if err != nil {
		return p, err
	}
	if endpoint {
		var c map[string]any
		json.Unmarshal(p.Config, &c)
		c["endpoints"] = c["outbounds"]
		c["outbounds"] = []any{map[string]any{"type": "direct", "tag": "direct"}}
		p.Config, err = json.Marshal(c)
	}
	if fullConfig == nil {
		_ = json.Unmarshal(p.Config, &fullConfig)
	}
	if err = mergeAndroidJSON(fullConfig, customConfig); err != nil {
		return profile{}, fail
	}
	p.Config, err = json.Marshal(fullConfig)
	if err != nil {
		return p, err
	}
	wrapped, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	return parseProfile(bytes.NewReader(wrapped))
}

func mergeAndroidJSON(dst map[string]any, text string) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return mergeAndroidRaw(dst, []byte(text), 0)
}
func mergeAndroidRaw(dst map[string]any, raw []byte, depth int) error {
	if depth > 64 {
		return errors.New("custom JSON too deep")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("custom JSON must be an object")
	}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("invalid custom key")
		}
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil {
			return err
		}
		var decoded any
		if err = json.Unmarshal(value, &decoded); err != nil {
			return err
		}
		if _, ok := decoded.(map[string]any); ok {
			if current, ok := dst[key].(map[string]any); ok {
				if err = mergeAndroidRaw(current, value, depth+1); err != nil {
					return err
				}
				continue
			}
		}
		if list, ok := decoded.([]any); ok {
			if strings.HasPrefix(key, "+") {
				k := strings.TrimPrefix(key, "+")
				current, _ := dst[k].([]any)
				dst[k] = append(list, current...)
				continue
			}
			if strings.HasSuffix(key, "+") {
				k := strings.TrimSuffix(key, "+")
				current, _ := dst[k].([]any)
				dst[k] = append(current, list...)
				continue
			}
		}
		dst[key] = decoded
	}
	if _, err = decoder.Token(); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing custom JSON")
	}
	return nil
}
