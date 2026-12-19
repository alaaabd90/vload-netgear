package main

import (
	"context"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var wifiRow = regexp.MustCompile(`^((?:wlan[0-9]{1,2}|ath[0-9]{1,2}|wifi[0-9]|ap[0-9])) (on|off|on-fixed|off-fixed|unsupported|testing)$`)

func wifiResult(value string) (map[string]string, bool) {
	ports := make(map[string]string)
	if value == "" {
		return ports, true
	}
	for _, line := range strings.Split(value, "\n") {
		m := wifiRow.FindStringSubmatch(line)
		if m == nil || ports[m[1]] != "" {
			return nil, false
		}
		ports[m[1]] = m[2]
	}
	return ports, true
}

func hardwareCounters(value string) (map[string]string, bool) {
	result := map[string]string{}
	for _, line := range strings.Split(value, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || result[f[0]] != "" {
			return nil, false
		}
		switch f[0] {
		case "ifindex", "rx_bytes", "rx_packets", "rx_dropped", "tcp_bytes", "tcp_frames", "coal_rx", "coal_errors", "reconstructed":
		default:
			return nil, false
		}
		if _, err := strconv.ParseUint(f[1], 10, 64); err != nil {
			return nil, false
		}
		result[f[0]] = f[1]
	}
	return result, result["ifindex"] != "" && result["rx_bytes"] != "" && result["rx_packets"] != ""
}

// The management middleware requires an authenticated, activated owner.
// No interface names, shell fragments or feature names come from the client.
func (a *app) batching(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	var action string
	switch r.URL.RawQuery {
	case "hw-check", "hw-enable", "hw-restore", "hw-stats", "wifi-check", "wifi-enable", "wifi-restore", "tx-check", "tx-enable", "tx-restore":
		action = r.URL.RawQuery
	case "check":
		action = "gro-check"
	case "enable":
		action = "gro-enable"
	case "restore":
		action = "gro-restore"
	default:
		http.Error(w, "Unknown operation", 400)
		return
	}
	c := a.runtime
	if c == nil || c.helper == "" {
		http.Error(w, "LAN helper unavailable", 409)
		return
	}
	c.netOp.Lock()
	defer c.netOp.Unlock()
	if !c.transparentRunning() {
		http.Error(w, "Start LAN sharing first.", 409)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, c.helper, action).Output()
	value := strings.TrimSpace(string(output))
	if err == nil && strings.HasSuffix(action, "-restore") && value == "restored" {
		c.mu.Lock()
		if c.restored != nil {
			c.restored[strings.TrimSuffix(action, "-restore")] = true
		}
		c.mu.Unlock()
	}
	if err == nil && action == "hw-stats" && value != "ambiguous" && value != "unavailable" {
		if counters, ok := hardwareCounters(value); ok {
			respond(w, map[string]any{"counters": counters})
			return
		}
	} else if err == nil && (action == "wifi-check" || action == "wifi-enable") {
		if ports, ok := wifiResult(value); ok {
			respond(w, map[string]any{"ports": ports})
			return
		}
	} else if err == nil {
		switch value {
		case "on", "off", "on-fixed", "off-fixed", "testing", "restored", "unavailable", "ambiguous", "unsupported":
			respond(w, map[string]string{"state": value})
			return
		}
	}
	http.Error(w, "Cannot verify packet offload. Stop VPN to restore the previous state.", 503)
}

// Apply existing reversible controls only during the owning LAN session.
// Retry missing ports during startup without polling throughout the download.
func (c *coreRuntime) autoOffload(done chan struct{}) {
	pending := []string{"gro", "hw", "tx", "wifi"}
	for _, delay := range []time.Duration{0, 5 * time.Second, 20 * time.Second} {
		if len(pending) == 0 {
			return
		}
		select {
		case <-done:
			return
		case <-time.After(delay):
		}
		var retry []string
		for _, kind := range pending {
			if c.tryOffload(done, kind) {
				retry = append(retry, kind)
			}
		}
		pending = retry
	}
}
func (c *coreRuntime) tryOffload(done chan struct{}, kind string) bool {
	c.netOp.Lock()
	defer c.netOp.Unlock()
	c.mu.Lock()
	eligible := c.done == done && c.ready && c.transparent && !c.restored[kind]
	c.mu.Unlock()
	if !eligible || c.helper == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, c.helper, kind+"-enable").Output()
	if err != nil {
		return false
	}
	value := strings.TrimSpace(string(output))
	return value == "unavailable" || kind == "wifi"
}
