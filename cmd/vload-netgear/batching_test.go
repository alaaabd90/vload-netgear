package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBatchGuard(t *testing.T) {
	a := &app{}
	call := func(method, op string, want int) {
		rec := httptest.NewRecorder()
		a.batching(rec, httptest.NewRequest(method, "/api/batching?"+op, nil))
		if rec.Code != want {
			t.Fatalf("%s %d", op, rec.Code)
		}
	}
	call(http.MethodGet, "enable", 405)
	call("POST", "enable&dev=eth0", 400)
	call("POST", "check", 409)
	if runtime.GOOS != "linux" {
		return
	}
	f := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(f, []byte("#!/bin/sh\ncase $1 in wifi-check) echo wlan0 off;; wifi-enable) echo wlan0 testing;; wifi-restore) echo restored;; hw-stats) echo ifindex 7; echo rx_bytes 54; echo rx_packets 1;; hw-check|gro-check|tx-check) echo off;; hw-enable|gro-enable|tx-enable) echo testing;; hw-restore|gro-restore|tx-restore) echo restored;; *) exit 1;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	a.runtime = &coreRuntime{helper: f}
	call("POST", "enable", 409)
	a.runtime.ready = true
	a.runtime.transparent = true
	for _, op := range []string{"check", "enable", "restore", "tx-check", "tx-enable", "tx-restore", "wifi-check", "wifi-enable", "wifi-restore", "hw-stats", "hw-check", "hw-enable", "hw-restore"} {
		call("POST", op, 200)
	}
}

func TestWifiPorts(t *testing.T) {
	ports, ok := wifiResult("wlan0 testing\nath1 on-fixed\nwifi2 unsupported")
	if !ok || len(ports) != 3 || ports["wlan0"] != "testing" {
		t.Fatal(ports)
	}
	for _, bad := range []string{"eth0 on", "wlan0 on\nwlan0 off", "ath9 unknown", "ap0; on"} {
		if _, ok := wifiResult(bad); ok {
			t.Fatal(bad)
		}
	}
}

func TestHardwareCounters(t *testing.T) {
	base := "ifindex 7\nrx_bytes 90001\nrx_packets 5"
	for _, extra := range []string{"", "\ntcp_frames 11\ntcp_bytes 50000\ncoal_rx 4\ncoal_errors 0\nreconstructed 1"} {
		if _, ok := hardwareCounters(base + extra); !ok {
			t.Fatal(extra)
		}
	}
	for _, bad := range []string{"", "ifindex 7", base + "\nunknown 1", base + "\nrx_bytes 2", base + "\ncoal_rx -1"} {
		if _, ok := hardwareCounters(bad); ok {
			t.Fatal(bad)
		}
	}
}
