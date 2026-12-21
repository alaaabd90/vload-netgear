package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/*
var web embed.FS

type profile struct {
	LockedImport   bool            `json:"locked_import,omitempty"`
	Name           string          `json:"name"`
	Config         json.RawMessage `json:"config"`
	EditorSettings json.RawMessage `json:"editor_settings,omitempty"`
}
type app struct {
	cpu                    cpuMeter
	dir, token, host, core string
	mu                     sync.Mutex
	runtime                *coreRuntime
	tls                    bool
	identity               *deviceIdentity
	login                  *loginState
	activeRouting          json.RawMessage
	setClock               func(time.Time) error // injected in tests; nil uses the platform clock
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--rsc-once" {
		if err := applyRSC(); err != nil {
			log.Fatal(err)
		}
		return
	}
	addr := flag.String("listen", "127.0.0.1:8787", "specific loopback or private LAN management address")
	dir := flag.String("data", "data", "private local data directory")
	core := flag.String("core", "", "absolute path to the pinned core")
	autoTLS := flag.Bool("device-tls", false, "generate and persist a per-router HTTPS certificate")
	cert := flag.String("tls-cert", "", "TLS certificate file; required for LAN access")
	key := flag.String("tls-key", "", "TLS private key file; required for LAN access")
	_ = flag.String("bootstrap-token", "", "obsolete compatibility flag; ignored")
	helper := flag.String("network-helper", "", "absolute path to reversible router-network helper")
	lanIP := flag.String("lan-ip", "", "LAN address for transparent routing; defaults to management address")
	flag.Parse()
	host, _, err := net.SplitHostPort(*addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) || (*autoTLS && *cert != "") || (!*autoTLS && !ip.IsLoopback() && (*cert == "" || *key == "")) || ((*cert == "") != (*key == "")) {
		log.Fatal("use a specific loopback IP or a private LAN IP with a TLS certificate and key")
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal("cannot create data directory")
	}
	if *autoTLS {
		*cert, *key, err = deviceTLS(*dir, ip)
		if err != nil {
			log.Fatal("cannot initialize management TLS")
		}
	}
	if *core != "" && !filepath.IsAbs(*core) {
		log.Fatal("core path must be absolute")
	}
	if *helper != "" && !filepath.IsAbs(*helper) {
		log.Fatal("network helper path must be absolute")
	}
	if *lanIP == "" {
		*lanIP = host
	}
	a := &app{dir: *dir, host: *addr, core: *core, runtime: &coreRuntime{}, tls: *cert != ""}
	a.login, err = loadLogin(*dir)
	if err != nil {
		log.Fatal("cannot load dashboard password; existing file preserved")
	}
	a.identity, err = loadIdentity(*dir)
	if err != nil {
		log.Fatal("cannot load private device identity; existing keys were preserved")
	}
	a.runtime.helper = *helper
	a.runtime.pacingPath = pacingOn
	a.runtime.lanIP = *lanIP
	if *helper != "" {
		if a.runtime.network("stop") != nil {
			a.runtime.dirty = true
			a.runtime.lastError = "Previous network cleanup failed. Use Stop to retry."
		}
	}
	defer a.runtime.stop()
	srv := &http.Server{Addr: *addr, Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		a.runtime.stop()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	scheme := "http"
	if a.tls {
		scheme = "https"
	}
	fmt.Printf("vload-netgear: %s://%s\nDashboard username: admin\n", scheme, *addr)
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal("management address unavailable")
	}
	go a.resume()
	if a.tls {
		err = srv.ServeTLS(listener, *cert, *key)
	} else {
		err = srv.Serve(listener)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		a.runtime.stop()
		log.Fatal("management server stopped")
	}
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	assets, _ := fs.Sub(web, "web")
	mux.Handle("/", http.FileServer(http.FS(assets)))
	mux.HandleFunc("/api/status", a.status)
	mux.HandleFunc("/api/batching", a.batching)
	mux.HandleFunc("/api/cpu-pacing", pacingHandler(pacingOn))
	mux.HandleFunc("/api/board", a.boardAPI)
	mux.HandleFunc("/api/rsc", a.rscAPI)
	mux.HandleFunc("/api/profile", a.profile)
	mux.HandleFunc("/api/preferences", a.preferencesAPI)
	mux.HandleFunc("/api/groups", a.groupsAPI)
	mux.HandleFunc("/api/profile/locked-lan", a.lockedLAN)
	mux.HandleFunc("/api/library", a.library)
	mux.HandleFunc("/api/library/", a.library)
	mux.HandleFunc("/api/validate", a.validate)
	mux.HandleFunc("/api/start", a.connection)
	mux.HandleFunc("/api/stop", a.connection)
	mux.HandleFunc("/api/startup", a.startup)
	mux.HandleFunc("/api/upstream", a.upstreamAPI)
	mux.HandleFunc("/api/identity", a.identityAPI)
	mux.HandleFunc("/api/activation", a.activationAPI)
	mux.HandleFunc("/api/clock", a.clockAPI)
	mux.HandleFunc("/api/login", a.loginAPI)
	mux.HandleFunc("/api/logout", a.logoutAPI)
	mux.HandleFunc("/api/password", a.passwordAPI)
	mux.HandleFunc("/api/import/locked", a.lockedImportAPI)
	mux.HandleFunc("/api/import/preview", a.importPreviewAPI)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.Host != a.host {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		scheme := "http"
		if a.tls {
			scheme = "https"
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != scheme+"://"+a.host {
			http.Error(w, "unexpected origin", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/login" {
			if !a.login.authorized(r) {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if a.identity != nil && r.URL.Path != "/api/identity" && r.URL.Path != "/api/activation" && r.URL.Path != "/api/clock" && r.URL.Path != "/api/password" && r.URL.Path != "/api/logout" && r.URL.Path != "/api/status" && r.URL.Path != "/api/stop" && !a.identity.active(a.dir) {
				http.Error(w, "first-use owner activation required", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *app) validate(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.core == "" {
		http.Error(w, "candidate core is not configured", 409)
		return
	}
	a.mu.Lock()
	b, err := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	a.mu.Unlock()
	if err != nil {
		http.Error(w, "save a draft first", 409)
		return
	}
	var p profile
	if json.Unmarshal(b, &p) != nil {
		http.Error(w, "stored profile is invalid", 500)
		return
	}
	effective, err := a.effectiveConfig(p.Config)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	f, err := os.CreateTemp(a.dir, ".check-*.json")
	if err != nil {
		http.Error(w, "cannot prepare validation", 500)
		return
	}
	path := f.Name()
	defer os.Remove(path)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(effective)
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		http.Error(w, "cannot prepare validation", 500)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, a.core, "check", "-c", path)
	// Core output can contain private endpoints. Do not send it to the browser or logs.
	err = command.Run()
	if err != nil {
		respond(w, map[string]any{"accepted": false, "message": "Core rejected this configuration or the check timed out. Check required fields and supported combinations. No connection was started."})
		return
	}
	respond(w, map[string]any{"accepted": true, "message": "Candidate core accepted the configuration. This does not test server reachability or router support. No connection was started."})
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func (a *app) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	running, endpoint, lastError := false, "", ""
	if a.runtime != nil {
		running, endpoint, lastError = a.runtime.snapshot()
	}
	a.mu.Lock()
	activeRouting := append(json.RawMessage(nil), a.activeRouting...)
	a.mu.Unlock()
	respond(w, map[string]any{"tcp_rmem": readKernelTCP("tcp_rmem"), "tcp_wmem": readKernelTCP("tcp_wmem"), "cpu_khz": cpuFrequency(), "cpu": a.cpu.sample(a.runtime.enginePID()), "active_routing_settings": activeRouting, "tcp_congestion_available": readKernelTCP("tcp_available_congestion_control"), "tcp_congestion_default": readKernelTCP("tcp_congestion_control"), "name": "vload-netgear", "version": "0.3.33", "sing_box_version": "1.14.10-vload", "upstream_mode": upstream(a.dir).Mode, "cpu_pacing": pacingEnabled(pacingOn), "mode": "Router proxy", "transparent_available": a.runtime != nil && a.runtime.helper != "", "transparent_running": a.runtime != nil && a.runtime.transparentRunning(), "vpn_running": false, "proxy_running": running, "cleanup_required": a.runtime != nil && a.runtime.cleanupRequired(), "proxy_endpoint": endpoint, "last_error": lastError, "core_integrated": a.runtime != nil && a.core != "", "core_check_available": a.core != "", "target": "NETGEAR MR6110", "firmware": "NTGX65_12.01.31.00", "management_running": true, "autostart": a.autostart(), "blocked_by": "Choose explicit proxy or LAN IPv4 routing. LAN routing blocks forwarded IPv6; local networks and router DNS stay on their original paths.", "features": []string{"VLESS Reality and WebSocket", "Mux and custom SNI", "Optional saved-profile startup; hardware reboot unverified"}})
}
func parseProfile(body io.Reader) (profile, error) {
	var p profile
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return p, errors.New("trailing content")
	}
	if len(p.EditorSettings) > 0 {
		var metadata map[string]json.RawMessage
		if json.Unmarshal(p.EditorSettings, &metadata) != nil || metadata == nil {
			return p, errors.New("editor settings must be an object")
		}
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 120 {
		return p, errors.New("invalid name")
	}
	var config map[string]json.RawMessage
	if err := json.Unmarshal(p.Config, &config); err != nil || config == nil {
		return p, errors.New("configuration must be a JSON object")
	}
	var outbounds []json.RawMessage
	if err := json.Unmarshal(config["outbounds"], &outbounds); err != nil || len(outbounds) == 0 {
		return p, errors.New("configuration requires outbounds")
	}
	return p, nil
}
func (a *app) profile(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := filepath.Join(a.dir, "profile.json")
	switch r.Method {
	case "GET":
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			respond(w, map[string]any{"exists": false})
			return
		}
		if err != nil {
			http.Error(w, "cannot read profile", 500)
			return
		}
		var p profile
		if json.Unmarshal(b, &p) != nil {
			http.Error(w, "stored profile is invalid", 500)
			return
		}
		if p.LockedImport {
			respond(w, map[string]any{"exists": true, "profile": map[string]any{"name": p.Name, "locked_import": true}})
			return
		}
		respond(w, map[string]any{"exists": true, "profile": p, "validation": "JSON structure only; not checked by the Vload core"})
	case "PUT":
		if existing, err := os.ReadFile(path); err == nil {
			var selected profile
			if json.Unmarshal(existing, &selected) == nil && selected.LockedImport {
				http.Error(w, "locked profiles cannot be edited; select another profile instead", 403)
				return
			}
		}
		if a.profileChangeBlocked() {
			http.Error(w, "Stop the proxy and complete cleanup before replacing the saved draft", 409)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "JSON content type required", 415)
			return
		}
		p, err := parseProfile(http.MaxBytesReader(w, r.Body, lockedLimit+4096))
		if err != nil {
			http.Error(w, "invalid profile: use a name and a JSON object with nonempty outbounds (maximum 8 MiB)", 400)
			return
		}
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			http.Error(w, "cannot encode profile", 500)
			return
		}
		temp, err := os.CreateTemp(a.dir, ".profile-*")
		if err != nil {
			http.Error(w, "cannot save profile", 500)
			return
		}
		tmp := temp.Name()
		defer os.Remove(tmp)
		if err = temp.Chmod(0600); err == nil {
			_, err = temp.Write(b)
		}
		if err == nil {
			err = temp.Sync()
		}
		closeErr := temp.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(tmp, path)
		}
		if err != nil {
			http.Error(w, "cannot save profile", 500)
			return
		}
		respond(w, map[string]string{"result": "Draft saved", "validation": "JSON structure only; not checked by the Vload core"})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func readKernelTCP(name string) string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/" + name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func cpuFrequency() string {
	raw, err := os.ReadFile("/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
