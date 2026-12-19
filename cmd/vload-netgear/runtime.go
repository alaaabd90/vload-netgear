package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Explicit proxy mode owns only its listening socket. It does not modify routes,
// DNS, firewall state or vendor interfaces; stopping the child releases it.
type coreRuntime struct {
	pacingPath  string
	op          sync.Mutex
	netOp       sync.Mutex
	restored    map[string]bool // guarded by mu, reset on each start
	mu          sync.Mutex
	cmd         *exec.Cmd
	done        chan struct{}
	ready       bool
	endpoint    string
	lastError   string
	helper      string
	lanIP       string
	transparent bool
	dirty       bool
}

func (c *coreRuntime) snapshot() (bool, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ready, c.endpoint, c.lastError
}
func (c *coreRuntime) transparentRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ready && c.transparent
}
func (c *coreRuntime) cleanupRequired() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.dirty }
func proxyEndpoint(config []byte, managementHost string) (string, error) {
	var v struct {
		Inbounds []struct {
			Type    string          `json:"type"`
			Listen  string          `json:"listen"`
			Port    int             `json:"listen_port"`
			Network json.RawMessage `json:"network"`
			Users   []struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
		Experimental json.RawMessage `json:"experimental"`
	}
	if json.Unmarshal(config, &v) != nil || len(v.Inbounds) != 1 {
		return "", errors.New("use exactly one mixed, socks or http inbound")
	}
	if len(v.Experimental) > 0 && string(v.Experimental) != "null" {
		return "", errors.New("experimental listeners are not supported in managed proxy mode")
	}
	in := v.Inbounds[0]
	if in.Type != "mixed" && in.Type != "socks" && in.Type != "http" && in.Type != "tproxy" {
		return "", errors.New("use mixed, socks, http or a loopback tproxy inbound")
	}
	if in.Type == "tproxy" && in.Listen != "127.0.0.1" {
		return "", errors.New("tproxy must listen on 127.0.0.1")
	}
	if in.Type == "tproxy" && len(in.Network) > 0 && string(in.Network) != "null" {
		var networks []string
		if json.Unmarshal(in.Network, &networks) != nil || (len(networks) > 0 && !(len(networks) == 2 && ((networks[0] == "tcp" && networks[1] == "udp") || (networks[0] == "udp" && networks[1] == "tcp")))) {
			return "", errors.New("LAN routing requires both TCP and UDP; omit the inbound network restriction")
		}
	}
	ip := net.ParseIP(in.Listen)
	host, port, _ := net.SplitHostPort(managementHost)
	if ip == nil || (!ip.IsLoopback() && (in.Listen != host || !ip.IsPrivate())) {
		return "", errors.New("proxy must bind loopback or the configured private management address")
	}
	if in.Port < 1024 || in.Port > 65535 || (in.Listen == host && strconv.Itoa(in.Port) == port) {
		return "", errors.New("choose a separate proxy port between 1024 and 65535")
	}
	if !ip.IsLoopback() && len(in.Users) == 0 {
		return "", errors.New("LAN proxy requires a username and password")
	}
	for _, u := range in.Users {
		if u.Username == "" || len(u.Password) < 16 {
			return "", errors.New("proxy users require a username and a password of at least 16 characters")
		}
	}
	return net.JoinHostPort(in.Listen, strconv.Itoa(in.Port)), nil
}
func (c *coreRuntime) start(core, dir, host string, config []byte) error {
	c.op.Lock()
	defer c.op.Unlock()
	c.mu.Lock()
	active := c.cmd != nil
	dirty := c.dirty
	c.mu.Unlock()
	if active {
		return errors.New("proxy already started; stop before applying another profile")
	}
	if dirty {
		return errors.New("network cleanup is incomplete; Stop must succeed before starting again")
	}
	if core == "" {
		return errors.New("core not configured")
	}
	up := upstream(dir)
	if up.Mode == "direct" {
		return errors.New("select Netgear VPN before starting")
	}
	endpoint, err := proxyEndpoint(config, host)
	if err != nil {
		return err
	}
	var mode struct {
		Inbounds []struct {
			Type string `json:"type"`
		} `json:"inbounds"`
		Vload struct {
			FakeDNS bool `json:"fake_dns"`
		} `json:"vload"`
	}
	_ = json.Unmarshal(config, &mode)
	transparent := mode.Inbounds[0].Type == "tproxy"
	var interfaces []string
	if transparent {
		if c.helper == "" {
			return errors.New("transparent networking helper is not configured")
		}
		interfaces, err = lanInterfaces(c.lanIP)
		if err != nil {
			return err
		}
	}
	// Reject occupied listeners rather than reporting somebody else's socket ready.
	probe, err := net.Listen("tcp", endpoint)
	if err != nil {
		return errors.New("proxy address unavailable or port already in use")
	}
	probe.Close()
	f, err := os.CreateTemp(dir, ".running-*.json")
	if err != nil {
		return errors.New("cannot prepare runtime configuration")
	}
	path := f.Name()
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(config)
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("cannot save runtime configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	check := exec.CommandContext(ctx, core, "check", "-c", path)
	err = check.Run()
	cancel()
	if err != nil {
		return errors.New("core rejected the configuration; saved profile is unchanged")
	}
	cmd := exec.Command(core, "run", "-c", path)
	configureChild(cmd)
	done := make(chan struct{})
	started := make(chan error, 1)
	c.mu.Lock()
	c.cmd = cmd
	c.done = done
	c.restored = make(map[string]bool)
	c.ready = false
	c.lastError = ""
	c.endpoint = endpoint
	c.mu.Unlock()
	go func() {
		// Linux parent-death signals belong to the spawning OS thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		waitErr := cmd.Start()
		started <- waitErr
		if waitErr == nil {
			waitErr = cmd.Wait()
		}
		var cleanupErr error
		if transparent {
			c.mu.Lock()
			c.ready = false
			c.mu.Unlock()
			cleanupErr = c.network("stop")
		}
		os.Remove(path)
		c.mu.Lock()
		c.ready = false
		c.cmd = nil
		c.endpoint = ""
		if waitErr != nil {
			c.lastError = "Core stopped. Check the profile and device compatibility."
		}
		c.dirty = cleanupErr != nil
		if c.dirty {
			c.lastError = "Network cleanup failed. Stop again to retry; do not start a new connection."
		}
		c.mu.Unlock()
		close(done)
	}()
	if err = <-started; err != nil {
		<-done
		return errors.New("core could not start")
	}
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		select {
		case <-done:
			return errors.New("core exited before opening its proxy listener")
		default:
		}
		if listenerReady(endpoint, transparent) {
			if transparent {
				_, port, _ := net.SplitHostPort(endpoint)
				args := []string{"start", port}
				if mode.Vload.FakeDNS {
					args = append(args, "--dns")
				}
				if largeTCPEnabled(dir) {
					args = append(args, "--large-tcp")
				}
				if err = c.network(append(args, interfaces...)...); err != nil {
					c.stopLocked()
					return errors.New("transparent setup failed and rollback was attempted; inspect network status before retrying")
				}
			}
			c.mu.Lock()
			if c.cmd == cmd {
				// Apply once per new session. Status polls and the TCP watcher never reset the switch.
				if c.pacingPath != "" && enablePacing(c.pacingPath) != nil {
					c.lastError = "VPN connected but CPU pacing could not start. Check Tools."
				}
				c.ready = true
				c.transparent = transparent
			}
			ok := c.ready
			c.mu.Unlock()
			if ok {
				if transparent {
					go c.autoOffload(done)
					go c.watchReceiveLimit(done)
				}
				return nil
			}
			if transparent {
				_ = c.network("stop")
			}
			return errors.New("core exited during startup")
		}
		time.Sleep(50 * time.Millisecond)
	}
	c.stopLocked()
	return errors.New("core listener did not become ready")
}

func listenerReady(endpoint string, transparent bool) bool {
	if transparent {
		// A normal connection into a TPROXY inbound has the inbound itself as
		// its original destination. Dialing it can recursively proxy to itself.
		listener, err := net.Listen("tcp", endpoint)
		if listener != nil {
			listener.Close()
			return false
		}
		return errors.Is(err, syscall.EADDRINUSE)
	}
	conn, err := net.DialTimeout("tcp", endpoint, 100*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (c *coreRuntime) network(args ...string) error {
	c.netOp.Lock()
	defer c.netOp.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, c.helper, args...).Run()
}
func lanInterfaces(address string) ([]string, error) {
	ip := net.ParseIP(address)
	if ip == nil || !ip.IsPrivate() || ip.IsLoopback() {
		return nil, errors.New("transparent routing requires a private LAN address")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("cannot inspect LAN interfaces")
	}
	var subnet *net.IPNet
	for _, iface := range ifaces {
		addresses, _ := iface.Addrs()
		for _, addr := range addresses {
			_, network, e := net.ParseCIDR(addr.String())
			if e == nil {
				host, _, _ := net.ParseCIDR(addr.String())
				if host.Equal(ip) {
					subnet = network
				}
			}
		}
	}
	if subnet == nil {
		return nil, errors.New("LAN address is not present on this device")
	}
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, addr := range addresses {
			host, _, e := net.ParseCIDR(addr.String())
			if e == nil && subnet.Contains(host) {
				names = append(names, iface.Name)
				break
			}
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no LAN interface found")
	}
	return names, nil
}
func (c *coreRuntime) stopLocked() {
	c.mu.Lock()
	cmd, done, dirty := c.cmd, c.done, c.dirty
	c.mu.Unlock()
	if cmd == nil {
		if dirty {
			err := c.network("stop")
			c.mu.Lock()
			c.dirty = err != nil
			if err == nil {
				c.lastError = ""
			}
			c.mu.Unlock()
		}
		return
	}
	if cmd.Process.Signal(os.Interrupt) != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	c.mu.Lock()
	if !c.dirty {
		c.lastError = ""
	}
	c.mu.Unlock()
}
func (c *coreRuntime) stop() { c.op.Lock(); defer c.op.Unlock(); c.stopLocked() }
func (a *app) connection(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.runtime == nil {
		http.Error(w, "runtime unavailable", 409)
		return
	}
	if r.URL.Path == "/api/stop" {
		a.runtime.stop()
		a.runtime.mu.Lock()
		dirty := a.runtime.dirty
		a.runtime.mu.Unlock()
		if dirty {
			http.Error(w, "network cleanup failed; retry Stop", 500)
			return
		}
		respond(w, map[string]any{"message": "Proxy stopped. Vendor networking is unchanged."})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	var p profile
	if err != nil || json.Unmarshal(b, &p) != nil {
		http.Error(w, "save a profile first", 409)
		return
	}
	effective, err := a.effectiveConfig(p.Config)
	if err == nil {
		err = a.runtime.start(a.core, a.dir, a.host, effective)
		if err == nil {
			var running map[string]json.RawMessage
			_ = json.Unmarshal(effective, &running)
			a.activeRouting = running["vload"]
		}
	}
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	message := "Proxy listener is ready. This does not verify the remote VPN server. Configure clients to use this proxy."
	if a.runtime.transparentRunning() {
		message = "LAN IPv4 TCP/UDP routing is active. IPv6 forwarding is blocked while active. Local networks and router DNS retain their existing paths. Remote server reachability is not yet verified."
	}
	respond(w, map[string]any{"message": message})
}

func largeTCPEnabled(dir string) bool {
	var p struct {
		Connection struct {
			Large bool `json:"large_tcp"`
		} `json:"connection"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "profile-defaults.json"))
	return err == nil && json.Unmarshal(raw, &p) == nil && p.Connection.Large
}

// Use the same serialized helper and rollback file as VPN startup.
func (c *coreRuntime) watchReceiveLimit(done <-chan struct{}) {
	delay := 5 * time.Second
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-timer.C:
			delay = 30 * time.Second
			if fields := strings.Fields(readKernelTCP("tcp_rmem")); len(fields) == 3 && fields[2] == "1048576" {
				select {
				case <-done:
					return
				default:
				}
				_ = c.network("repair-rx")
				if fields := strings.Fields(readKernelTCP("tcp_rmem")); len(fields) != 3 || fields[2] != "4194304" {
					delay = 2 * time.Minute
				}
			}
			timer.Reset(delay)
		}
	}
}
