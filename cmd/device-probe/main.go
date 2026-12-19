// device-probe collects non-secret host capabilities. It makes no changes.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func main() {
	info := map[string]any{"go_os": runtime.GOOS, "go_arch": runtime.GOARCH, "cpu_count": runtime.NumCPU(), "note": "Presence checks do not prove TUN, firewall or splice runtime support."}
	if b, e := os.ReadFile("/proc/sys/kernel/osrelease"); e == nil {
		info["kernel"] = strings.TrimSpace(string(b))
	}
	if b, e := os.ReadFile("/proc/meminfo"); e == nil {
		var mem []string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "MemTotal:") || strings.HasPrefix(line, "MemAvailable:") {
				mem = append(mem, line)
			}
		}
		info["memory"] = mem
	}
	if b, e := os.ReadFile("/proc/cpuinfo"); e == nil {
		var cpu []string
		for _, line := range strings.Split(string(b), "\n") {
			for _, key := range []string{"model name", "CPU architecture", "Features", "Hardware"} {
				if strings.HasPrefix(line, key) {
					cpu = append(cpu, line)
				}
			}
		}
		info["cpu"] = cpu
	}
	paths := map[string]bool{}
	for _, p := range []string{"/dev/net/tun", "/data", "/run/systemd/system", "/sys/fs/selinux/enforce", "/proc/config.gz"} {
		_, e := os.Stat(p)
		paths[p] = e == nil
	}
	info["paths"] = paths
	commands := map[string]bool{}
	for _, c := range []string{"ip", "iptables", "nft", "systemctl", "df"} {
		_, e := exec.LookPath(c)
		commands[c] = e == nil
	}
	info["commands"] = commands
	if b, e := os.ReadFile("/sys/fs/selinux/enforce"); e == nil {
		info["selinux_enforce"] = strings.TrimSpace(string(b))
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	fmt.Println(string(b))
}
