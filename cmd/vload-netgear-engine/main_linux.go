// The engine supervises the native core and Android-style external plugins as
// one failure domain. No child is allowed to outlive its spawning thread.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"vload-netgear/internal/pluginplan"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 4 || (os.Args[1] != "check" && os.Args[1] != "run") || os.Args[2] != "-c" {
		return errors.New("usage: vload-netgear-engine check|run -c CONFIG")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	bin := filepath.Dir(executable)
	input, err := os.ReadFile(os.Args[3])
	if err != nil {
		return errors.New("cannot read configuration")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var reservations []net.Listener
	defer func() {
		for _, l := range reservations {
			l.Close()
		}
	}()
	config, plugins, err := pluginplan.Translate(input, func() (int, error) {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return 0, e
		}
		reservations = append(reservations, l)
		return l.Addr().(*net.TCPAddr).Port, nil
	})
	if err != nil {
		return err
	}
	for _, p := range plugins {
		info, e := os.Stat(filepath.Join(bin, "vload-"+p.Kind))
		if e != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
			return errors.New("required protocol runtime is unavailable")
		}
	}
	dir, err := os.MkdirTemp(filepath.Dir(os.Args[3]), ".engine-")
	if err != nil {
		return errors.New("cannot prepare private runtime directory")
	}
	defer os.RemoveAll(dir)
	config, settings, err := pluginplan.ApplySettings(config, filepath.Join(filepath.Dir(os.Args[3]), "fakeip-cache.db"))
	if err != nil {
		return err
	}
	corePath := filepath.Join(dir, "core.json")
	if os.WriteFile(corePath, config, 0600) != nil {
		return errors.New("cannot prepare core configuration")
	}
	checkCtx, stop := context.WithTimeout(ctx, 8*time.Second)
	err = exec.CommandContext(checkCtx, filepath.Join(bin, "vload-netgear-core"), "check", "-c", corePath).Run()
	stop()
	if err != nil {
		return errors.New("native core rejected translated configuration")
	}
	if os.Args[1] == "check" {
		return nil
	}
	exits := make(chan error, len(plugins)+1)
	var waits []<-chan struct{}
	defer func() {
		cancel()
		for _, done := range waits {
			<-done
		}
	}()
	launch := func(name string, args []string, env []string) {
		done := make(chan struct{})
		waits = append(waits, done)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			defer close(done)
			cmd := exec.CommandContext(ctx, filepath.Join(bin, name), args...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
			cmd.Env = append(os.Environ(), env...)
			// Child logs may contain credentials. The manager reports sanitized status.
			exits <- cmd.Run()
		}()
	}
	for i, p := range plugins {
		path := filepath.Join(dir, strconv.Itoa(i)+".json")
		if os.WriteFile(path, p.Config, 0600) != nil {
			return errors.New("cannot prepare plugin configuration")
		}
		reservations[i].Close()
		if p.Kind == "mieru" {
			launch("vload-mieru", []string{"run"}, []string{"MIERU_CONFIG_JSON_FILE=" + path})
		} else {
			launch("vload-trojan-go", []string{"-config", path}, nil)
		}
		deadline := time.Now().Add(4 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil
			case <-exits:
				return errors.New("protocol runtime exited before readiness")
			default:
			}
			conn, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port)), 100*time.Millisecond)
			if e == nil {
				conn.Close()
				ready = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !ready {
			return errors.New("protocol listener did not become ready")
		}
	}
	coreEnv := []string{"VLOAD_PREFER_BBR=1"}
	if settings != nil && !settings.PreferBBR {
		coreEnv[0] = "VLOAD_PREFER_BBR=0"
	}
	launch("vload-netgear-core", []string{"run", "-c", corePath}, coreEnv)
	select {
	case <-ctx.Done():
		return nil
	case <-exits:
		return errors.New("a protocol runtime stopped; stopping the whole connection")
	}
}
