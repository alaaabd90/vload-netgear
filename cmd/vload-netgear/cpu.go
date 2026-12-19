package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Both Linux counters are exported in USER_HZ. Percentages use whole-device capacity.
type cpuSample struct {
	system, irq, softirq     uint64
	at                       time.Time
	total, idle, ticks, born uint64
	pid                      string
}
type cpuReading struct {
	System  *int `json:"system"`
	IRQ     *int `json:"irq"`
	SoftIRQ *int `json:"softirq"`
	Busy    *int `json:"busy"`
	Core    *int `json:"core"`
}
type cpuMeter struct {
	mu       sync.Mutex
	previous cpuSample
	last     cpuReading
}

func parseCPU(raw string) (uint64, uint64, bool) {
	var sample cpuSample
	return sample.parse(raw)
}
func (s *cpuSample) parse(raw string) (uint64, uint64, bool) {
	line, _, _ := strings.Cut(raw, "\n")
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return 0, 0, false
	}
	var total, idle uint64
	for i, v := range f[1:9] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		switch i {
		case 2:
			s.system = n
		case 5:
			s.irq = n
		case 6:
			s.softirq = n
		}
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return total, idle, total > 0
}
func processTicks(raw string, parent int) (uint64, uint64, bool) {
	end := strings.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, 0, false
	}
	f := strings.Fields(raw[end+1:])
	if len(f) < 20 || f[1] != strconv.Itoa(parent) {
		return 0, 0, false
	}
	u, e := strconv.ParseUint(f[11], 10, 64)
	s, e2 := strconv.ParseUint(f[12], 10, 64)
	b, e3 := strconv.ParseUint(f[19], 10, 64)
	return u + s, b, e == nil && e2 == nil && e3 == nil
}
func (c *coreRuntime) enginePID() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready && c.cmd != nil && c.cmd.Process != nil {
		return c.cmd.Process.Pid
	}
	return 0
}
func (s *cpuSample) readCore(parent int, cached string) {
	if parent <= 0 {
		return
	}
	check := func(dir string) bool {
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil || filepath.Base(exe) != "vload-netgear-core" {
			return false
		}
		raw, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			return false
		}
		ticks, born, ok := processTicks(string(raw), parent)
		if ok {
			s.pid = dir
			s.ticks = ticks
			s.born = born
		}
		return ok
	}
	if cached != "" && check(cached) {
		return
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range dirs {
		if check(dir) {
			return
		}
	}
}
func cpuDelta(old, now cpuSample) cpuReading {
	var result cpuReading
	if old.at.IsZero() || now.at.Sub(old.at) > 15*time.Second || now.total <= old.total || now.idle < old.idle {
		return result
	}
	total := now.total - old.total
	pct := func(n uint64) *int { x := int((min(n, total)*100 + total/2) / total); return &x }
	part := func(a, b uint64) *int {
		if b < a || b-a > total {
			return nil
		}
		return pct(b - a)
	}
	// Process ticks overlap the system-wide categories. Never sum them.
	result.System = part(old.system, now.system)
	result.IRQ = part(old.irq, now.irq)
	result.SoftIRQ = part(old.softirq, now.softirq)
	if idle := now.idle - old.idle; idle <= total {
		result.Busy = pct(total - idle)
	}
	if now.pid != "" && now.pid == old.pid && now.born == old.born && now.ticks >= old.ticks {
		result.Core = pct(now.ticks - old.ticks)
	}
	return result
}
func (m *cpuMeter) sample(parent int) cpuReading {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.previous.at) < time.Second {
		return m.last
	}
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuReading{}
	}
	now := cpuSample{at: time.Now()}
	total, idle, ok := now.parse(string(raw))
	if !ok {
		return cpuReading{}
	}
	now.total, now.idle = total, idle
	now.readCore(parent, m.previous.pid)
	m.last = cpuDelta(m.previous, now)
	m.previous = now
	return m.last
}
