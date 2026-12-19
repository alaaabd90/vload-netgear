package main

import (
	"testing"
	"time"
)

func TestCPUCounterSampling(t *testing.T) {
	total, idle, ok := parseCPU("cpu  10 5 15 50 5 10 4 1 11 22\ncpu0 123")
	if !ok || total != 100 || idle != 55 {
		t.Fatal(total, idle)
	}
	ticks, born, ok := processTicks("45 (example) name) S 32 0 0 0 0 0 0 0 0 0 12 4 0 0 0 0 0 0 300", 32)
	if !ok || ticks != 16 || born != 300 {
		t.Fatal(ticks, born)
	}
	a := cpuSample{at: time.Now(), total: 100, idle: 55, ticks: 16, born: 300, pid: "45"}
	b := cpuSample{at: a.at.Add(3 * time.Second), total: 400, idle: 85, ticks: 226, born: 300, pid: "45"}
	v := cpuDelta(a, b)
	if *v.Busy != 90 || *v.Core != 70 {
		t.Fatal(v)
	}
	b.born++
	if cpuDelta(a, b).Core != nil || cpuDelta(b, a).Busy != nil || cpuDelta(cpuSample{}, a).Busy != nil {
		t.Fatal("counter reset")
	}
	b.at = b.at.Add(time.Minute)
	if cpuDelta(a, b).Busy != nil {
		t.Fatal("stale")
	}
	if _, _, ok := parseCPU("cpu ?"); ok {
		t.Fatal("short")
	}
}
func TestKernelCPUComponents(t *testing.T) {
	a := cpuSample{at: time.Now()}
	b := cpuSample{at: a.at.Add(time.Second)}
	a.total, a.idle, _ = a.parse("cpu 10 0 20 30 0 2 5 0")
	b.total, b.idle, _ = b.parse("cpu 50 0 42 40 0 5 30 0")
	r := cpuDelta(a, b)
	if *r.System != 22 || *r.IRQ != 3 || *r.SoftIRQ != 25 || *r.Busy != 90 {
		t.Fatal(r)
	}
	b.softirq = 0
	if cpuDelta(a, b).SoftIRQ != nil {
		t.Fatal("counter reset")
	}
}
