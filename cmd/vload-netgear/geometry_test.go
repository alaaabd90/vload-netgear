package main

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestBoardGeometry(t *testing.T) {
	f := fstest.MapFS{}
	put := func(k, s string) { f[k] = &fstest.MapFile{Data: []byte(s)} }
	root := "proc/device-tree/"
	put(root+"#address-cells", "\x00\x00\x00\x01")
	put(root+"#size-cells", "\x00\x00\x00\x01")
	put(root+"memory/reg", "\x80\x00\x00\x00\x20\x00\x00\x00")
	put("proc/meminfo", "MemTotal:  409600 kB\n")
	put("sys/class/mtd/mtd0/writesize", "4096\n")
	put("sys/class/mtd/mtd0/name", "private\ninvalid")
	put("sys/class/ubi/ubi0_0/reserved_ebs", "884")
	put("sys/class/ubi/ubi0/mtd_num", "2")
	s := geometry(f)
	for _, k := range []string{"0x80000000, 536870912", "409600 KiB", "write=4096", "reserved_blocks=884", "mtd=2"} {
		if !strings.Contains(s, k) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "private") {
		t.Fatal(s)
	}
	for _, bad := range []string{"x", strings.Repeat("\x00", 8)} {
		put(root+"memory/reg", bad)
		if !strings.Contains(geometry(f), "RAM banks unavailable") {
			t.Fatal("invalid bank")
		}
	}
}
