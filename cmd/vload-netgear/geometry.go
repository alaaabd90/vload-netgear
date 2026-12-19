package main

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
)

var hardwareNode = regexp.MustCompile("^(memory(@[0-9a-fA-F]+)?|mtd[0-9]+|ubi[0-9]+(_[0-9]+)?)$")
var partitionLabel = regexp.MustCompile("^[a-zA-Z0-9_.:-]{1,48}$")

func geometry(f fs.FS) string {
	var lines []string
	add := func(s string, v ...any) { lines = append(lines, fmt.Sprintf(s, v...)) }
	field := func(p string) string {
		b, e := fs.ReadFile(f, p)
		if e != nil {
			return "?"
		}
		s := strings.TrimSpace(string(b))
		if strings.HasSuffix(p, "/name") && partitionLabel.MatchString(s) {
			return s
		}
		n, e := strconv.ParseUint(s, 10, 64)
		if e != nil {
			return "?"
		}
		return strconv.FormatUint(n, 10)
	}
	cell := func(p string) int {
		b, e := fs.ReadFile(f, p)
		if e != nil || len(b) != 4 {
			return 0
		}
		n := binary.BigEndian.Uint32(b)
		if n != 1 && n != 2 {
			return 0
		}
		return int(n) * 4
	}
	value := func(b []byte) uint64 {
		if len(b) == 4 {
			return uint64(binary.BigEndian.Uint32(b))
		}
		return binary.BigEndian.Uint64(b)
	}
	for _, root := range []string{"proc/device-tree/", "sys/firmware/devicetree/base/"} {
		a, z := cell(root+"#address-cells"), cell(root+"#size-cells")
		if a == 0 || z == 0 {
			continue
		}
		nodes, _ := fs.ReadDir(f, strings.TrimSuffix(root, "/"))
		for _, n := range nodes {
			k := n.Name()
			if !strings.HasPrefix(k, "memory") || !hardwareNode.MatchString(k) {
				continue
			}
			b, e := fs.ReadFile(f, root+k+"/reg")
			if e != nil || len(b)%(a+z) != 0 {
				continue
			}
			for len(b) > 0 {
				base, size := value(b[:a]), value(b[a:a+z])
				b = b[a+z:]
				if size > 0 && base+size > base {
					add("RAM bank 0x%x, %d bytes", base, size)
				}
			}
		}
		if len(lines) > 0 {
			break
		}
	}
	if len(lines) == 0 {
		add("RAM banks unavailable")
	}
	if b, e := fs.ReadFile(f, "proc/meminfo"); e == nil {
		var kb uint64
		if _, e := fmt.Sscanf(string(b), "MemTotal: %d", &kb); e == nil {
			add("Linux usable RAM %d KiB", kb)
		}
	}
	for _, group := range []string{"mtd", "ubi"} {
		root := "sys/class/" + group + "/"
		nodes, _ := fs.ReadDir(f, strings.TrimSuffix(root, "/"))
		for _, parent := range nodes {
			if group == "ubi" && hardwareNode.MatchString(parent.Name()) && strings.HasPrefix(parent.Name(), "ubi") && !strings.Contains(parent.Name(), "_") {
				sub, _ := fs.ReadDir(f, root+parent.Name())
				for _, vol := range sub {
					name := vol.Name()
					if !strings.HasPrefix(name, parent.Name()+"_") || !hardwareNode.MatchString(name) {
						continue
					}
					if _, err := fs.Stat(f, root+name); err == nil {
						continue
					}
					dir := root + parent.Name() + "/" + name + "/"
					add("%s %s reserved_blocks=%s usable_block=%s", name, field(dir+"name"), field(dir+"reserved_ebs"), field(dir+"usable_eb_size"))
				}
			}
		}
		count := 0
		for _, n := range nodes {
			k := n.Name()
			if !strings.HasPrefix(k, group) || !hardwareNode.MatchString(k) {
				continue
			}
			count++
			get := func(s string) string { return field(root + k + "/" + s) }
			if group == "mtd" {
				add("%s %s offset=%s size=%s erase=%s write=%s", k, get("name"), get("offset"), get("size"), get("erasesize"), get("writesize"))
			} else if strings.Contains(k, "_") {
				add("%s %s reserved_blocks=%s usable_block=%s", k, get("name"), get("reserved_ebs"), get("usable_eb_size"))
			} else {
				add("%s mtd=%s block=%s total_blocks=%s", k, get("mtd_num"), get("eraseblock_size"), get("total_eraseblocks"))
			}
		}
		if count == 0 {
			add("%s unavailable", group)
		}
	}
	return strings.Join(lines, "\n")
}
