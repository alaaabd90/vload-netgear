package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func copyRSCLabel(src, dest string) error {
	if _, e := os.Stat("/sys/fs/selinux/enforce"); os.IsNotExist(e) {
		return nil
	}
	var buf [512]byte
	n, e := syscall.Getxattr(src, "security.selinux", buf[:])
	if e != nil {
		return e
	}
	return syscall.Setxattr(dest, "security.selinux", buf[:n], 0)
}

func (p rscPaths) syncParent() error {
	dir, e := os.Open(filepath.Dir(p.marker))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
