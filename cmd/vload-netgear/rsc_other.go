//go:build !linux

package main

func copyRSCLabel(src, dest string) error { return nil }

func (p rscPaths) syncParent() error { return nil }
