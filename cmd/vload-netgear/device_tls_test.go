package main

import (
	"bytes"
	"crypto/tls"
	"net"
	"os"
	"testing"
)

func TestDeviceTLS(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	ip := net.ParseIP("192.168.69.1")
	read := func(d string) []byte {
		c, k, e := deviceTLS(d, ip)
		if e != nil {
			t.Fatal(e)
		}
		pair, e := tls.LoadX509KeyPair(c, k)
		if e != nil || pair.Leaf.VerifyHostname(ip.String()) != nil {
			t.Fatal("certificate")
		}
		st, e := os.Stat(k)
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("permissions")
		}
		return pair.Certificate[0]
	}
	first := read(a)
	if !bytes.Equal(first, read(a)) || bytes.Equal(first, read(b)) {
		t.Fatal("persistence or uniqueness")
	}
	_, k, _ := deviceTLS(a, ip)
	if err := os.Remove(k); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceTLS(a, ip); err == nil {
		t.Fatal("overwrote incomplete pair")
	}
}
