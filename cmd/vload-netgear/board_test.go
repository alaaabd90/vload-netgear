package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestBoardCatalog(t *testing.T) {
	if len(boardCatalog) != 40 {
		t.Fatal("catalog size")
	}
	for key, id := range boardCatalog {
		v := strings.Split(key, ":")
		got := readBoard(func(p string) ([]byte, error) {
			if strings.HasPrefix(p, "/sys/") {
				return nil, os.ErrNotExist
			}
			if strings.HasSuffix(p, "board-id") {
				return hex.DecodeString(v[0])
			}
			return hex.DecodeString(v[1])
		})
		if !strings.Contains(got, fmt.Sprintf("#%d ", id)) {
			t.Fatal(got)
		}
	}
	for _, err := range []error{nil, os.ErrPermission, os.ErrNotExist} {
		s := readBoard(func(string) ([]byte, error) { return []byte("private"), err })
		if strings.ContainsAny(s, "#") || strings.Contains(s, "private") {
			t.Fatal(s)
		}
	}
}
