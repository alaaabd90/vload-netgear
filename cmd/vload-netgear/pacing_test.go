package main

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestPacing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "off")
	if pacingEnabled(path) {
		t.Fatal("default")
	}
	for _, x := range []struct {
		method, op string
		status     int
		on         bool
	}{
		{"GET", "off", 405, false}, {"POST", "bad", 400, false}, {"POST", "off", 200, false}, {"POST", "off", 200, false}, {"POST", "on", 200, true}, {"POST", "on", 200, true}, {"POST", "off", 200, false},
	} {
		w := httptest.NewRecorder()
		pacingHandler(path)(w, httptest.NewRequest(x.method, "/api/cpu-pacing?"+x.op, nil))
		if w.Code != x.status || pacingEnabled(path) != x.on {
			t.Fatal(x, w.Code)
		}
	}
}
