package main

import (
	"testing"
	"time"
)

func TestRecentLoginLifecycle(t *testing.T) {
	s, err := loadLogin(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loginMatches("incorrect") || s.recentMAC != nil {
		t.Fatal("failed attempt populated cache")
	}
	if !s.loginMatches("admin") {
		t.Fatal("cold login")
	}
	if !s.loginMatches("admin") || s.loginMatches("incorrect") {
		t.Fatal("repeat verification")
	}
	if len(s.recentMAC) != 32 {
		t.Fatal("missing verifier")
	}
	s.recentUntil = time.Now().Add(-time.Second)
	if s.loginMatches("incorrect") || s.recentMAC != nil || s.recentKey != [32]byte{} {
		t.Fatal("expired verifier")
	}
}
