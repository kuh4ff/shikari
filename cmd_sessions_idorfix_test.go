package main

// Regression tests for the 2026-12-17 IDOR cookie audit
// (P0-3 cmdIdor target/peer filtering; synthetic values only).

import (
	"testing"

	"shikari/core/sessions"
)

func TestDistinctPeerIndices(t *testing.T) {
	structured := []sessions.Session{
		{Role: "test-a", Cookies: []sessions.Cookie{{Name: "session", Value: "a-login"}}},
		{Role: "test-b", Cookies: []sessions.Cookie{{Name: "session", Value: "a-login"}, {Name: "_ga", Value: "x"}}}, // same account as a
		{Role: "test-c", Cookies: []sessions.Cookie{{Name: "session", Value: "c-login"}}},
		{Role: "test-admin", Cookies: []sessions.Cookie{{Name: "session", Value: "admin-login"}}},
	}
	idx := distinctPeerIndices(structured)
	if len(idx) != 2 || structured[idx[0]].Role != "test-a" || structured[idx[1]].Role != "test-c" {
		t.Fatalf("peer pool = %v, want test-a+test-c only", idx)
	}
}

func TestForTargetExcludesOtherTargets(t *testing.T) {
	// Audit case 28 shape: sessions for two targets, only the
	// scope target's pair is usable.
	list := []sessions.Session{
		{Role: "test-a", Target: "one.example", Cookies: []sessions.Cookie{{Name: "session", Value: "1a"}}},
		{Role: "test-b", Target: "one.example", Cookies: []sessions.Cookie{{Name: "session", Value: "1b"}}},
		{Role: "test-a", Target: "two.example", Cookies: []sessions.Cookie{{Name: "session", Value: "2a"}}},
		{Role: "test-b", Target: "two.example", Cookies: []sessions.Cookie{{Name: "session", Value: "2b"}}},
	}
	got := sessions.ForTarget(list, "one.example")
	if len(got) != 2 {
		t.Fatalf("ForTarget returned %d sessions, want 2", len(got))
	}
	for _, s := range got {
		if s.Target != "one.example" {
			t.Fatalf("other target leaked into replay pool: %+v", s)
		}
	}
}
