package tui

// Sessions screen helper tests (3 Dec 2026). Pure functions,
// no terminal needed. No real cookie values.
import (
	"strings"
	"testing"

	"shikari/core/sessions"
)

func TestNextFreeRole(t *testing.T) {
	if got := NextFreeRole(nil); got != "test-a" {
		t.Fatalf("empty store must offer test-a, got %q", got)
	}
	if got := NextFreeRole([]sessions.Session{{Role: "test-a"}}); got != "test-b" {
		t.Fatalf("after test-a must offer test-b, got %q", got)
	}
	// Wave4-C guided order: a -> b -> c -> admin.
	if got := NextFreeRole([]sessions.Session{{Role: "test-a"}, {Role: "test-b"}}); got != "test-c" {
		t.Fatalf("after test-a/test-b must offer test-c, got %q", got)
	}
	if got := NextFreeRole([]sessions.Session{{Role: "test-a"}, {Role: "test-b"}, {Role: "test-c"}}); got != "test-admin" {
		t.Fatalf("after test-c must offer test-admin, got %q", got)
	}
	if got := NextFreeRole([]sessions.Session{{Role: "test-b"}}); got != "test-a" {
		t.Fatalf("a gap at test-a must be offered first, got %q", got)
	}
}

func TestSessionsSummaryLines(t *testing.T) {
	lines := SessionsSummaryLines(nil)
	if len(lines) != 1 || !strings.Contains(lines[0], "none stored") {
		t.Fatalf("empty store must say so: %v", lines)
	}
	lines = SessionsSummaryLines([]sessions.Session{
		{Role: "test-a", Cookies: []sessions.Cookie{{Name: "audit-s", Value: "audit-dummy-v"}}, IdentifiedAuthCookie: "audit-s", AuthConfidence: "confirmed-auth", ProfileHost: "example.com"},
		{Role: "test-b", Cookies: []sessions.Cookie{{Name: "audit-t", Value: "audit-dummy-w"}}},
	})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "test-a") || !strings.Contains(joined, "auth cookie audit-s (confirmed-auth)") {
		t.Fatalf("summary must name test-a's identified cookie: %v", lines)
	}
	if !strings.Contains(joined, "test-b") || !strings.Contains(joined, "unidentified") {
		t.Fatalf("summary must flag test-b unidentified: %v", lines)
	}
	if !strings.Contains(joined, "pair (if both live): A=test-a, B=test-b") {
		t.Fatalf("summary must show the pair: %v", lines)
	}
	if strings.Contains(joined, "audit-dummy-v") || strings.Contains(joined, "audit-dummy-w") {
		t.Fatal("summary must never print cookie values")
	}
	lines = SessionsSummaryLines([]sessions.Session{{Role: "test-a", Cookies: []sessions.Cookie{{Name: "s", Value: "v"}}}})
	if !strings.Contains(strings.Join(lines, "\n"), "one-account mode") {
		t.Fatalf("one session must say one-account mode: %v", lines)
	}
}
