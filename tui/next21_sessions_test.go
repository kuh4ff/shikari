package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/sessions"
)

// NEXT21 gap 4: after test-a+test-b capture the TUI next step
// is live-test + hunt (sessions auto-use), not "capture
// test-c"; an expired live-test names the exact re-capture.
func TestNext21SessionsPairReadyNextGuidance(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit_per_sec: 5\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o600); err != nil {
		t.Fatal(err)
	}
	st := sessions.NewStore(sessions.DefaultPath(dir))
	for _, role := range []string{"test-a", "test-b"} {
		sess := sessions.Session{Role: role, Target: "127.0.0.1",
			Cookies: []sessions.Cookie{{Name: "session", Value: "lab-" + role, Domain: "127.0.0.1", Path: "/"}}}
		if err := st.Add(sess); err != nil {
			t.Fatal(err)
		}
	}
	s := NewSessionsScreen(dir)
	body := strings.Join(s.bodyLines(), "\n")
	if strings.Contains(body, "next to capture: test-c") {
		t.Fatalf("pair-ready screen still demands test-c:\n%s", body)
	}
	if !strings.Contains(body, "auth test") || !strings.Contains(body, "hunt") {
		t.Fatalf("pair-ready next guidance missing auth test/hunt:\n%s", body)
	}
	s.applyTestDone(sessionTestDoneMsg{Role: "test-b",
		Result: sessions.LiveResult{Role: "test-b", State: sessions.Expired, StatusCode: 401}})
	if !strings.Contains(s.note, "auth capture --role test-b") {
		t.Fatalf("expired TUI note must name exact re-capture: %q", s.note)
	}
}
