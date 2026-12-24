// TUI completeness fixes (3 Dec 2026, F1/F2/F9) — prove-fail tests.
// Written BEFORE the fix and run on unpatched code first: each of
// these must FAIL on old code and PASS after the fix. Pure ASCII.
package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

func mkBaseWithKeys(t *testing.T) (base, sessionDir string) {
	t.Helper()
	base = t.TempDir()
	sessionDir = filepath.Join(base, "sessions", "20261203-test-www.example.com")
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sessionDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Base store exists (even empty content is enough: Stat must find it).
	if err := os.WriteFile(filepath.Join(base, "config", "keys.yaml"), []byte("entries: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return base, sessionDir
}

// F1: the live model must resolve the keys store to the BASE store
// when the session dir has no keys.yaml (the 3 Dec 2026 root cause:
// post-chdir the TUI read <sessionDir>/config/keys.yaml, which was
// never copied, and showed keys 0/15 although the base holds 4).
func TestKeysStorePathPrefersBaseStore(t *testing.T) {
	base, sessionDir := mkBaseWithKeys(t)
	m := NewLiveModelVerbose(sessionDir, nil, false)
	got := m.keysStorePath()
	want := keys.DefaultPath(base)
	if got != want {
		t.Fatalf("keysStorePath() = %q, want base store %q", got, want)
	}
}

// F1 fallback: when the base has NO store but the session dir does
// (keys added in an earlier TUI session dir), the session store wins.
func TestKeysStorePathSessionFallback(t *testing.T) {
	base := t.TempDir()
	sessionDir := filepath.Join(base, "sessions", "20261203-test-www.example.com")
	if err := os.MkdirAll(filepath.Join(sessionDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "config", "keys.yaml"), []byte("entries: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModelVerbose(sessionDir, nil, false)
	got := m.keysStorePath()
	want := keys.DefaultPath(sessionDir)
	if got != want {
		t.Fatalf("keysStorePath() = %q, want session store %q", got, want)
	}
}

// F2: the live footer must advertise the Keys screen.
func TestFooterLineHasKeysHint(t *testing.T) {
	m := NewLiveModelVerbose(t.TempDir(), nil, false)
	if !strings.Contains(m.footerLine(), "[k] keys") {
		t.Fatalf("footerLine() = %q, want it to contain [k] keys", m.footerLine())
	}
}

// F9: with an empty store (0 ok) the live model must post a
// one-time "no keys - degraded" warning toast, naming the store.
func TestNoKeysToastPostedOnEmptyStore(t *testing.T) {
	dir := t.TempDir()
	m := NewLiveModelVerbose(dir, nil, false)
	_ = m.maybePostInvalidKeyToasts()
	if m.toasts.Len() == 0 {
		t.Fatalf("expected a no-keys warning toast with an empty store, got none")
	}
	found := false
	visible, _ := m.toasts.Visible()
	for _, toast := range visible {
		if strings.Contains(toast.Message, "No API keys found") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a toast containing 'No API keys found', got %d toast(s)", m.toasts.Len())
	}
}

// F11: help must list the commands that stay CLI-only, plus the
// new TUI commands (:ai, :tools, :sessions, :oast).
func TestHelpLinesListCLIOnly(t *testing.T) {
	joined := strings.Join(helpLines(), "\n")
	if !strings.Contains(joined, "CLI-only") {
		t.Fatalf("helpLines() does not mention CLI-only commands:\n%s", joined)
	}
	for _, cmd := range []string{":ai", ":tools", ":sessions", ":oast"} {
		if !strings.Contains(joined, cmd) {
			t.Fatalf("helpLines() does not mention %s:\n%s", cmd, joined)
		}
	}
}
