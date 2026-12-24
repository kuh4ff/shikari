package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fix20261221 scope pollution: a fresh session scope must contain
// only the new host, never inherited hosts from the base scope.
func TestFixCopyScopeNoInherit(t *testing.T) {
	base := t.TempDir()
	session := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseScope := "target: hpanel.hostinger.com\nin_scope:\n  - hpanel.hostinger.com\n  - other.example.com\n  - *.muse.ai\noast_url: https://oast.example.test\nrate_limit: 3\n"
	if err := os.WriteFile(filepath.Join(base, "config", "scope.yaml"), []byte(baseScope), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CopyScopeFile(base, session, "muse.ai"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(session, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "hostinger") || strings.Contains(s, "other.example.com") {
		t.Fatalf("inherited hosts leaked into session scope:\n%s", s)
	}
	if !strings.Contains(s, "target: muse.ai") || !strings.Contains(s, "- muse.ai") {
		t.Fatalf("new host missing:\n%s", s)
	}
	if !strings.Contains(s, "- *.muse.ai") {
		t.Fatalf("explicit wildcard for same host should carry:\n%s", s)
	}
	if !strings.Contains(s, "oast_url:") {
		t.Fatalf("non-host settings should carry:\n%s", s)
	}
}
