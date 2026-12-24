package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadScopeOASTURL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(p, []byte("target: example.test\noast_url: https://oast.example.test/x\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScope(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.OASTURL != "https://oast.example.test/x" {
		t.Fatalf("oast_url must parse, got %q", s.OASTURL)
	}
	if s.Target != "example.test" {
		t.Fatalf("target must parse, got %q", s.Target)
	}
}

func TestResolveOASTURL(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "https://env.example.test/collab")
	u, src := ResolveOASTURL("https://scope.example.test/collab")
	if u != "https://env.example.test/collab" || src != "env" {
		t.Fatalf("env must win: %q (%s)", u, src)
	}
	t.Setenv("SHIKARI_OAST_URL", "")
	u, src = ResolveOASTURL("https://scope.example.test/collab")
	if u != "https://scope.example.test/collab" || src != "scope" {
		t.Fatalf("scope must win when env is empty: %q (%s)", u, src)
	}
	u, src = ResolveOASTURL("")
	if u != "" || src != "unset" {
		t.Fatalf("empty must resolve unset: %q (%s)", u, src)
	}
}

func TestScopeCrawlBases(t *testing.T) {
	s := &Scope{Target: "example.test"}
	if got := s.CrawlBases(); len(got) != 1 || got[0] != "https://example.test" {
		t.Fatalf("empty Bases: want [https://example.test], got %v", got)
	}
	s.Bases = []string{"http://127.0.0.1:3000"}
	if got := s.CrawlBases(); len(got) != 1 || got[0] != "http://127.0.0.1:3000" {
		t.Fatalf("set Bases: want [http://127.0.0.1:3000], got %v", got)
	}
}
