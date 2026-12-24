package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// writeTestScope writes a minimal scope.yaml allowing host and
// returns its path (for --scope). The R6 CLI tests must not
// depend on the repo's config/scope.yaml contents.
func writeTestScope(t *testing.T, host string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	body := "target: " + host + "\nin_scope:\n  - " + host + "\nrate_limit: 5\nallowed:\n  - GET\n  - POST\n  - HEAD\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBrowseDepth(t *testing.T) {
	if d, err := browseDepth("2"); err != nil || d != 2 {
		t.Fatalf("depth 2 -> %d, %v", d, err)
	}
	if d, err := browseDepth("0"); err != nil || d != 0 {
		t.Fatalf("depth 0 -> %d, %v", d, err)
	}
	if _, err := browseDepth("abc"); err == nil {
		t.Fatal("non-integer depth should fail")
	}
	if _, err := browseDepth("-1"); err == nil {
		t.Fatal("negative depth should fail")
	}
	if d, err := browseDepth("99"); err != nil || d != 5 {
		t.Fatalf("depth 99 -> %d, %v (want cap 5)", d, err)
	}
}

func TestBrowseBases(t *testing.T) {
	s := &core.Scope{Target: "example.test", InScope: []string{"example.test"}}
	bases, err := browseBases("https://example.test/, https://example.test/app", s)
	if err != nil {
		t.Fatal(err)
	}
	if len(bases) != 2 {
		t.Fatalf("bases = %v", bases)
	}
	// Default: the scope's crawl bases.
	bases, err = browseBases("", s)
	if err != nil {
		t.Fatal(err)
	}
	if len(bases) != 1 || bases[0] != "https://example.test" {
		t.Fatalf("default bases = %v", bases)
	}
	// Out-of-scope base: refused upfront.
	if _, err := browseBases("https://evil.test/", s); err == nil {
		t.Fatal("out-of-scope base should be refused")
	} else if !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("error should say out of scope, got: %v", err)
	}
	// Not an http(s) URL: refused.
	if _, err := browseBases("ftp://example.test/", s); err == nil {
		t.Fatal("non-http(s) base should be refused")
	}
	if _, err := browseBases("not a url", s); err == nil {
		t.Fatal("unparseable base should be refused")
	}
	// No bases at all: refused.
	empty := &core.Scope{Target: ""}
	if _, err := browseBases("", empty); err == nil {
		t.Fatal("empty bases should be refused")
	}
}

// TestCmdBrowseNoChrome: with no Chrome binary the command fails
// with an error naming the missing binary — never a silent
// fallback to static crawling. The --chrome path does not
// exist, so no browser is launched and no run dir is written.
func TestCmdBrowseNoChrome(t *testing.T) {
	scopePath := writeTestScope(t, "example.test")
	out := filepath.Join(t.TempDir(), "run")
	err := cmdBrowse([]string{
		"--scope", scopePath,
		"--base", "https://example.test/",
		"--out", out,
		"--chrome", filepath.Join(t.TempDir(), "no-such-chrome"),
	})
	if err == nil {
		t.Fatal("expected an error with no Chrome binary")
	}
	if !strings.Contains(err.Error(), "no Chrome binary found") {
		t.Fatalf("error should name the missing Chrome binary, got: %v", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("no run dir should be written when Chrome is missing (out = %s)", out)
	}
}

// TestCmdBrowseOutOfScopeBase: an out-of-scope --base is refused
// before any Chrome lookup happens (fail-closed, upfront).
func TestCmdBrowseOutOfScopeBase(t *testing.T) {
	scopePath := writeTestScope(t, "example.test")
	err := cmdBrowse([]string{
		"--scope", scopePath,
		"--base", "https://evil.test/",
		"--out", filepath.Join(t.TempDir(), "run"),
		"--chrome", filepath.Join(t.TempDir(), "no-such-chrome"),
	})
	if err == nil {
		t.Fatal("expected an error for an out-of-scope base")
	}
	if !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("error should say out of scope, got: %v", err)
	}
}
