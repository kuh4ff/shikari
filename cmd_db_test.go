package main

// Tests for `shikari db` (cmd_db.go). These run the real cmdDB handler
// against temp dirs; they do not need main.go's dispatch switch.
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	_ = r.Close()
	return b.String()
}

func TestCmdDBStatusNotInitialized(t *testing.T) {
	out := captureStdout(t, func() {
		if err := cmdDB([]string{"status", "--dir", t.TempDir()}); err != nil {
			t.Errorf("cmdDB status: %v", err)
		}
	})
	if !strings.Contains(out, "not initialized") || !strings.Contains(out, "sqlite") {
		t.Fatalf("status output wrong:\n%s", out)
	}
}

func TestCmdDBImportAndStatus(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"inventory.json": `{"target":"cmd.test","generated":"2026-11-22T10:00:00Z","endpoints":[
			{"subdomain":"cmd.test","method":"GET","path":"/","url":"https://cmd.test/","params":null,"auth_required":false,"source":"crawl-homepage","first_seen":"phase0","protocol":"rest"}]}`,
		"candidates.json": `[{"id":"C-1","module":"a01_access","title":"t","url":"https://cmd.test/","severity":"Low","confidence":"High","owasp":"A01","cwe":"CWE-639","proof":"p"}]`,
		"findings.json":   `[{"id":"F-1","module":"a01_access","title":"t","url":"https://cmd.test/","severity":"High","confidence":"High","owasp":"A01","cwe":"CWE-639","proof":"p"}]`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dbPath := filepath.Join(t.TempDir(), "shikari.db")
	out := captureStdout(t, func() {
		if err := cmdDB([]string{"import", dir, "--db", dbPath, "--source", "cli"}); err != nil {
			t.Errorf("cmdDB import: %v", err)
		}
	})
	for _, want := range []string{"endpoints=1", "candidates=1", "findings=1", "missing (not an error): auto-summary.json"} {
		if !strings.Contains(out, want) {
			t.Fatalf("import output missing %q:\n%s", want, out)
		}
	}
	out = captureStdout(t, func() {
		if err := cmdDB([]string{"status", "--db", dbPath}); err != nil {
			t.Errorf("cmdDB status: %v", err)
		}
	})
	for _, want := range []string{"findings=1", "candidates=1", "endpoints=1", "cli"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestCmdDBUnknown(t *testing.T) {
	if err := cmdDB([]string{"frobnicate"}); err == nil {
		t.Fatal("expected error for unknown db subcommand")
	}
	// Wave-2 Worker K (audit defect 10): bare group commands print
	// help and exit 0 uniformly (tools/keys/env already did; db,
	// auth, twin, ai now match). Help content is asserted in
	// cmd_help_nested_test.go.
	if err := cmdDB(nil); err != nil {
		t.Fatalf("bare `shikari db` should print help and return nil, got %v", err)
	}
	if err := cmdDB([]string{"import"}); err == nil {
		t.Fatal("expected usage error for `shikari db import` without a dir")
	}
}

// TestCmdDBImportDefaultsToImportDir is the plan/45 regression
// test for the `db import` default-path bug: without --db, the
// store must be created at <dir>/shikari.db — the documented
// default — not in the working directory. The first version wrote
// to ./shikari.db (cwd) and `db status --dir <dir>` still said
// "not initialized" afterwards.
func TestCmdDBImportDefaultsToImportDir(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"inventory.json": `{"target":"imp.test","generated":"2026-11-22T10:00:00Z","endpoints":[
			{"subdomain":"imp.test","method":"GET","path":"/","url":"https://imp.test/","params":null,"auth_required":false,"source":"crawl-homepage","first_seen":"phase0","protocol":"rest"}]}`,
		"candidates.json": `[{"id":"C-1","module":"a01_access","title":"t","url":"https://imp.test/","severity":"Low","confidence":"High","owasp":"A01","cwe":"CWE-639","proof":"p"}]`,
		"findings.json":   `[]`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Run from a DIFFERENT working directory so a cwd-relative
	// store would land somewhere else entirely.
	other := t.TempDir()
	chdir(t, other)
	captureStdout(t, func() {
		if err := cmdDB([]string{"import", dir}); err != nil {
			t.Errorf("cmdDB import: %v", err)
		}
	})
	if _, err := os.Stat(filepath.Join(dir, "shikari.db")); err != nil {
		t.Fatalf("store must be created at <dir>/shikari.db: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "shikari.db")); err == nil {
		t.Fatal("store must NOT be created in the working directory")
	}
	out := captureStdout(t, func() {
		if err := cmdDB([]string{"status", "--dir", dir}); err != nil {
			t.Errorf("cmdDB status: %v", err)
		}
	})
	for _, want := range []string{"endpoints=1", "candidates=1", "findings=0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}
