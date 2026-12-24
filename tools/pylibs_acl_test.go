package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepairPylibsACLHealsTree: a pylibs tree with tight
// permissions is normalised and a package file is readable
// afterwards (Unix path; on Windows the same call runs the
// icacls grant + read verification against a temp tree).
func TestRepairPylibsACLHealsTree(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	pkg := filepath.Join(bundled, "pylibs", "shodan")
	if err := os.MkdirAll(pkg, 0o700); err != nil {
		t.Fatal(err)
	}
	init := filepath.Join(pkg, "__init__.py")
	if err := os.WriteFile(init, []byte("# shodan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	detail, err := RepairPylibsACL()
	if err != nil {
		t.Fatalf("RepairPylibsACL: %v", err)
	}
	if !strings.Contains(detail, "pylibs") {
		t.Fatalf("detail %q does not name pylibs", detail)
	}
	f, err := os.Open(init)
	if err != nil {
		t.Fatalf("package file still unreadable after repair: %v", err)
	}
	_ = f.Close()
}

// TestRepairPylibsACLNoTree: no pylibs dir is a named
// no-op, never an error and never an icacls on a parent.
func TestRepairPylibsACLNoTree(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	detail, err := RepairPylibsACL()
	if err != nil {
		t.Fatalf("RepairPylibsACL(no tree): %v", err)
	}
	if !strings.Contains(detail, "nothing to repair") {
		t.Fatalf("detail %q, want named no-op", detail)
	}
}

// TestPipLauncherDisablesBytecode: both launcher shapes
// carry PYTHONDONTWRITEBYTECODE so a read-only pylibs tree
// cannot die on __pycache__ writes.
func TestPipLauncherDisablesBytecode(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	if err := os.MkdirAll(filepath.Join(bundled, "pylibs", "uro"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest, err := writePipLauncher(&Tool{Name: "uro", Binary: "uro", Package: "uro"}, "uro")
	if err != nil {
		t.Fatalf("writePipLauncher: %v", err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "PYTHONDONTWRITEBYTECODE") {
		t.Fatalf("launcher %s missing PYTHONDONTWRITEBYTECODE:\n%s", dest, data)
	}
}
