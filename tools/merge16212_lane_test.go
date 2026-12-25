package tools

// Merge 0.162.12 lane (25 Dec 2026): jsleak libpcre.so.3 loader
// failure + secretz ~/.config mkdir failure, both from the
// freshverify install-all run. Root fixes in tooldata_flowargv.go
// (provisionJsleakLibpcre) and verify.go (ensureProbeConfigDirs).

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMerge16212JsleakNeedsLibpcre(t *testing.T) {
	loader := "./jsleak: error while loading shared libraries: libpcre.so.3: cannot open shared object file: No such file or directory"
	if !jsleakNeedsLibpcre(loader) {
		t.Fatal("loader failure not detected")
	}
	if jsleakNeedsLibpcre("Usage of ./jsleak:\n  -json string") {
		t.Fatal("healthy usage screen misdetected as loader failure")
	}
	if jsleakNeedsLibpcre("") {
		t.Fatal("empty output misdetected")
	}
}

func TestMerge16212WrapJsleakWithLibDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh launcher is unix-only")
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "jsleak")
	fake := "#!/bin/sh\necho \"LD=$LD_LIBRARY_PATH args=$*\"\n"
	if err := os.WriteFile(dest, []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	libDir := filepath.Join(dir, "apt-root", "lib", "x86_64-linux-gnu")
	if err := wrapJsleakWithLibDir(dest, libDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest + ".real"); err != nil {
		t.Fatalf("real binary not moved aside: %v", err)
	}
	out, err := exec.Command(dest, "-json", "x.json").CombinedOutput()
	if err != nil {
		t.Fatalf("launcher failed: %v (%s)", err, out)
	}
	if !strings.Contains(string(out), "LD="+libDir) ||
		!strings.Contains(string(out), "args=-json x.json") {
		t.Fatalf("launcher env/args wrong: %s", out)
	}
	// Idempotent: second wrap leaves launcher + .real untouched.
	if err := wrapJsleakWithLibDir(dest, libDir); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(dest).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "LD="+libDir) {
		t.Fatalf("launcher broken after re-wrap: %v (%s)", err, out)
	}
}

func TestMerge16212EnsureProbeConfigDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	ensureProbeConfigDirs()
	st, err := os.Stat(filepath.Join(home, ".config"))
	if err != nil || !st.IsDir() {
		t.Fatalf("~/.config not created under fresh HOME: %v", err)
	}
}
