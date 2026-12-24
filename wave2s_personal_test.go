package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wave-2 Worker S: init must not default to a personal target or
// write a personal h1_user into a fresh user's scope.yaml.
func TestWave2SInitRequiresTarget(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	defer os.Chdir(old)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := cmdInit(nil); err == nil || !strings.Contains(err.Error(), "--target") {
		t.Fatalf("cmdInit without --target must error guiding --target, got %v", err)
	}
	if err := cmdInit([]string{"--target", "example.com"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "kuashal") {
		t.Fatalf("fresh scope.yaml must not contain a personal handle:\n%s", data)
	}
}

// install-path must derive the Windows dir from the running
// binary's location, not a hardcoded personal path.
func TestWave2SWindowsInstallDirDerived(t *testing.T) {
	got := windowsInstallDirFor(`C:\Users\alice\shikari\dist\shikari.exe`)
	if got != `C:\Users\alice\shikari\dist` {
		t.Fatalf("windowsInstallDirFor = %q, want exe dir", got)
	}
}
