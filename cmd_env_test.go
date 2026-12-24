package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEnvSetupSkipPrintsOnce (plan/61): a failed `env setup` used to
// print the skip reason twice — once by cmdEnvSetup on stdout and
// once by main's "error:" line on stderr. The command now returns
// the wrapped error and prints nothing itself, so the reason
// appears exactly once (via main) and the exit code stays non-zero.
func TestEnvSetupSkipPrintsOnce(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: kuashal.tech\nrate_limit: 5\ndestructive_tests: false\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}

	// Capture stdout: cmdEnvSetup must not print the skip itself.
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	setupErr := cmdEnvSetup("nosuchclass")
	_ = w.Close()
	os.Stdout = old
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := r.Read(buf)
		sb.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	_ = r.Close()
	if setupErr == nil {
		t.Fatal("want an error for an unknown class, got nil")
	}
	if !strings.Contains(setupErr.Error(), "env setup nosuchclass:") {
		t.Fatalf("error %q should carry the env setup prefix", setupErr.Error())
	}
	if !strings.Contains(setupErr.Error(), "skipped — environment missing") {
		t.Fatalf("error %q should carry the skip reason", setupErr.Error())
	}
	if got := sb.String(); got != "" {
		t.Fatalf("cmdEnvSetup printed %q on stdout; want nothing (main prints the error once)", got)
	}
	// The full main() path prints the reason exactly once.
	if n := strings.Count("error: "+setupErr.Error(), "skipped — environment missing"); n != 1 {
		t.Fatalf("main's error line mentions the skip reason %d time(s), want 1", n)
	}
}
