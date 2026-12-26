package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func doctorCheckByName(checks []doctorCheck, name string) *doctorCheck {
	for i := range checks {
		if checks[i].Name == name {
			return &checks[i]
		}
	}
	return nil
}

// Fresh empty home on a healthy volume: doctor guides
// (WARN + exact fix), never FAILs a brand-new user, never
// prints a key value. Disk free is injected (NEXT12): the
// ambient volume (512MB tmpfs in CI) is not the subject.
func TestWave2QDoctorFreshHome(t *testing.T) {
	home := t.TempDir()
	checks := doctorChecksWithDiskFree(home, "test", false, nil, func(string) (uint64, error) {
		return 10 * 1024 * 1024 * 1024, nil
	})
	for _, want := range []string{"version", "home", "scope", "keys", "tools", "wsl", "ai", "disk", "path"} {
		if doctorCheckByName(checks, want) == nil {
			t.Errorf("doctor missing %q check", want)
		}
	}
	if n := doctorFailures(checks); n != 0 {
		t.Errorf("fresh home doctor failures = %d, want 0 (warnings guide instead):\n%s", n, renderDoctor(checks))
	}
	scope := doctorCheckByName(checks, "scope")
	if scope.Status != "WARN" || !strings.Contains(scope.Fix, "init --target") {
		t.Errorf("scope check = %+v, want WARN with init fix", scope)
	}
	out := renderDoctor(checks)
	if !strings.Contains(out, "doctor:") {
		t.Errorf("render missing summary:\n%s", out)
	}
}

func TestWave2QDoctorCorruptConfigFails(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	// rate above the 5/sec cap: LoadScope parses, Validate fails.
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"),
		[]byte("target: example.com\nin_scope:\n  - example.com\nrate_limit: 99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	checks := doctorChecks(home, "test", false)
	scope := doctorCheckByName(checks, "scope")
	if scope == nil || scope.Status != "FAIL" {
		t.Fatalf("corrupt scope check = %+v, want FAIL", scope)
	}
	if doctorFailures(checks) == 0 {
		t.Fatal("doctor must report failures for a corrupt scope")
	}
}

func TestWave2QDoctorKeysCountOnly(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "sk-wave2q-fake-secret-value-1234"
	keysYAML := "version: 1\nkeys:\n  shodan:\n    value: " + secret + "\n"
	if err := os.WriteFile(filepath.Join(home, "config", "keys.yaml"), []byte(keysYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := doctorChecks(home, "test", false)
	out := renderDoctor(checks)
	if strings.Contains(out, secret) || strings.Contains(out, "1234") {
		t.Fatalf("doctor leaked a key value:\n%s", out)
	}
	k := doctorCheckByName(checks, "keys")
	if k == nil || !strings.Contains(k.Detail, "1") {
		t.Fatalf("keys check = %+v, want count 1", k)
	}
}

// NEXT12: disk classifier boundaries are deterministic; the
// 159MiB suite-flake volume FAILs by design, not by accident.
func TestNext12DoctorDiskBoundaries(t *testing.T) {
	cases := []struct {
		free uint64
		err  error
		want string
	}{
		{159 * 1024 * 1024, nil, "FAIL"},
		{doctorDiskFailBytes - 1, nil, "FAIL"},
		{doctorDiskFailBytes, nil, "WARN"},
		{doctorDiskWarnBytes - 1, nil, "WARN"},
		{doctorDiskWarnBytes, nil, "PASS"},
		{0, os.ErrPermission, "WARN"},
	}
	for _, c := range cases {
		if got := doctorDiskCheck(c.free, c.err).Status; got != c.want {
			t.Errorf("doctorDiskCheck(%d, %v) = %s, want %s", c.free, c.err, got, c.want)
		}
	}
}
