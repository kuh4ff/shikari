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

// Fresh empty home: doctor guides (WARN + exact fix), never
// FAILs a brand-new user, never prints a key value.
func TestWave2QDoctorFreshHome(t *testing.T) {
	home := t.TempDir()
	checks := doctorChecks(home, "test", false)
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
