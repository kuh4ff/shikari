package intercept

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Wave-2 Worker S: the CA private key must be owner-only on
// Windows too (protected DACL), not just mode 0600 which Windows
// ignores. Before the fix the key inherited Authenticated Users:
// Modify + Users: Read from the config dir.
func TestWave2SCAKeyOwnerOnlyACL(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows ACL check")
	}
	dir := t.TempDir()
	if _, err := LoadOrCreateCA(dir, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{caKeyFile, caCertFile} {
		out, err := exec.Command("icacls", filepath.Join(dir, name)).Output()
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(out))
		for _, broad := range []string{"everyone", `builtin\users`, `nt authority\authenticated users`} {
			if strings.Contains(lower, broad) {
				t.Errorf("%s ACL grants %s:\n%s", name, broad, out)
			}
		}
	}
	// Reloading an existing broad-ACL CA must self-heal.
	keyPath := filepath.Join(dir, caKeyFile)
	if out, err := exec.Command("icacls", keyPath, "/grant", `BUILTIN\Users:R`).CombinedOutput(); err != nil {
		t.Fatalf("icacls grant: %v %s", err, out)
	}
	if _, err := LoadOrCreateCA(dir, false); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("icacls", keyPath).Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(out)), `builtin\users`) {
		t.Errorf("existing CA key ACL not self-healed on load:\n%s", out)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal(err)
	}
}
