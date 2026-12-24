package sessions

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Wave-2 Worker S: sessions Save must write a protected DACL on
// Windows (same class as keys.yaml, wave-2 Worker L), not inherit
// the config dir's broad ACL. Warn-only was not enough for a
// cookie store.
func TestWave2SSessionsSaveOwnerOnlyACL(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows ACL check")
	}
	p := filepath.Join(t.TempDir(), "config", "sessions.json")
	st := NewStore(p)
	if err := st.Save([]Session{{Role: "test-a", Cookies: []Cookie{{Name: "sid", Value: "fixture-value", Domain: "example.com"}}}}); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("icacls", p).Output()
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(out))
	for _, broad := range []string{"everyone", `builtin\users`, `nt authority\authenticated users`} {
		if strings.Contains(lower, broad) {
			t.Errorf("sessions.json ACL grants %s:\n%s", broad, out)
		}
	}
	if warn := CheckWindowsSessionACL(p); warn != "" {
		t.Errorf("saved store still warns: %s", warn)
	}
}
