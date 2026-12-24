package keys

// Wave-2 Worker L: Windows ACL regression tests for the credential
// store. Go's 0600 mode bits do not exist on Windows, so owner-only
// must be a protected DACL (no inheritance, no broad principals),
// applied by both Save (write path) and FixPerms (repair path).
// Unix keeps the 0600 assertions in keys_test.go.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func icaclsOut(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("icacls", path).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %s: %v\n%s", path, err, out)
	}
	return string(out)
}

func assertOwnerOnlyACL(t *testing.T, path string) {
	t.Helper()
	out := icaclsOut(t, path)
	lower := strings.ToLower(out)
	for _, broad := range []string{"authenticated users", `builtin\users`, "everyone"} {
		if strings.Contains(lower, broad) {
			t.Errorf("%s ACL still grants %q:\n%s", path, broad, out)
		}
	}
	if strings.Contains(out, "(I)") {
		t.Errorf("%s ACL is still inherited (not protected):\n%s", path, out)
	}
}

func TestFixPermsWindowsRemovesBroadACL(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DACL test")
	}
	path := filepath.Join(t.TempDir(), "config", "keys.yaml")
	st := NewStore(path)
	if err := st.Put("wpscan", &Entry{Value: "tok1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	// Force the audited state: broad principals can read/modify.
	out, err := exec.Command("icacls", path, "/grant", `BUILTIN\Users:R`, "/grant", `NT AUTHORITY\Authenticated Users:M`).CombinedOutput()
	if err != nil {
		t.Fatalf("grant broad ACL: %v\n%s", err, out)
	}
	st2 := NewStore(path)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if !st2.WidePerms {
		t.Error("broad Windows ACL must set WidePerms so the warning fires")
	}
	if err := st2.FixPerms(); err != nil {
		t.Fatalf("FixPerms: %v", err)
	}
	assertOwnerOnlyACL(t, path)
	st3 := NewStore(path)
	if err := st3.Load(); err != nil {
		t.Fatal(err)
	}
	if st3.WidePerms || st3.PermsWarning() != "" {
		t.Error("warning must clear after fix-perms")
	}
	// The store must still be readable by its owner after tightening.
	if _, ok := st3.Get("wpscan"); !ok {
		t.Error("entry lost after FixPerms")
	}
}

func TestSaveWindowsProtectsACL(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DACL test")
	}
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Parent dir grants broad read with inheritance, like
	// D:\tools\shikari\config does today: a plain WriteFile+rename
	// inherits it, so Save itself must protect the file.
	out, err := exec.Command("icacls", dir, "/grant", `BUILTIN\Users:(OI)(CI)R`, "/grant", `NT AUTHORITY\Authenticated Users:(OI)(CI)M`).CombinedOutput()
	if err != nil {
		t.Fatalf("grant broad dir ACL: %v\n%s", err, out)
	}
	path := filepath.Join(dir, "keys.yaml")
	st := NewStore(path)
	if err := st.Put("shodan", &Entry{Value: "0123456789abcdef0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	assertOwnerOnlyACL(t, path)
}
