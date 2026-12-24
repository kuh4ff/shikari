// Package fileacl is the shared owner-only file protection for
// every secret-bearing file SHIKARI writes: keys.yaml,
// sessions.json (cookies), the intercept CA private key, and the
// scope/ai config whose integrity decides what may be tested.
//
// Unix: mode 0600. Windows: mode bits do not exist (Go reports
// 0666 for every file), so owner-only is a protected DACL via
// icacls — inheritance dropped, broad principals removed, only
// the current user granted FullControl, then re-read to prove no
// broad principal remains (wave-2 Worker L recipe for keys.yaml,
// generalised here in wave-2 Worker S after the same class was
// found on the CA key and the sessions store).
package fileacl

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// BroadPrincipals are the Windows principals whose presence on a
// secret file means any local account can read it.
var BroadPrincipals = []string{"everyone", `builtin\users`, `nt authority\authenticated users`}

// IcaclsPath resolves icacls.exe by absolute System32 path when
// available: a stripped or broken PATH (test fixtures set PATH to
// a temp dir; some user shells lose System32) must not silently
// disable ACL protection (wave-2 Worker O).
func IcaclsPath() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "icacls.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "icacls"
}

// IsBroad reports whether path grants a broad principal on
// Windows. Best-effort: an icacls failure returns false (no
// evidence of broad access); off Windows the Unix mode check is
// the caller's job.
func IsBroad(path string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	out, err := exec.Command(IcaclsPath(), path).Output()
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(out))
	for _, principal := range BroadPrincipals {
		if strings.Contains(lower, principal) {
			return true
		}
	}
	return false
}

// ProtectOwnerOnly tightens path to owner-only: Unix chmod 0600;
// Windows protected DACL (current user FullControl only). It
// errors when protection cannot be applied or verified — a
// caller writing secrets must not claim 0600 it did not get.
func ProtectOwnerOnly(path string) error {
	if runtime.GOOS != "windows" {
		return os.Chmod(path, 0o600)
	}
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	if username == "" {
		username = os.Getenv("USERNAME")
	}
	if username == "" {
		return fmt.Errorf("fileacl: cannot determine current user to protect %s", path)
	}
	out, err := exec.Command(IcaclsPath(), path,
		"/inheritance:r",
		"/grant:r", username+":F",
		"/remove:g", "Everyone",
		"/remove:g", `BUILTIN\Users`,
		"/remove:g", "NT AUTHORITY\\Authenticated Users",
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("fileacl: icacls protect %s: %v: %s", path, err, strings.TrimSpace(string(out)))
	}
	if IsBroad(path) {
		return fmt.Errorf("fileacl: %s still grants a broad principal after icacls protect", path)
	}
	return nil
}

// WriteFileOwnerOnly writes data to path atomically (temp file in
// the same dir, protected BEFORE rename, then rename) so the
// final path never exists with a broad ACL. On failure the old
// file, if any, is left intact.
func WriteFileOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".shikari-secret-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	// Flush to disk before the rename so a crash/power loss
	// cannot leave a renamed-but-empty secret file (wave8-B).
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ProtectOwnerOnly(tmpName); err != nil {
		return err
	}
	return renameRetry(tmpName, path)
}

// renameRetry renames with a bounded retry: on Windows a rename
// over an existing file fails transiently with Access-denied
// while another process is replacing the same destination (or a
// scanner briefly holds it). Concurrent state writers must
// converge, not error; the bound keeps a real failure loud.
func renameRetry(src, dst string) error {
	var err error
	for i := 0; i < 40; i++ {
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}
