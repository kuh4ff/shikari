package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"shikari/core/procguard"
)

// pylibs ACL repair (fix-wave Lane C, 19 Dec 2026).
//
// Root cause: an elevated `pip install --target <bundled>/
// pylibs` leaves package subdirs (shodan, arjun, uro, ...)
// with a protected DACL -- SYSTEM/Administrators/OWNER
// RIGHTS only, inheritance broken, owner Administrators.
// The normal user cannot even READ pylibs\shodan\__init__.py,
// so every pip launcher dies with PermissionError while the
// pylibs root ACL looks fine. The launchers were never
// wrong; the permissions were.
//
// RepairPylibsACL re-enables inheritance and grants
// BUILTIN\Users read+execute recursively, scoped to the
// pylibs subtree ONLY (path-guarded below). It is called
// after every pip install and from the tools repair pass,
// so an already-broken tree heals without a reinstall.
// Changing ACLs on the user's system is named in the
// returned detail; nothing outside pylibs is touched.
func RepairPylibsACL() (string, error) {
	bundled := BundledDir()
	if bundled == "" {
		return "", fmt.Errorf("pylibs ACL repair: bundled dir unresolved")
	}
	dir := filepath.Join(bundled, "pylibs")
	// Containment guard: refuse anything that is not exactly
	// <bundled>/pylibs (a corrupted BundledDir must never
	// turn an icacls /T loose on a parent tree).
	rel, err := filepath.Rel(bundled, dir)
	if err != nil || rel != "pylibs" {
		return "", fmt.Errorf("pylibs ACL repair: refusing path %q outside bundled dir", dir)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "pylibs ACL repair: no pylibs dir yet, nothing to repair", nil
	}
	if runtime.GOOS != "windows" {
		// Unix: ensure owner read+execute on dirs and read
		// on files (a root-run pip can leave 0700/0600).
		fixed := 0
		werr := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if err := os.Chmod(p, 0o755); err == nil {
					fixed++
				}
			} else if err := os.Chmod(p, 0o644); err == nil {
				fixed++
			}
			return nil
		})
		if werr != nil {
			return "", fmt.Errorf("pylibs ACL repair: %w", werr)
		}
		return fmt.Sprintf("pylibs permissions normalised under %s (%d entries)", dir, fixed), nil
	}
	icacls := icaclsPath()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// /inheritance:e re-enables inherited ACEs, the grant
	// gives Users RX on the subtree, /T recurses, /C
	// continues past per-file errors (named in output),
	// /Q keeps it quiet. Tree-guarded like every child.
	cmd := exec.CommandContext(ctx, icacls, dir,
		"/inheritance:e",
		"/grant", `BUILTIN\Users:(OI)(CI)(RX)`,
		"/T", "/C", "/Q")
	cmd.WaitDelay = 5 * time.Second
	out, err := procguard.CombinedOutput(cmd)
	if err != nil {
		return "", fmt.Errorf("pylibs ACL repair: icacls on %s failed: %v: %s "+
			"(if this shell is not elevated and the tree is owned by Administrators, "+
			"run `shikari tools repair` once from an elevated terminal)", dir, err, tailOf(string(out), 300))
	}
	// Verify, do not assume: a sample package file must be
	// readable by THIS (normal) user now.
	if sample := firstPyFile(dir); sample != "" {
		f, oerr := os.Open(sample)
		if oerr != nil {
			return "", fmt.Errorf("pylibs ACL repair: icacls ran but %s still unreadable: %w", sample, oerr)
		}
		_ = f.Close()
		return fmt.Sprintf("pylibs ACL repaired under %s (inheritance re-enabled, Users RX granted recursively; verified readable: %s)", dir, filepath.Base(sample)), nil
	}
	return fmt.Sprintf("pylibs ACL repaired under %s (inheritance re-enabled, Users RX granted recursively; no .py sample to verify)", dir), nil
}

func icaclsPath() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "icacls.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "icacls"
}

func firstPyFile(dir string) string {
	found := ""
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".py") {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func tailOf(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
