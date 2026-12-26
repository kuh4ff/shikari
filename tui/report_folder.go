package tui

// Wave5: open the report bundle folder from the TUI (:report).
// Finds the newest bundle under Downloads/SHIKARI, falling back
// to the run dir's reports/ folder. Opening is OS file-manager
// only; the TUI never fetches anything.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// LatestReportBundleDir returns the newest bundle dir under
// <Downloads>/SHIKARI, or "" when none exists.
func LatestReportBundleDir() string {
	home, _ := os.UserHomeDir()
	var roots []string
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DOWNLOADS_DIR")); v != "" {
		roots = append(roots, filepath.Join(v, "SHIKARI"))
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		roots = append(roots, filepath.Join(up, "Downloads", "SHIKARI"))
	}
	if home != "" {
		roots = append(roots, filepath.Join(home, "Downloads", "SHIKARI"))
	}
	type cand struct {
		path string
		mod  int64
	}
	var cands []cand
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
				continue
			}
			if info, err := e.Info(); err == nil {
				cands = append(cands, cand{filepath.Join(root, e.Name()), info.ModTime().Unix()})
			}
		}
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod > cands[j].mod })
	return cands[0].path
}

var openFolderFunc = defaultOpenFolder

// openFileFunc is stubbed in tests; production uses the OS
// default handler (browser for index.html).
var openFileFunc = defaultOpenFolder

// OpenReportFile opens one bundle file (index.html) with the
// OS default handler. It validates existence first so the
// TUI never claims "opened" for a stale path.
func OpenReportFile(path string) error {
	if path == "" {
		return fmt.Errorf("no report bundle found yet - run a hunt or `shikari report --dir <run>` first")
	}
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return fmt.Errorf("report file %q does not exist - refresh (r) or finish a hunt first", path)
	}
	return openFileFunc(path)
}

// OpenReportFolder opens dir in the OS file manager.
func OpenReportFolder(dir string) error {
	if dir == "" {
		return fmt.Errorf("no report bundle found yet - run a hunt or `shikari report --dir <run>` first")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("report folder %q does not exist", dir)
	}
	return openFolderFunc(dir)
}

func defaultOpenFolder(dir string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		cmd = exec.Command("xdg-open", dir)
	}
	return cmd.Start()
}
