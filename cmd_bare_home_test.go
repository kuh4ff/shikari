package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Wave-2 Worker O: bare `shikari` must open the TUI, and running
// from an unrelated cwd must resolve config/keys/scope from the
// SHIKARI home (exe dir, or its parent for the dist layout), not
// from the cwd (3 Dec keys-folder lesson).

func TestWave2OBareArgsRouteToTUI(t *testing.T) {
	cmd, args := normalizeArgs(nil)
	if cmd != "tui" || len(args) != 0 {
		t.Fatalf("bare args = (%q, %v), want (tui, [])", cmd, args)
	}
	cmd, args = normalizeArgs([]string{"keys", "list"})
	if cmd != "keys" || len(args) != 1 || args[0] != "list" {
		t.Fatalf("keys list = (%q, %v), want (keys, [list])", cmd, args)
	}
}

func mkScopeHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte("target: example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestWave2OHomeChdirTarget(t *testing.T) {
	home := mkScopeHome(t)              // D:\tools\shikari shape
	dist := filepath.Join(home, "dist") // exe lives here
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	unrelated := t.TempDir() // C:\Users\Lenovo shape: no config/
	project := mkScopeHome(t)

	cases := []struct {
		name string
		cmd  string
		args []string
		cwd  string
		exe  string
		env  string
		want string
	}{
		{"bare from unrelated cwd, exe in dist", "tui", nil, unrelated, dist, "", home},
		{"keys list from unrelated cwd", "keys", []string{"list"}, unrelated, dist, "", home},
		{"ai status from unrelated cwd", "ai", []string{"status"}, unrelated, dist, "", home},
		{"hunt default scope from unrelated cwd", "hunt", []string{"--safe"}, unrelated, dist, "", home},
		{"exe directly in home", "tui", nil, unrelated, home, "", home},
		{"cwd already a project/home", "tui", nil, project, dist, "", ""},
		{"cwd is home itself", "keys", []string{"list"}, home, dist, "", ""},
		{"env override wins over exe layout", "tui", nil, unrelated, unrelated, home, home},
		{"env override ignored when cwd is a project", "tui", nil, project, dist, home, ""},
		{"no home anywhere", "tui", nil, unrelated, unrelated, "", ""},
		{"init never chdirs (new project)", "init", []string{"--target", "x.example"}, unrelated, dist, "", ""},
		{"version never chdirs", "version", nil, unrelated, dist, "", ""},
		{"help never chdirs", "help", nil, unrelated, dist, "", ""},
		{"update never chdirs (own home logic)", "update", nil, unrelated, dist, "", ""},
		{"install-path never chdirs", "install-path", nil, unrelated, dist, "", ""},
		{"explicit relative --scope respects cwd", "hunt", []string{"--scope", "config/scope.yaml"}, unrelated, dist, "", ""},
		{"explicit relative --scope= respects cwd", "browse", []string{"--scope=loop.yaml"}, unrelated, dist, "", ""},
		{"explicit relative --store respects cwd", "keys", []string{"list", "--store", "config/keys.yaml"}, unrelated, dist, "", ""},
		{"explicit relative --dir respects cwd", "tui", []string{"--dir", "sessions-x"}, unrelated, dist, "", ""},
		{"explicit absolute --scope still home-based", "hunt", []string{"--scope", filepath.Join(home, "config", "scope.yaml")}, unrelated, dist, "", home},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := homeChdirTarget(tc.cmd, tc.args, tc.cwd, tc.exe, tc.env)
			if got != tc.want {
				t.Fatalf("homeChdirTarget(%q,%v) = %q, want %q", tc.cmd, tc.args, got, tc.want)
			}
		})
	}
}

func TestWave2OInstallPathDirIsDist(t *testing.T) {
	// The PATH entry must be the dir that actually holds
	// shikari.exe, derived from the binary location (wave-2
	// Worker S: no hardcoded personal install path).
	if got := windowsInstallDirFor(`D:\tools\shikari\dist\shikari.exe`); got != `D:\tools\shikari\dist` {
		t.Fatalf("windowsInstallDirFor = %q, want D:\\tools\\shikari\\dist", got)
	}
}
