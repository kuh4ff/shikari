package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Wave2-Q: home resolution priority --home > SHIKARI_HOME >
// existing detected home (cwd scope, exe dir/parent scope) >
// OS default (home-oriented commands only). A fresh, empty
// SHIKARI_HOME must be respected (isolation), never fall through
// to the exe-parent home with another user's sessions.
func TestWave2QResolveHome(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, scope bool) string {
		d := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Join(d, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		if scope {
			if err := os.WriteFile(filepath.Join(d, "config", "scope.yaml"), []byte("target: example.com\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	cwdScope := mk("cwd-scope", true)
	cwdBare := mk("cwd-bare", false)
	exeParent := mk("exehome", true)
	exeDir := filepath.Join(exeParent, "dist")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	freshEnv := mk("fresh-env", false)
	flagHome := mk("flag-home", false)
	osDefault := filepath.Join(root, "os-default")

	cases := []struct {
		name, cmd, cwd, env, flag, want, wantSrc string
	}{
		{"flag beats all", "tui", cwdScope, freshEnv, flagHome, flagHome, "--home"},
		{"env empty fresh respected for tui", "tui", cwdBare, freshEnv, "", freshEnv, "SHIKARI_HOME"},
		{"env beats cwd scope for doctor", "doctor", cwdScope, freshEnv, "", freshEnv, "SHIKARI_HOME"},
		{"cwd scope wins for scan cmd despite env", "hunt", cwdScope, freshEnv, "", "", ""},
		{"cwd scope respected", "tui", cwdScope, "", "", "", ""},
		{"exe parent existing home", "tui", cwdBare, "", "", exeParent, "existing"},
		{"os default for tui when nothing exists", "tui", cwdBare, "", "", osDefault, "os-default"},
		{"no os default chdir for scan cmd", "discover", cwdBare, "", "", "", ""},
	}
	// exe-parent case needs exeDir; os-default case needs an exe
	// dir with no scope anywhere near it.
	bareExe := filepath.Join(mk("bare-exe", false), "dist")
	if err := os.MkdirAll(bareExe, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		exe := exeDir
		if strings.Contains(c.name, "os default") || strings.Contains(c.name, "scan cmd") && c.cmd == "discover" {
			exe = bareExe
		}
		got, src := resolveHomeDir(c.cmd, nil, c.cwd, exe, c.env, c.flag, osDefault)
		if got != c.want || (c.wantSrc != "" && !strings.Contains(src, c.wantSrc)) {
			t.Errorf("%s: resolveHomeDir = (%q,%q), want (%q, ~%q)", c.name, got, src, c.want, c.wantSrc)
		}
	}
}

func TestWave2QExtractHomeFlag(t *testing.T) {
	home, rest, err := extractHomeFlag([]string{"--home", "D:\\x", "tui", "--dir", "."})
	if err != nil || home != `D:\x` || len(rest) != 3 || rest[0] != "tui" {
		t.Fatalf("leading --home: %q %v %v", home, rest, err)
	}
	home, rest, err = extractHomeFlag([]string{"doctor", "--home=/tmp/y"})
	if err != nil || home != "/tmp/y" || len(rest) != 1 || rest[0] != "doctor" {
		t.Fatalf("--home= form: %q %v %v", home, rest, err)
	}
	if _, _, err := extractHomeFlag([]string{"--home"}); err == nil {
		t.Fatal("--home without value must error")
	}
	home, rest, err = extractHomeFlag([]string{"tui"})
	if err != nil || home != "" || len(rest) != 1 {
		t.Fatalf("no flag: %q %v %v", home, rest, err)
	}
}

// Fresh-user init: no personal default target, no personal
// h1_user written.
func TestWave2QInitNoPersonalDefaults(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	defer func() { _ = os.Chdir(old) }()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := cmdInit(nil); err == nil {
		t.Fatal("init without --target must error, not default to a personal target")
	}
	if err := cmdInit([]string{"--target", "example.com"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "kuashal") {
		t.Errorf("init scope.yaml contains a personal handle:\n%s", s)
	}
	if !strings.Contains(s, "target: example.com") {
		t.Errorf("init scope.yaml missing target:\n%s", s)
	}
}

func TestWave2QH1NoPersonalDefault(t *testing.T) {
	t.Setenv("SHIKARI_H1_USER", "")
	user, source := core.ResolveH1User("")
	if user != "" || source != "unset" {
		t.Fatalf("ResolveH1User(\"\") = (%q,%q), want (\"\",\"unset\") - no personal default", user, source)
	}
	if core.H1UserDefault != "" {
		t.Fatalf("H1UserDefault = %q, want empty", core.H1UserDefault)
	}
}
