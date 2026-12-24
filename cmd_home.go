package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Bare `shikari` + home/data-dir resolution (wave-2 Worker O
// bare-TUI, Worker Q data-dir separation).
//
// Resolution order (professional CLI norm, research-
// professional-cli.md): explicit --home flag > $SHIKARI_HOME >
// an existing detected home (cwd with config/scope.yaml, then
// exe dir, then exe parent - the shipped D:\tools\shikari\dist
// layout keeps working untouched) > OS default
// (os.UserConfigDir()/shikari) for home-oriented commands only.
//
// An explicitly set SHIKARI_HOME is respected even when it is
// empty/fresh: a new user (or an isolated test home) must never
// fall through to the exe-parent home and see another user's
// sessions, keys or AI config. The one exception is scan/session
// work in a cwd that is itself a project/session dir (it has
// config/scope.yaml): that cwd wins over the env for scan
// commands, so a detached pipeline child can never be chdir'd
// out of its session. doctor/setup are the opposite: their whole
// job is the named home, so the env wins there.
//
// Commands that create or describe a project in cwd (init
// without --home/$SHIKARI_HOME, version, help, install-path,
// update) never chdir. An explicit relative path flag
// (--scope/--dir/...) anchors to cwd unless --home was given.

func normalizeArgs(argv []string) (string, []string) {
	if len(argv) == 0 {
		return "tui", nil
	}
	return argv[0], argv[1:]
}

// extractHomeFlag pulls the global --home flag (either form,
// anywhere before a bare "--") out of argv.
func extractHomeFlag(argv []string) (string, []string, error) {
	home := ""
	var rest []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			rest = append(rest, argv[i:]...)
			break
		}
		if a == "--home" {
			if i+1 >= len(argv) {
				return "", nil, fmt.Errorf("--home needs a directory value")
			}
			home = argv[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--home=") {
			home = strings.TrimPrefix(a, "--home=")
			if home == "" {
				return "", nil, fmt.Errorf("--home needs a directory value")
			}
			continue
		}
		rest = append(rest, a)
	}
	return home, rest, nil
}

func hasScopeConfig(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "config", "scope.yaml"))
	return err == nil && !info.IsDir()
}

var homeChdirExcluded = map[string]bool{
	"install-path": true, "update": true,
	"version": true, "--version": true, "-v": true,
	"help": true, "--help": true, "-h": true,
}

// homeOriented commands get the OS-default data dir when no
// existing home is detected; scan commands stay in cwd so
// project semantics never move under the user.
var homeOriented = map[string]bool{
	"tui": true, "doctor": true, "setup": true,
	"keys": true, "ai": true, "auth": true, "ca": true,
}

var relativePathFlags = map[string]bool{
	"--scope": true, "--store": true, "--dir": true,
	"--out": true, "--run": true, "--file": true,
	"--plan": true, "--inventory": true, "--base": true,
}

func hasRelativePathFlag(args []string) bool {
	for i, a := range args {
		name, val, hasEq := a, "", false
		if j := strings.Index(a, "="); j >= 0 {
			name, val, hasEq = a[:j], a[j+1:], true
		}
		if !relativePathFlags[name] {
			continue
		}
		if !hasEq {
			if i+1 >= len(args) {
				continue
			}
			val = args[i+1]
		}
		if val != "" && !filepath.IsAbs(val) {
			return true
		}
	}
	return false
}

// resolveHomeDir is the pure decision: returns the home dir to
// chdir into ("" = stay in cwd) and a human source label.
func resolveHomeDir(cmd string, args []string, cwd, exeDir, envHome, flagHome, osDefault string) (string, string) {
	if homeChdirExcluded[cmd] {
		return "", ""
	}
	if flagHome != "" {
		return flagHome, "--home flag"
	}
	if cmd == "init" && envHome == "" {
		return "", "" // init creates a project in cwd by default
	}
	if hasRelativePathFlag(args) {
		return "", ""
	}
	// Wave8: graph reads the run dir's graph.json. It must never
	// fall through to the exe-parent home from an empty/scratch
	// cwd and show another run's stale graph. Explicit
	// --home/$SHIKARI_HOME above still win; otherwise stay in cwd
	// (or --dir, handled by the relative-path rule / cmdGraph).
	if cmd == "graph" && envHome == "" {
		return "", ""
	}
	if envHome != "" {
		// Explicit env home: respected even when fresh/empty.
		// Only a project/session cwd running scan work (or the
		// TUI/keys/ai inside a project) outranks it; doctor and
		// setup always inspect the named home.
		if hasScopeConfig(cwd) && cmd != "doctor" && cmd != "setup" && cmd != "ca" {
			return "", ""
		}
		return envHome, "SHIKARI_HOME"
	}
	if cmd == "init" {
		return "", ""
	}
	if hasScopeConfig(cwd) {
		return "", ""
	}
	if hasScopeConfig(exeDir) {
		return exeDir, "existing home (exe dir)"
	}
	if parent := filepath.Dir(exeDir); exeDir != "" && parent != exeDir && hasScopeConfig(parent) {
		return parent, "existing home (exe parent)"
	}
	if homeOriented[cmd] && osDefault != "" {
		return osDefault, "os-default (UserConfigDir)"
	}
	return "", ""
}

// homeChdirTarget keeps the Worker O signature for its tests:
// no --home flag, no OS default.
func homeChdirTarget(cmd string, args []string, cwd, exeDir, envHome string) string {
	target, _ := resolveHomeDir(cmd, args, cwd, exeDir, envHome, "", "")
	return target
}

// resolvedHome/resolvedHomeSource record where this process's
// home is, for doctor/setup/TUI guidance. Set by maybeChdirHome.
var (
	resolvedHome       string
	resolvedHomeSource string
)

// osDefaultHome is os.UserConfigDir()/shikari (Windows
// %AppData%\shikari, Linux ~/.config/shikari).
func osDefaultHome() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "shikari")
}

// maybeChdirHome applies resolveHomeDir for the real process.
// The home dir is created on first use for home-oriented
// commands (never for doctor, which only inspects, and never
// for scan commands). Best-effort: on failure dispatch proceeds
// in cwd and the command reports its own error honestly.
func maybeChdirHome(cmd string, args []string, flagHome string) {
	cwd, err := os.Getwd()
	if err != nil {
		return
	}
	resolvedHome, resolvedHomeSource = cwd, "cwd"
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		if abs, err := filepath.Abs(exe); err == nil {
			exeDir = filepath.Dir(abs)
		}
	}
	target, source := resolveHomeDir(cmd, args, cwd, exeDir, os.Getenv("SHIKARI_HOME"), flagHome, osDefaultHome())
	if target == "" {
		if hasScopeConfig(cwd) {
			resolvedHomeSource = "cwd (project/home)"
		}
		return
	}
	abs, err := filepath.Abs(target)
	if err == nil {
		target = abs
	}
	if cmd == "doctor" {
		// Doctor only inspects the named home (absolute
		// paths); a not-yet-created home is a finding, not
		// a reason to inspect cwd instead.
		resolvedHome, resolvedHomeSource = target, source
		_ = os.Chdir(target)
		return
	}
	// Backend audit: mkdir/chdir failures were swallowed and
	// resolvedHome still claimed the target while the process
	// stayed in cwd -- setup/scan then split state across two
	// dirs. Fail honestly back to cwd, named.
	if err := os.MkdirAll(target, 0o755); err != nil {
		resolvedHome, resolvedHomeSource = cwd, "cwd (home "+target+" unusable: "+err.Error()+")"
		fmt.Printf("home: cannot create %s (%v) -- staying in cwd %s\n", target, err, cwd)
		return
	}
	if err := os.Chdir(target); err != nil {
		resolvedHome, resolvedHomeSource = cwd, "cwd (home "+target+" unusable: "+err.Error()+")"
		fmt.Printf("home: cannot enter %s (%v) -- staying in cwd %s\n", target, err, cwd)
		return
	}
	resolvedHome, resolvedHomeSource = target, source
}
