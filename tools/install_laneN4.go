package tools

// Lane N4 install methods: git (pinned-commit clone) + npm.
// Git tools are source-clone-only upstream (graphw00f, Corsy,
// graphql-cop, ParamSpider, jwt_tool, XSStrike, smuggler). GPL
// entries (jwt_tool, Corsy, XSStrike) download-on-install only:
// their source is never bundled in a SHIKARI installer/zip, it
// lands in the user's own bundled dir at install time.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const gitInstallTimeout = 5 * time.Minute

// gitCloneDir is where a git-method tool's pinned clone lives.
func gitCloneDir(name string) string {
	return filepath.Join(BundledDir(), "git", name)
}

// verifyGitPin checks the clone HEAD equals the catalog pin.
func verifyGitPin(dir, pin string) error {
	if pin == "" {
		return fmt.Errorf("catalog entry has no commit pin; refusing unpinned clone")
	}
	out, err := runCmd(context.Background(), dir, nil, "git", "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("git rev-parse HEAD in %s: %w", dir, err)
	}
	head := strings.TrimSpace(string(out))
	if head != pin {
		return fmt.Errorf("commit pin mismatch: clone HEAD %s != catalog pin %s; tool not registered", head, pin)
	}
	return nil
}

// removeStdlibShadow deletes pylibs packages that shadow the
// Python stdlib (clairvoyance pulls asyncio 3.4.3 backport,
// which breaks every pylibs launcher on Python 3.13).
func removeStdlibShadow() {
	target := filepath.Join(BundledDir(), "pylibs")
	for _, name := range []string{"asyncio"} {
		_ = os.RemoveAll(filepath.Join(target, name))
		matches, _ := filepath.Glob(filepath.Join(target, name+"-*.dist-info"))
		for _, m := range matches {
			_ = os.RemoveAll(m)
		}
	}
}

func installGit(ctx context.Context, entry *Tool) (*InstallResult, error) {
	if _, err := CheckDisk(); err != nil {
		return nil, err
	}
	if entry.Commit == "" || entry.Entry == "" {
		return nil, fmt.Errorf("install %s: git entry needs commit pin + entry script in catalog", entry.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, gitInstallTimeout)
	defer cancel()
	dir := gitCloneDir(entry.Name)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return nil, err
		}
		// Shallow clone then fetch the pinned commit exactly;
		// a moving HEAD is never trusted.
		if _, err := runCmd(ctx, "", nil, "git", "clone", "--depth", "1", entry.Package, dir); err != nil {
			return nil, fmt.Errorf("install %s: git clone %s: %w", entry.Name, entry.Package, err)
		}
		if _, err := runCmd(ctx, dir, nil, "git", "fetch", "--depth", "1", "origin", entry.Commit); err != nil {
			return nil, fmt.Errorf("install %s: git fetch pinned commit: %w", entry.Name, err)
		}
		if _, err := runCmd(ctx, dir, nil, "git", "checkout", "--detach", entry.Commit); err != nil {
			return nil, fmt.Errorf("install %s: git checkout pin: %w", entry.Name, err)
		}
	}
	if err := verifyGitPin(dir, entry.Commit); err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	entryPath := filepath.Join(dir, filepath.FromSlash(entry.Entry))
	if _, err := os.Stat(entryPath); err != nil {
		return nil, fmt.Errorf("install %s: entry script %s missing in clone: %w", entry.Name, entry.Entry, err)
	}
	// requirements.txt into the shared pylibs target, same as
	// pip method, so the wrapper PYTHONPATH resolves deps.
	if _, err := os.Stat(filepath.Join(dir, "requirements.txt")); err == nil {
		argv, _, err := findPython()
		if err != nil {
			return nil, fmt.Errorf("install %s: %w", entry.Name, err)
		}
		target := filepath.Join(BundledDir(), "pylibs")
		pipArgs := append(append([]string{}, argv[1:]...), "-m", "pip", "install", "--target", target, "-r", filepath.Join(dir, "requirements.txt"))
		if _, err := runCmd(ctx, "", nil, argv[0], pipArgs...); err != nil {
			return nil, fmt.Errorf("install %s: pip requirements: %w", entry.Name, err)
		}
		removeStdlibShadow()
		if _, aclErr := RepairPylibsACL(); aclErr != nil {
			return nil, fmt.Errorf("install %s: %w", entry.Name, aclErr)
		}
	}
	dest, err := writeGitLauncher(entry)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed (no --version/--help output)", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Note: "pinned commit " + entry.Commit}, nil
}

func writeGitLauncher(entry *Tool) (string, error) {
	rel := "git/" + entry.Name + "/" + entry.Entry
	// Package entry (dir with __init__.py, e.g. ParamSpider
	// paramspider/main.py) must run as a module or relative
	// imports die.
	moduleMode := ""
	if dir := filepath.Dir(filepath.FromSlash(entry.Entry)); dir != "." {
		if _, err := os.Stat(filepath.Join(gitCloneDir(entry.Name), dir, "__init__.py")); err == nil {
			moduleMode = strings.TrimSuffix(strings.ReplaceAll(entry.Entry, "/", "."), ".py")
		}
	}
	if runtime.GOOS == "windows" {
		dest := filepath.Join(BundledDir(), entry.Binary+".bat")
		script := "@echo off\r\n" +
			"rem shikari-managed launcher for " + entry.Name + " (git pinned " + entry.Commit + ")\r\n" +
			"rem Installed by `shikari tools install`; do not edit by hand.\r\n" +
			"set \"PYTHONPATH=%~dp0pylibs;%~dp0git\\" + entry.Name + ";%PYTHONPATH%\"\r\n" +
			"set \"PYTHONDONTWRITEBYTECODE=1\"\r\n" +
			"set \"PYTHONUTF8=1\"\r\n" +
			gitInvoke(entry, rel, moduleMode, true) + "\r\n"
		if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
			return "", err
		}
		return dest, nil
	}
	dest := filepath.Join(BundledDir(), entry.Binary)
	script := "#!/bin/sh\n" +
		"# shikari-managed launcher for " + entry.Name + " (git pinned " + entry.Commit + ")\n" +
		"PATH=\"/usr/bin:/bin${PATH:+:$PATH}\"\nexport PATH\n" +
		"BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n" +
		"PYTHONPATH=\"$BUNDLED_DIR/pylibs:$BUNDLED_DIR/git/" + entry.Name + "${PYTHONPATH:+:$PYTHONPATH}\"\nexport PYTHONPATH\n" +
		"PYTHONDONTWRITEBYTECODE=1\nexport PYTHONDONTWRITEBYTECODE\n" +
		"PYTHONUTF8=1\nexport PYTHONUTF8\n" +
		gitInvoke(entry, rel, moduleMode, false) + "\n"
	if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

func gitInvoke(entry *Tool, rel, moduleMode string, windows bool) string {
	if windows {
		if moduleMode != "" {
			return pythonInvokePrefix() + " -m " + moduleMode + " %*"
		}
		return pythonInvokePrefix() + " \"%~dp0" + strings.ReplaceAll(rel, "/", "\\") + "\" %*"
	}
	if moduleMode != "" {
		return "exec " + pythonInvokePrefix() + " -m " + moduleMode + " \"$@\""
	}
	return "exec " + pythonInvokePrefix() + " \"$BUNDLED_DIR/" + rel + "\" \"$@\""
}

// installNpm installs a pinned npm package (retire) into the
// bundled npm prefix; node is required and named when missing.
func installNpm(ctx context.Context, entry *Tool) (*InstallResult, error) {
	if _, err := CheckDisk(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, gitInstallTimeout)
	defer cancel()
	prefix := filepath.Join(BundledDir(), "npm")
	if _, err := runCmd(ctx, "", nil, "npm", "install", "--prefix", prefix, "--no-save", entry.Package); err != nil {
		return nil, fmt.Errorf("install %s: npm install %s (node/npm required): %w", entry.Name, entry.Package, err)
	}
	dest, err := writeNpmLauncher(entry)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed"}, nil
}

func writeNpmLauncher(entry *Tool) (string, error) {
	pkg := strings.Split(entry.Package, "@")[0]
	// Bin path from package.json ("bin" map/string), never
	// assumed bin/<binary> (retire ships lib/cli.js).
	binRel := "bin/" + entry.Binary
	if data, err := os.ReadFile(filepath.Join(BundledDir(), "npm", "node_modules", pkg, "package.json")); err == nil {
		var pj struct {
			Bin json.RawMessage `json:"bin"`
		}
		if json.Unmarshal(data, &pj) == nil && len(pj.Bin) > 0 {
			var asMap map[string]string
			var asStr string
			if json.Unmarshal(pj.Bin, &asMap) == nil {
				if v, ok := asMap[entry.Binary]; ok {
					binRel = v
				}
			} else if json.Unmarshal(pj.Bin, &asStr) == nil && asStr != "" {
				binRel = asStr
			}
		}
	}
	binRel = strings.TrimPrefix(binRel, "./")
	if runtime.GOOS == "windows" {
		dest := filepath.Join(BundledDir(), entry.Binary+".bat")
		script := "@echo off\r\n" +
			"rem shikari-managed launcher for " + entry.Name + " (npm " + entry.Package + ")\r\n" +
			"node \"%~dp0npm\\node_modules\\" + pkg + "\\" + strings.ReplaceAll(binRel, "/", "\\") + "\" %*\r\n"
		if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
			return "", err
		}
		return dest, nil
	}
	dest := filepath.Join(BundledDir(), entry.Binary)
	script := "#!/bin/sh\n" +
		"# shikari-managed launcher for " + entry.Name + " (npm " + entry.Package + ")\n" +
		"BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n" +
		"exec node \"$BUNDLED_DIR/npm/node_modules/" + pkg + "/" + binRel + "\" \"$@\"\n"
	if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}
