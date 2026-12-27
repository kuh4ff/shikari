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
	return filepath.Join(BundledDir(), "git-clones", name)
}

// verifyGitPin checks the clone HEAD equals the catalog pin.
func verifyGitPin(dir, pin string) error {
	if pin == "" {
		return fmt.Errorf("catalog entry has no commit pin; refusing unpinned clone")
	}
	gitBin, gerr := requireGit("git-pin-check")
	if gerr != nil {
		return gerr
	}
	out, err := runCmd(context.Background(), dir, nil, gitBin, "rev-parse", "HEAD")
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
	if entry.Commit == "" || entry.Entry == "" {
		return nil, fmt.Errorf("install %s: git entry needs commit pin + entry script in catalog", entry.Name)
	}
	// Named prerequisites up front (audit 24 Dec 2026): a fresh
	// user without git/python3 got a bare clone failure tail.
	// Every git-method launcher runs via python3, requirements
	// or not, so python is checked before cloning too.
	gitBin, err := requireGit(entry.Name)
	if err != nil {
		return nil, err
	}
	pyArgv, _, err := findPython()
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	if _, err := CheckDiskFor(EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, gitInstallTimeout)
	defer cancel()
	downloadProgressf("install %s (git): cloning %s ...", entry.Name, entry.Package)
	dir := gitCloneDir(entry.Name)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return nil, err
		}
		// Shallow clone then fetch the pinned commit exactly;
		// a moving HEAD is never trusted.
		if _, err := runCmdLabel(ctx, "", nil, "install "+entry.Name+" (git clone)", gitBin, "clone", "--depth", "1", entry.Package, dir); err != nil {
			return nil, fmt.Errorf("install %s: git clone %s: %w", entry.Name, entry.Package, err)
		}
		if _, err := runCmd(ctx, dir, nil, gitBin, "fetch", "--depth", "1", "origin", entry.Commit); err != nil {
			return nil, fmt.Errorf("install %s: git fetch pinned commit: %w", entry.Name, err)
		}
		if _, err := runCmd(ctx, dir, nil, gitBin, "checkout", "--detach", entry.Commit); err != nil {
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
	pipNote := ""
	if _, err := os.Stat(filepath.Join(dir, "requirements.txt")); err == nil {
		// Same root-free pip bootstrap as the pip lane: fresh
		// python3 without a pip module must not dead-end here.
		pipArgv, note, err := ensurePip(ctx, pyArgv)
		if err != nil {
			return nil, fmt.Errorf("install %s: %w", entry.Name, err)
		}
		pipNote = note
		target := filepath.Join(BundledDir(), "pylibs")
		pipArgs := append(append([]string{}, pipArgv[1:]...), "-m", "pip", "install", "--target", target, "-r", filepath.Join(dir, "requirements.txt"))
		if _, err := runCmdLabel(ctx, "", bundledPathEnv(), "install "+entry.Name+" (pip requirements)", pipArgv[0], pipArgs...); err != nil {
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
	note := "pinned commit " + entry.Commit
	if pipNote != "" {
		note += "; " + pipNote
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Note: note}, nil
}

func writeGitLauncher(entry *Tool) (string, error) {
	rel := "git-clones/" + entry.Name + "/" + entry.Entry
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
			"set \"PYTHONPATH=%~dp0pylibs;%~dp0git-clones\\" + entry.Name + ";%PYTHONPATH%\"\r\n" +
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
		"PYTHONPATH=\"$BUNDLED_DIR/pylibs:$BUNDLED_DIR/git-clones/" + entry.Name + "${PYTHONPATH:+:$PYTHONPATH}\"\nexport PYTHONPATH\n" +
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
// bundled npm prefix. Node+npm come from the system when
// present; a fresh machine without them gets the pinned
// per-user Node.js tarball route (node_tarball.go, lane
// RETIRE) — download-on-install, SHA-256 verified, no sudo.
// The named-prerequisite error remains for the opt-out
// (SHIKARI_DISABLE_NODE_TARBALL=1) and unsupported platforms.
func installNpm(ctx context.Context, entry *Tool) (*InstallResult, error) {
	// Estimate-aware, but with a 256 MB floor: a fresh machine
	// may also need the pinned Node tarball (~35 MB download,
	// ~100 MB extracted) plus the npm cache on top of the tool
	// estimate -- estimate+margin alone would under-price it.
	need := RequiredFreeBytes(EstimateInstallBytes(entry.Name, entry.Method))
	if need < 256*1024*1024 {
		need = 256 * 1024 * 1024
	}
	if _, err := checkDiskNeed(need, EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, npmInstallTimeout)
	defer cancel()
	_, npmArgv, nodeNote, err := ensureNodeNpm(ctx, entry.Name, entry.Package)
	if err != nil {
		return nil, err
	}
	prefix := filepath.Join(BundledDir(), "npm")
	downloadProgressf("install %s (npm): downloading %s into %s ...", entry.Name, entry.Package, prefix)
	npmArgs := append(append([]string{}, npmArgv[1:]...), "install", "--prefix", prefix, "--no-save", entry.Package)
	if _, err := runCmdLabel(ctx, "", nodePathEnv(), "install "+entry.Name+" (npm)", npmArgv[0], npmArgs...); err != nil {
		return nil, fmt.Errorf("install %s: npm install %s: %w", entry.Name, entry.Package, err)
	}
	dest, err := writeNpmLauncher(entry)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Note: nodeNote}, nil
}

// npmInstallTimeout bounds an npm install including a possible
// pinned Node tarball download (~35 MB) on a slow link.
const npmInstallTimeout = 10 * time.Minute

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
	// The launcher prefers the pinned bundled node when it is
	// present (per-user tarball route) and falls back to PATH
	// node — either source alone keeps the tool working.
	nodeTop := ""
	if dir := bundledNodeDir(); dir != "" {
		nodeTop = filepath.Base(dir)
	}
	if runtime.GOOS == "windows" {
		dest := filepath.Join(BundledDir(), entry.Binary+".bat")
		script := "@echo off\r\n" +
			"rem shikari-managed launcher for " + entry.Name + " (npm " + entry.Package + ")\r\n" +
			"set \"NODE_BIN=node\"\r\n" +
			"if exist \"%~dp0" + nodeTop + "\\node.exe\" set \"NODE_BIN=%~dp0" + nodeTop + "\\node.exe\"\r\n" +
			"\"%NODE_BIN%\" \"%~dp0npm\\node_modules\\" + pkg + "\\" + strings.ReplaceAll(binRel, "/", "\\") + "\" %*\r\n"
		if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
			return "", err
		}
		return dest, nil
	}
	dest := filepath.Join(BundledDir(), entry.Binary)
	script := "#!/bin/sh\n" +
		"# shikari-managed launcher for " + entry.Name + " (npm " + entry.Package + ")\n" +
		"BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n" +
		"NODE_BIN=node\n" +
		"if [ -x \"$BUNDLED_DIR/" + nodeTop + "/bin/node\" ]; then NODE_BIN=\"$BUNDLED_DIR/" + nodeTop + "/bin/node\"; fi\n" +
		"exec \"$NODE_BIN\" \"$BUNDLED_DIR/npm/node_modules/" + pkg + "/" + binRel + "\" \"$@\"\n"
	if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}
