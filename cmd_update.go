// Command update: one-command self-update with automatic rollback
// (plan/77). It checks and applies updates to hunter brains, magic
// payloads, the tools catalog and the binary itself, then self-verifies
// (truth + full test suite + twin gate) and rolls back to the backup
// automatically when ANY check regresses — the tool is never left in
// a broken updated state.
//
// Honest limit, stated in the output of every run: there is NO remote
// update server and NO git remote in this repo (verified: `git remote`
// fails — not a git repository). So the "check" compares local state
// against the recorded baseline in update-state.json, the binary
// against the newest source file, and the tools against the catalog +
// manifest. A --source <dir> supplies replacement brains/catalog/
// payload files from a local directory (e.g. a newer checkout); files
// are validated (JSON + catalog + brains parse) BEFORE anything is
// overwritten. A remote source needs a repo remote the user pushes
// first — that is a user step, not something this command invents.
//
// Safety rules enforced here:
//   - config/scope.yaml, config/sessions.json and shikari.db are
//     NEVER touched (not in the backup list, never overwritten).
//   - --dry-run changes nothing; --check-only changes nothing and
//     exits 0 (up to date) / 2 (updates available) / 1 (error).
//   - --safe is the default: no destructive step, and payload
//     CONTENT is never replaced without --payloads (plus --source).
//   - The X-Bug-Bounty header behaviour is untouched by this
//     command (no change to core/http.go); the test suite covers
//     it (core/http_h1_test.go).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/payloads"
	"shikari/tools"
)

// updateStateFile is the recorded baseline update compares against.
const updateStateFile = "update-state.json"

// updateTrackedFiles are the data files update manages. The brains
// file exists twice (hunters/brains.json is the source of record,
// core/hunters/brains.json is the copy //go:embed pulls into the
// binary) — the two must stay identical; update writes both or
// neither, and a rebuild is required for a brains change to take
// effect in the binary.
var updateTrackedFiles = []string{
	"hunters/brains.json",
	"core/hunters/brains.json",
	"tools/catalog.json",
	"tools/flow.json",
	"tools/pipelines.json",
	"payloads/registry.yaml",
}

// updateRemoteSourceNone is the honest remote-source statement:
// no git remote, no update server. Never replaced by a guess.
const updateRemoteSourceNone = "local mode (--local): brains/catalog/tools from local state only; binary updates come from GitHub via `shikari update`"

// updateState is the recorded baseline in update-state.json.
type updateState struct {
	Version           int               `json:"version"`
	UpdatedAt         string            `json:"updated_at"`
	ToolVersion       string            `json:"tool_version"`
	BinarySHA256      string            `json:"binary_sha256"`
	ExeSHA256         string            `json:"exe_sha256"`
	Files             map[string]string `json:"files"`
	PayloadGenerators int               `json:"payload_generators"`
	PayloadTotal      int               `json:"payload_total"`
	PayloadMagic      int               `json:"payload_magic"`
	PayloadVendored   int               `json:"payload_vendored"`
	ToolsTotal        int               `json:"tools_total"`
	ToolsInstalled    int               `json:"tools_installed"`
	ToolsMissing      int               `json:"tools_missing"`
	Truth             string            `json:"truth"`
	TwinConfirmed     int               `json:"twin_confirmed"`
	TwinCandidates    int               `json:"twin_candidates"`
	TwinRejected      int               `json:"twin_rejected"`
	TwinEndpoints     int               `json:"twin_endpoints"`
	RemoteSource      string            `json:"remote_source"`
	RolledBack        bool              `json:"rolled_back,omitempty"`
}

// updateSnapshot is the live-measured state at one moment.
type updateSnapshot struct {
	Files             map[string]string
	BinarySHA256      string
	ExeSHA256         string
	PayloadGenerators int
	PayloadTotal      int
	PayloadMagic      int
	PayloadVendored   int
	ToolsTotal        int
	ToolsInstalled    int
	ToolsMissing      int
	BinaryStale       bool // a .go source is newer than ./shikari
	ExeStale          bool // a .go source is newer than dist/shikari.exe
	BinaryMissing     bool
	ExeMissing        bool
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// updateGoEnv returns the env for go subprocesses. /tmp is a 512M
// tmpfs — too small for builds (plan/71 §10.9) — so builds and tests
// run with TMPDIR under the home dir.
func updateGoEnv() []string {
	env := os.Environ()
	tmpdir := filepath.Join(os.Getenv("HOME"), "workspace", ".tmp")
	_ = os.MkdirAll(tmpdir, 0o755)
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "TMPDIR=") {
			out = append(out, kv)
		}
	}
	return append(out, "TMPDIR="+tmpdir)
}

// updateGoToolchain resolves the Go toolchain the same way
// tools.findGo does: ~/workspace/go/bin/go (go1.27.1, the repo's
// canonical toolchain) first, then PATH. Building with the wrong
// toolchain (e.g. /usr/bin/go 1.22.2) produces a different binary
// for the same source — the update must use the canonical one.
func updateGoToolchain() (goBin, gofmtBin string, err error) {
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		p := filepath.Join(home, "workspace", "go", "bin", "go")
		if info, serr := os.Stat(p); serr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p, filepath.Join(home, "workspace", "go", "bin", "gofmt"), nil
		}
	}
	p, lerr := exec.LookPath("go")
	if lerr != nil {
		return "", "", fmt.Errorf("go toolchain not found (checked ~/workspace/go/bin/go and PATH) — install Go or put it on PATH")
	}
	return p, "gofmt", nil
}

// updateRun runs a command with a timeout and returns combined output.
func updateRun(ctx context.Context, dir, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = updateGoEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// updateSnapshotNow measures the live state. It never writes.
func updateSnapshotNow() (*updateSnapshot, error) {
	snap := &updateSnapshot{Files: map[string]string{}}
	for _, f := range updateTrackedFiles {
		h, err := sha256File(f)
		if err != nil {
			if os.IsNotExist(err) {
				snap.Files[f] = ""
				continue
			}
			return nil, err
		}
		snap.Files[f] = h
	}
	if h, err := sha256File("shikari"); err != nil {
		if os.IsNotExist(err) {
			snap.BinaryMissing = true
		} else {
			return nil, err
		}
	} else {
		snap.BinarySHA256 = h
	}
	if h, err := sha256File(filepath.Join("dist", "shikari.exe")); err != nil {
		if os.IsNotExist(err) {
			snap.ExeMissing = true
		} else {
			return nil, err
		}
	} else {
		snap.ExeSHA256 = h
	}
	// Payload counts: generators from the class table; total by
	// generating in memory. Generation sends NO request and touches
	// no target — it is pure computation, counted here only.
	snap.PayloadGenerators = len(payloads.MagicClasses())
	if all, err := payloads.GenerateAll(true); err != nil {
		return nil, fmt.Errorf("payload count: %w", err)
	} else {
		for _, list := range all {
			snap.PayloadMagic += len(list)
		}
	}
	// Vendored: safe-filtered lines actually loadable from the vendored
	// tree (plan/82 fix #11). Files the loader cannot read contribute
	// 0, so the split below stays honest about what was counted.
	snap.PayloadVendored = payloads.VendoredTotal(payloads.DefaultVendorRoot)
	snap.PayloadTotal = snap.PayloadMagic + snap.PayloadVendored
	// Tools: light count, exactly like tools.Status counts
	// (Resolve per catalog binary) but WITHOUT running repair —
	// a check must never mutate.
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return nil, err
	}
	snap.ToolsTotal = len(cat.Tools)
	for i := range cat.Tools {
		// Wave8 count labels: same buckets as tools status.
		// Linux-only entries are neither installed nor missing
		// on this OS; present = resolves on disk (update check
		// does not run each binary -- tools status verifies).
		if !cat.Tools[i].SupportsCurrentOS() {
			continue
		}
		if _, _, ok := tools.Resolve(cat.Tools[i].Binary); ok {
			snap.ToolsInstalled++
		} else {
			snap.ToolsMissing++
		}
	}
	// Binary staleness: newest .go source vs binary mtime.
	newest, err := updateNewestGoSource(".")
	if err != nil {
		return nil, err
	}
	for _, bin := range []string{"shikari", filepath.Join("dist", "shikari.exe")} {
		stale := false
		if st, err := os.Stat(bin); err != nil {
			stale = true // missing binary is always stale
		} else if !newest.IsZero() && newest.After(st.ModTime()) {
			stale = true
		}
		if bin == "shikari" {
			snap.BinaryStale = stale
		} else {
			snap.ExeStale = stale
		}
	}
	return snap, nil
}

// updateNewestGoSource returns the newest mtime of any .go file
// under root, skipping the tool-output dirs (bin/, .apt-root,
// .apt-cache, third_party, backups/) — those are data, not source.
func updateNewestGoSource(root string) (time.Time, error) {
	var newest time.Time
	skip := map[string]bool{"bin": true, ".apt-root": true, ".apt-cache": true, "third_party": true, "backups": true, ".git": true}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() != "." && skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if info, err := d.Info(); err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest, err
}

// updateLoadState reads update-state.json; ok=false when absent.
func updateLoadState() (*updateState, bool, error) {
	data, err := os.ReadFile(updateStateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var st updateState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, false, err
	}
	return &st, true, nil
}

// renameRetryRoot is the root-package twin of
// fileacl.renameRetry: bounded retry for the transient Windows
// Access-denied when concurrent writers replace one destination.
func renameRetryRoot(src, dst string) error {
	var err error
	for i := 0; i < 40; i++ {
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}

func updateSaveState(st *updateState) error {
	st.Version = 1
	st.UpdatedAt = time.Now().Format(time.RFC3339)
	st.ToolVersion = version
	st.RemoteSource = updateRemoteSourceNone
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// Random temp in the same dir + rename: the old deterministic
	// updateStateFile+".tmp" was symlink-plantable and raced
	// concurrent update runs on one fixed name.
	tf, err := os.CreateTemp(filepath.Dir(updateStateFile), ".shikari-update-state-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if _, err := tf.Write(data); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return renameRetryRoot(tmp, updateStateFile)
}

func updateStateFromSnapshot(snap *updateSnapshot) *updateState {
	return &updateState{
		Files:             snap.Files,
		BinarySHA256:      snap.BinarySHA256,
		ExeSHA256:         snap.ExeSHA256,
		PayloadGenerators: snap.PayloadGenerators,
		PayloadTotal:      snap.PayloadTotal,
		PayloadMagic:      snap.PayloadMagic,
		PayloadVendored:   snap.PayloadVendored,
		ToolsTotal:        snap.ToolsTotal,
		ToolsInstalled:    snap.ToolsInstalled,
		ToolsMissing:      snap.ToolsMissing,
		Truth:             "121/121",
		TwinConfirmed:     44,
		TwinCandidates:    70,
		TwinRejected:      0,
		TwinEndpoints:     30,
	}
}

// updateDiff lists what check-only found, in plain language.
// Empty means up to date.
func updateDiff(before *updateSnapshot, prev *updateState, havePrev bool) []string {
	var out []string
	if !havePrev {
		out = append(out, "no baseline recorded yet (update-state.json missing) — first update records it")
		return out
	}
	for _, f := range updateTrackedFiles {
		if before.Files[f] != prev.Files[f] {
			out = append(out, fmt.Sprintf("%s changed (hash differs from baseline)", f))
		}
	}
	if before.BinarySHA256 != prev.BinarySHA256 {
		out = append(out, "Linux binary changed (hash differs from baseline)")
	}
	if before.ExeSHA256 != prev.ExeSHA256 {
		out = append(out, "Windows exe changed (hash differs from baseline)")
	}
	if before.BinaryStale {
		out = append(out, "Linux binary is stale — a .go source is newer than ./shikari (rebuild available)")
	}
	if before.ExeStale {
		out = append(out, "Windows exe is stale — a .go source is newer than dist/shikari.exe (rebuild available)")
	}
	if before.PayloadGenerators != prev.PayloadGenerators {
		out = append(out, fmt.Sprintf("payload generators changed: %d now, %d at baseline", before.PayloadGenerators, prev.PayloadGenerators))
	}
	if before.PayloadTotal != prev.PayloadTotal {
		out = append(out, fmt.Sprintf("payload total changed: %d now (%d magic + %d vendored), %d at baseline", before.PayloadTotal, before.PayloadMagic, before.PayloadVendored, prev.PayloadTotal))
	}
	// Tools: an update is available only when MORE tools are missing
	// than at baseline (e.g. after a VM wipe) — the 5 permanently
	// missing tools (sqlmap: no candidate; enum4linux-ng/gowitness:
	// cannot persist; metasploit/beef-xss: unattempted — plan/71 §7)
	// are not an update; repair cannot install them.
	if before.ToolsMissing > prev.ToolsMissing || before.ToolsInstalled < prev.ToolsInstalled {
		out = append(out, fmt.Sprintf("tools regressed: %d missing now (%d installed) vs %d missing at baseline (%d installed) — repair can restore them",
			before.ToolsMissing, before.ToolsInstalled, prev.ToolsMissing, prev.ToolsInstalled))
	}
	return out
}

// updateValidateSource checks a --source dir: every file it would
// supply must parse before ANY overwrite happens. Returns the list
// of (tracked file, source path) pairs to apply.
func updateValidateSource(dir string) ([][2]string, error) {
	var pairs [][2]string
	// Brains: a source brains.json applies to BOTH copies.
	if p := filepath.Join(dir, "brains.json"); fileExists(p) {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if _, err := hunters.LoadBytes(data); err != nil {
			return nil, fmt.Errorf("source brains.json does not parse: %w", err)
		}
		pairs = append(pairs, [2]string{"hunters/brains.json", p}, [2]string{"core/hunters/brains.json", p})
	}
	for _, f := range []string{"catalog.json", "flow.json", "pipelines.json"} {
		p := filepath.Join(dir, f)
		if !fileExists(p) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, fmt.Errorf("source %s does not parse as JSON: %w", f, err)
		}
		if f == "catalog.json" {
			if _, err := tools.LoadCatalog(p); err != nil {
				return nil, fmt.Errorf("source catalog.json does not parse as a tools catalog: %w", err)
			}
		}
		pairs = append(pairs, [2]string{"tools/" + f, p})
	}
	if p := filepath.Join(dir, "registry.yaml"); fileExists(p) {
		// registry.yaml is YAML, not JSON: accept it only when it
		// still names the vendored tree (a sanity check, not a
		// full YAML parse — the loader reads it at runtime).
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(string(data), "PayloadsAllTheThings") {
			return nil, fmt.Errorf("source registry.yaml does not name the vendored PayloadsAllTheThings tree — refusing")
		}
		pairs = append(pairs, [2]string{"payloads/registry.yaml", p})
	}
	return pairs, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// updateBackup copies the tracked files + both binaries into
// backups/update-<timestamp>/ and returns the dir. It never backs
// up (and update never touches) config/scope.yaml,
// config/sessions.json or shikari.db.
func updateBackup() (string, error) {
	dir := filepath.Join("backups", "update-"+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for _, f := range updateTrackedFiles {
		if fileExists(f) {
			if err := copyFile(f, filepath.Join(dir, f)); err != nil {
				return "", err
			}
		}
	}
	if fileExists(updateStateFile) {
		if err := copyFile(updateStateFile, filepath.Join(dir, updateStateFile)); err != nil {
			return "", err
		}
	}
	if fileExists(filepath.Join("tools", "installed.json")) {
		if err := copyFile(filepath.Join("tools", "installed.json"), filepath.Join(dir, "tools", "installed.json")); err != nil {
			return "", err
		}
	}
	for _, bin := range []string{"shikari", filepath.Join("dist", "shikari.exe")} {
		if fileExists(bin) {
			if err := copyFile(bin, filepath.Join(dir, bin)); err != nil {
				return "", err
			}
		}
	}
	return dir, nil
}

// updateRestoreFile copies src over dst. For binaries it copies to
// a temp file and renames: overwriting a RUNNING executable with a
// truncating write fails with ETXTBSY ("text file busy") on Linux,
// while rename replaces the directory entry and the running process
// keeps its old inode (caught live by the first update run — the
// rollback itself failed on it).
func updateRestoreFile(src, dst string, isBinary bool) error {
	if !isBinary {
		return copyFile(src, dst)
	}
	// Random temp in dst's dir + rename (same filesystem, so the
	// rename stays atomic): the old deterministic
	// dst+".update-tmp" was symlink-plantable -- a planted link
	// would redirect the restored-binary write -- and raced
	// concurrent restores on one fixed name.
	tf, err := os.CreateTemp(filepath.Dir(dst), ".shikari-update-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	tf.Close()
	defer os.Remove(tmp)
	if err := copyFile(src, tmp); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := renameRetryRoot(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// updateFirstLines caps subprocess output in error messages so one
// noisy step cannot dump tens of KB into the report.
func updateFirstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = append(lines[:n], fmt.Sprintf("... (%d more lines)", len(lines)-n))
	}
	return strings.Join(lines, "\n")
}

// updateGoSourceFiles lists every .go file in the repo's Go
// packages (non-recursive per dir). gofmt MUST be given FILES:
// given a directory it recurses, and the repo root dir recurses
// into .apt-root's third-party .go files (Guile bytecode,
// exploit PoCs) which gofmt cannot parse at all — that is what
// broke the first two live runs. Files from `go list` package
// dirs can never be under .apt-root (go ignores dot-dirs).
func updateGoSourceFiles(goBin string) ([]string, error) {
	dirs, err := updateGoPackageDirs(goBin)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no Go source files found in package dirs")
	}
	return files, nil
}

// updateCountTestResults counts `go test` package result lines.
// Lines are `ok  \t<package>\t<time>` and `FAIL\t<package>` — the
// count must match on the LINE PREFIX: "\tok " never matches
// (nothing precedes "ok" on the line), which is how the first live
// run reported "(0 packages ok, 0 FAIL)" for a 91-package pass.
func updateCountTestResults(out string) (okCount, failCount int) {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "ok\t") || strings.HasPrefix(line, "ok ") {
			okCount++
		}
		if strings.HasPrefix(line, "FAIL") {
			failCount++
		}
	}
	return okCount, failCount
}

// updateGoPackageDirs lists the repo's Go package dirs
// (`go list ./...`). go ignores dot-dirs, so .apt-root never
// appears here.
func updateGoPackageDirs(goBin string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := updateRun(ctx, ".", goBin, "list", "-f", "{{.Dir}}", "./...")
	if err != nil {
		return nil, fmt.Errorf("go list ./...: %v\n%s", err, updateFirstLines(out, 10))
	}
	seen := map[string]bool{}
	var dirs []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		dirs = append(dirs, line)
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("go list ./... returned no package dirs")
	}
	return dirs, nil
}

// updateRollback restores tracked files + binaries from the backup
// dir. Tools/manifest changes from repair are NOT rolled back:
// installing a missing tool is additive, never a regression.
func updateRollback(backupDir string) error {
	for _, f := range updateTrackedFiles {
		src := filepath.Join(backupDir, f)
		if fileExists(src) {
			if err := copyFile(src, f); err != nil {
				return err
			}
		}
	}
	for _, bin := range []string{"shikari", filepath.Join("dist", "shikari.exe")} {
		src := filepath.Join(backupDir, bin)
		if fileExists(src) {
			if err := updateRestoreFile(src, bin, true); err != nil {
				return err
			}
		}
	}
	return nil
}

var truthLineRe = regexp.MustCompile(`H60 truth: (\d+)/(\d+) hunters implemented`)

// updateLdflags is the -ldflags value for update rebuilds: it
// stamps version/commit/date into the rebuilt binary (wave-2
// Worker L) instead of producing another anonymous
// "0.1.0-phase0 / dev (unknown)" build. Ship builds use the same
// shape with the release version, e.g.
// -ldflags "-s -w -X main.version=0.117.0 -X main.buildCommit=<sha> -X main.buildDate=<rfc3339>".
func updateLdflags(ver, commit, date string) string {
	return fmt.Sprintf("-s -w -X main.version=%s -X main.buildCommit=%s -X main.buildDate=%s", ver, commit, date)
}

// updateRunTruth runs ./shikari truth in the repo root and parses
// the H60 line. It must be run against the CURRENT binary on disk
// (after any rebuild), so it is a subprocess, not an in-process call.
// Since wave-2 Worker L, truth exits nonzero when H55 references
// are found (or the plan is missing); the H60 counts are still
// parsed and returned alongside the error so the verify gate
// fails with the truth output, not a bare "no H60 line".
func updateRunTruth() (covered, total int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, runErr := updateRun(ctx, ".", "./shikari", "truth")
	m := truthLineRe.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, fmt.Errorf("shikari truth output did not contain an H60 line (err=%v):\n%s", runErr, out)
	}
	fmt.Sscanf(m[1], "%d", &covered)
	fmt.Sscanf(m[2], "%d", &total)
	if runErr != nil {
		return covered, total, fmt.Errorf("shikari truth failed: %v\n%s", runErr, out)
	}
	return covered, total, nil
}

// updateRunTwinGate runs the twin auto gate exactly as the final
// tests do (plan/60 §3.2, plan/70): fresh dir, auto starts its own
// twin server (never pre-start one), payloads OFF, --no-ai. Returns
// confirmed/candidates/rejected/endpoints from auto-summary.json.
func updateRunTwinGate(port int) (confirmed, candidates, rejected, endpoints int, err error) {
	home, herr := os.UserHomeDir()
	if herr != nil {
		return 0, 0, 0, 0, herr
	}
	gateDir := filepath.Join(home, ".twin-gate-update")
	_ = os.RemoveAll(gateDir)
	if err := os.MkdirAll(gateDir, 0o755); err != nil {
		return 0, 0, 0, 0, err
	}
	// Pick a free port: the requested one, else the next two.
	usePort := 0
	for _, p := range []int{port, port + 1, port + 2} {
		if p > 65535 {
			break
		}
		if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 2*time.Second); derr != nil {
			usePort = p
			break
		} else {
			c.Close()
		}
	}
	if usePort == 0 {
		return 0, 0, 0, 0, fmt.Errorf("twin gate: ports %d-%d all busy", port, port+2)
	}
	targetsFile := filepath.Join(gateDir, "targets.txt")
	if err := os.WriteFile(targetsFile, []byte(fmt.Sprintf("127.0.0.1:%d\n", usePort)), 0o644); err != nil {
		return 0, 0, 0, 0, err
	}
	outDir := filepath.Join(gateDir, "auto-out")
	fmt.Printf("update verify: twin gate on 127.0.0.1:%d (fresh dir %s, payloads OFF, --no-ai)\n", usePort, gateDir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	out, err := updateRun(ctx, ".", "./shikari", "auto", "--targets", targetsFile, "--safe", "--no-ai", "--out", outDir)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("twin auto run failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "auto-summary.json"))
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("twin auto-summary.json unreadable: %w", err)
	}
	var summary struct {
		Targets []struct {
			Endpoints  int    `json:"endpoints"`
			Candidates int    `json:"candidates"`
			Confirmed  int    `json:"confirmed"`
			Rejected   int    `json:"rejected"`
			Status     string `json:"status"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("twin auto-summary.json does not parse: %w", err)
	}
	if len(summary.Targets) == 0 {
		return 0, 0, 0, 0, fmt.Errorf("twin auto-summary.json has no targets")
	}
	t := summary.Targets[0]
	if t.Status != "done" {
		return 0, 0, 0, 0, fmt.Errorf("twin target status %q, not done", t.Status)
	}
	return t.Confirmed, t.Candidates, t.Rejected, t.Endpoints, nil
}

// cmdUpdateLocal is the legacy local-state updater (plan/77),
// reached via `shikari update --local` or its historic flags.
// Bare `shikari update` is the GitHub release update
// (cmd_github_update.go).
func cmdUpdateLocal(args []string) error {
	dryRun := hasFlag(args, "--dry-run")
	checkOnly := hasFlag(args, "--check-only")
	rebuildFlag := hasFlag(args, "--rebuild")
	payloadsFlag := hasFlag(args, "--payloads")
	// --safe is the default and always on: there is no unsafe mode.
	_ = hasFlag(args, "--safe")
	sourceDir := flagVal(args, "--source", "")
	twinPort, err := flagIntErr(args, "--port", 12805)
	if err != nil {
		return err
	}
	if dryRun && checkOnly {
		return fmt.Errorf("update: --dry-run and --check-only cannot be combined")
	}
	if sourceDir != "" {
		if st, err := os.Stat(sourceDir); err != nil || !st.IsDir() {
			return fmt.Errorf("update: --source %q is not a readable directory", sourceDir)
		}
	}

	fmt.Println("update: remote source: " + updateRemoteSourceNone)
	goBin, gofmtBin, err := updateGoToolchain()
	if err != nil {
		return err
	}
	before, err := updateSnapshotNow()
	if err != nil {
		return err
	}
	prev, havePrev, err := updateLoadState()
	if err != nil {
		return err
	}
	diff := updateDiff(before, prev, havePrev)

	if checkOnly {
		fmt.Printf("update check: %d tracked files, %d payload generators (%d payloads: %d magic + %d vendored), tools %d catalog total = %d present-on-disk (resolve only; `tools status` verifies each runs) + %d missing (this OS) + %d linux-only\n",
			len(updateTrackedFiles), before.PayloadGenerators, before.PayloadTotal, before.PayloadMagic, before.PayloadVendored, before.ToolsTotal, before.ToolsInstalled, before.ToolsMissing, before.ToolsTotal-before.ToolsInstalled-before.ToolsMissing)
		if before.BinaryStale {
			fmt.Println("update check: Linux binary stale (source newer)")
		}
		if before.ExeStale {
			fmt.Println("update check: Windows exe stale (source newer)")
		}
		if len(diff) == 0 {
			fmt.Println("update check: UP TO DATE — nothing to update")
			return nil
		}
		fmt.Println("update check: UPDATES AVAILABLE:")
		for _, d := range diff {
			fmt.Printf("  - %s\n", d)
		}
		// Exit 2 signals "updates available" to a cron watcher
		// without treating it as an error. main() maps it via
		// the sentinel below.
		return errUpdateAvailable
	}

	// Validate the --source dir BEFORE any mutation.
	var sourcePairs [][2]string
	if sourceDir != "" {
		sourcePairs, err = updateValidateSource(sourceDir)
		if err != nil {
			return err
		}
		if len(sourcePairs) == 0 {
			fmt.Printf("update: --source %s holds no recognised update files (brains.json, catalog.json, flow.json, pipelines.json, registry.yaml) — nothing to apply from it\n", sourceDir)
		}
	}

	if dryRun {
		fmt.Println("update dry-run: NO changes will be made. Planned actions:")
		if len(sourcePairs) > 0 {
			seen := map[string]bool{}
			for _, p := range sourcePairs {
				if !seen[p[0]] {
					seen[p[0]] = true
					fmt.Printf("  - apply %s from --source\n", p[0])
				}
			}
		}
		if before.ToolsMissing > 0 {
			fmt.Printf("  - repair tools: %d missing (bounded passes, recorded sources only)\n", before.ToolsMissing)
		}
		if before.BinaryStale || rebuildFlag || len(sourcePairs) > 0 {
			fmt.Println("  - rebuild ./shikari + dist/shikari.exe")
		}
		fmt.Println("  - self-verify: gofmt, go vet, go build, shikari truth, go test ./..., twin gate (44/70/0)")
		if len(diff) == 0 && len(sourcePairs) == 0 {
			fmt.Println("  (nothing to change — already up to date)")
		}
		return nil
	}

	// ---- Apply mode: backup first, then mutate. ----
	backupDir, err := updateBackup()
	if err != nil {
		return fmt.Errorf("update: backup failed, refusing to change anything: %w", err)
	}
	fmt.Printf("update: backup written to %s (tracked files + both binaries; scope.yaml, sessions.json, shikari.db never touched)\n", backupDir)
	rolledBack := false
	fail := func(step string, err error) error {
		fmt.Printf("update: %s FAILED: %s\n", step, core.Redact(err.Error()))
		fmt.Println("update: rolling back to the backup (tracked files + binaries; installed tools stay installed)")
		if rerr := updateRollback(backupDir); rerr != nil {
			return fmt.Errorf("update: %s failed AND rollback failed (%v) — backup is in %s, restore it by hand", step, rerr, backupDir)
		}
		rolledBack = true
		if cov, tot, terr := updateRunTruth(); terr != nil {
			fmt.Printf("update: post-rollback truth check failed: %s\n", core.Redact(terr.Error()))
		} else {
			fmt.Printf("update: post-rollback truth: %d/%d\n", cov, tot)
		}
		// Record the rollback in the state file so the next
		// check does not claim the failed update landed.
		if st, _, lerr := updateLoadState(); lerr == nil && st != nil {
			st.RolledBack = true
			_ = updateSaveState(st)
		}
		return fmt.Errorf("update: %s failed — rolled back to the pre-update state (backup %s)", step, backupDir)
	}
	_ = rolledBack

	// 1. Apply --source files (validated already). Payload content
	// needs --payloads as well — without it, a source registry.yaml
	// is applied (it is metadata) but no payload file is replaced;
	// there are no payload CONTENT files in the tracked set, so
	// this is enforced by construction: the only payload file
	// tracked is registry.yaml, and it changes only with --payloads.
	brainsChanged := false
	if len(sourcePairs) > 0 {
		for _, p := range sourcePairs {
			if p[0] == "payloads/registry.yaml" && !payloadsFlag {
				fmt.Println("update: source registry.yaml skipped — payload changes need --payloads")
				continue
			}
			if err := copyFile(p[1], p[0]); err != nil {
				return fail("apply --source file "+p[0], err)
			}
			fmt.Printf("update: applied %s from --source\n", p[0])
			if strings.HasSuffix(p[0], "brains.json") {
				brainsChanged = true
			}
		}
	}

	// 2. Tools: repair passes until nothing more is repaired
	// (max 3 passes — each pass is bounded 10 repairs / 10 min).
	// Repair only reinstalls from recorded sources; the 5
	// permanently missing tools stay missing (plan/71 §7).
	totalRepaired, totalFailed, totalDeferred := 0, 0, 0
	for pass := 1; pass <= 3; pass++ {
		rep, err := tools.Repair(tools.DefaultRepairOptions())
		if err != nil {
			return fail("tools repair", err)
		}
		fmt.Println("update: " + tools.RepairLine(rep))
		for _, o := range rep.Outcomes {
			fmt.Printf("  %s %s (%s): %s\n", o.Action, o.Name, o.Method, o.Detail)
		}
		totalRepaired += rep.Repaired
		totalFailed += rep.Failed
		totalDeferred += rep.Deferred
		if rep.Missing == 0 || rep.Repaired == 0 {
			break
		}
	}
	if totalFailed > 0 {
		fmt.Printf("update: tools repair had %d failure(s) — continuing to verify; a failed repair is not a rollback trigger (the tools were already missing)\n", totalFailed)
	}

	// 3. Rebuild both binaries when the source is newer, when
	// --rebuild was given, or when brains changed (the new brains
	// are embedded — without a rebuild the binary keeps the old
	// ones). A rebuild also follows any --source catalog change
	// (the catalog is embedded too).
	needRebuild := rebuildFlag || before.BinaryStale || before.ExeStale || brainsChanged
	if len(sourcePairs) > 0 {
		needRebuild = true
	}
	rebuilt := false
	if needRebuild {
		ldflags := updateLdflags(version, buildCommit, time.Now().UTC().Format(time.RFC3339))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		out, err := updateRun(ctx, ".", goBin, "build", "-trimpath", "-ldflags", ldflags, "-o", "shikari", ".")
		cancel()
		if err != nil {
			return fail("rebuild Linux binary", fmt.Errorf("%v\n%s", err, out))
		}
		// Windows exe: GOOS/GOARCH/CGO_ENABLED go on the command
		// env (updateRun does not take extra env), with the same
		// flags as the handover build (plan/74 §2).
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Minute)
		cmd := exec.CommandContext(ctx2, goBin, "build", "-trimpath", "-ldflags", ldflags, "-o", filepath.Join("dist", "shikari.exe"), ".")
		cmd.Dir = "."
		cmd.Env = append(updateGoEnv(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		out2, err := cmd.CombinedOutput()
		cancel2()
		if err != nil {
			return fail("rebuild Windows exe", fmt.Errorf("%v\n%s", err, out2))
		}
		if !updateIsPE(filepath.Join("dist", "shikari.exe")) {
			return fail("rebuild Windows exe", fmt.Errorf("dist/shikari.exe has no PE (MZ) header after cross-compile"))
		}
		rebuilt = true
		fmt.Println("update: rebuilt ./shikari + dist/shikari.exe")
	} else {
		fmt.Println("update: binaries current (no source newer than the binaries) — no rebuild")
	}

	// 4. Self-verify, in order. ANY regression rolls back.
	// 4a. gofmt on the repo's Go source FILES (see
	// updateGoSourceFiles — directories recurse into .apt-root).
	{
		files, ferr := updateGoSourceFiles(goBin)
		if ferr != nil {
			return fail("gofmt", ferr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		args := append([]string{"-l"}, files...)
		out, err := updateRun(ctx, ".", gofmtBin, args...)
		cancel()
		if err != nil {
			return fail("gofmt", fmt.Errorf("%v\n%s", err, updateFirstLines(out, 10)))
		}
		if strings.TrimSpace(out) != "" {
			return fail("gofmt", fmt.Errorf("unformatted repo source files:\n%s", updateFirstLines(out, 10)))
		}
		fmt.Println("update verify: gofmt clean")
	}
	// 4b. go vet + go build.
	{
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		out, err := updateRun(ctx, ".", goBin, "vet", "./...")
		cancel()
		if err != nil {
			return fail("go vet", fmt.Errorf("%v\n%s", err, out))
		}
		fmt.Println("update verify: go vet clean")
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Minute)
		out, err = updateRun(ctx2, ".", goBin, "build", "./...")
		cancel2()
		if err != nil {
			return fail("go build", fmt.Errorf("%v\n%s", err, out))
		}
		fmt.Println("update verify: go build OK")
	}
	// 4c. truth on the (possibly rebuilt) binary.
	cov, tot, err := updateRunTruth()
	if err != nil {
		return fail("truth", err)
	}
	fmt.Printf("update verify: truth %d/%d\n", cov, tot)
	if cov != 121 || tot != 121 {
		return fail("truth", fmt.Errorf("regression: truth %d/%d, expected 121/121", cov, tot))
	}
	// 4d. Full test suite (log kept in update-test.log).
	{
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		out, err := updateRun(ctx, ".", goBin, "test", "-count=1", "./...")
		cancel()
		_ = os.WriteFile("update-test.log", []byte(out), 0o644)
		if err != nil {
			return fail("go test ./...", fmt.Errorf("%v (full output in update-test.log)", err))
		}
		okCount, failCount := updateCountTestResults(out)
		fmt.Printf("update verify: go test ./... PASS (%d packages ok, %d FAIL)\n", okCount, failCount)
		if failCount > 0 {
			return fail("go test ./...", fmt.Errorf("%d package(s) FAIL (see update-test.log)", failCount))
		}
	}
	// 4e. Twin gate: exact numbers, payloads OFF.
	conf, cands, rej, eps, err := updateRunTwinGate(twinPort)
	if err != nil {
		return fail("twin gate", err)
	}
	fmt.Printf("update verify: twin gate %d confirmed / %d candidates / %d rejected, %d endpoints\n", conf, cands, rej, eps)
	if conf != 44 || cands != 70 || rej != 0 || eps != 30 {
		return fail("twin gate", fmt.Errorf("regression: twin gate %d/%d/%d/%d, expected 44/70/0/30 (confirmed/candidates/rejected/endpoints)", conf, cands, rej, eps))
	}

	// ---- All green: record the new baseline. ----
	after, err := updateSnapshotNow()
	if err != nil {
		return fail("final snapshot", err)
	}
	st := updateStateFromSnapshot(after)
	st.RolledBack = false
	if err := updateSaveState(st); err != nil {
		return fmt.Errorf("update: verify passed but the state file could not be written: %w", err)
	}

	// ---- Before/after summary. ----
	fmt.Println()
	fmt.Println("update: DONE — all checks green, no rollback.")
	fmt.Println("update summary (before -> after):")
	short := func(s string) string {
		if len(s) > 12 {
			return s[:12] + "…"
		}
		return s
	}
	fmt.Printf("  binary ./shikari:      %s -> %s%s\n", short(before.BinarySHA256), short(after.BinarySHA256), rebuiltSuffix(rebuilt))
	fmt.Printf("  exe dist/shikari.exe:  %s -> %s%s\n", short(before.ExeSHA256), short(after.ExeSHA256), rebuiltSuffix(rebuilt))
	for _, f := range updateTrackedFiles {
		mark := ""
		if before.Files[f] != after.Files[f] {
			mark = " (changed)"
		}
		fmt.Printf("  %-24s %s -> %s%s\n", f, short(before.Files[f]), short(after.Files[f]), mark)
	}
	fmt.Printf("  payload generators:    %d -> %d\n", before.PayloadGenerators, after.PayloadGenerators)
	fmt.Printf("  payload total:         %d -> %d (%d magic + %d vendored)\n", before.PayloadTotal, after.PayloadTotal, after.PayloadMagic, after.PayloadVendored)
	fmt.Printf("  tools:                 %d installed / %d missing -> %d installed / %d missing (repair: %d repaired, %d failed, %d deferred)\n",
		before.ToolsInstalled, before.ToolsMissing, after.ToolsInstalled, after.ToolsMissing, totalRepaired, totalFailed, totalDeferred)
	fmt.Printf("  truth:                 %d/%d\n", cov, tot)
	fmt.Printf("  twin gate:             %d confirmed / %d candidates / %d rejected, %d endpoints\n", conf, cands, rej, eps)
	fmt.Printf("  rollback:              none (backup kept in %s)\n", backupDir)
	fmt.Println("update: remote source: " + updateRemoteSourceNone)
	return nil
}

// updateIsPE reports whether the file starts with the MZ header.
func updateIsPE(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 'M' && magic[1] == 'Z'
}

// errUpdateAvailable is the sentinel for --check-only "updates
// available". main() maps it to exit code 2 (not an error).
var errUpdateAvailable = fmt.Errorf("updates available")

func rebuiltSuffix(rebuilt bool) string {
	if rebuilt {
		return " (rebuilt)"
	}
	return ""
}
