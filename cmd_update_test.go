package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestUpdateDiffNoBaseline(t *testing.T) {
	snap := &updateSnapshot{Files: map[string]string{}, PayloadGenerators: 32}
	diff := updateDiff(snap, nil, false)
	if len(diff) != 1 || !strings.Contains(diff[0], "no baseline") {
		t.Fatalf("expected one no-baseline entry, got %v", diff)
	}
}

func TestUpdateDiffUpToDate(t *testing.T) {
	snap := &updateSnapshot{
		Files:             map[string]string{"hunters/brains.json": "aaa"},
		BinarySHA256:      "b1",
		ExeSHA256:         "e1",
		PayloadGenerators: 32,
		PayloadTotal:      13322,
		ToolsTotal:        253,
		ToolsInstalled:    248,
		ToolsMissing:      5,
	}
	prev := &updateState{
		Files:             map[string]string{"hunters/brains.json": "aaa"},
		BinarySHA256:      "b1",
		ExeSHA256:         "e1",
		PayloadGenerators: 32,
		PayloadTotal:      13322,
		ToolsTotal:        253,
		ToolsInstalled:    248,
		ToolsMissing:      5,
	}
	if diff := updateDiff(snap, prev, true); len(diff) != 0 {
		t.Fatalf("expected no diff, got %v", diff)
	}
}

func TestUpdateDiffStaleBinaryAndChangedFile(t *testing.T) {
	snap := &updateSnapshot{
		Files:             map[string]string{"tools/catalog.json": "new"},
		BinarySHA256:      "b1",
		ExeSHA256:         "e1",
		BinaryStale:       true,
		PayloadGenerators: 32,
		PayloadTotal:      13322,
		ToolsInstalled:    248,
		ToolsMissing:      5,
	}
	prev := &updateState{
		Files:             map[string]string{"tools/catalog.json": "old"},
		BinarySHA256:      "b1",
		ExeSHA256:         "e1",
		PayloadGenerators: 32,
		PayloadTotal:      13322,
		ToolsInstalled:    248,
		ToolsMissing:      5,
	}
	diff := updateDiff(snap, prev, true)
	joined := strings.Join(diff, "\n")
	if !strings.Contains(joined, "tools/catalog.json changed") {
		t.Fatalf("expected catalog change in diff, got %v", diff)
	}
	if !strings.Contains(joined, "stale") {
		t.Fatalf("expected stale-binary entry in diff, got %v", diff)
	}
}

func TestUpdateDiffPermanentMissingIsNotAnUpdate(t *testing.T) {
	// The 5 permanently missing tools (plan/71 §7) must NOT make
	// --check-only report "updates available" forever.
	snap := &updateSnapshot{
		Files: map[string]string{}, PayloadGenerators: 32,
		ToolsInstalled: 248, ToolsMissing: 5,
	}
	prev := &updateState{
		Files: map[string]string{}, PayloadGenerators: 32,
		ToolsInstalled: 248, ToolsMissing: 5,
	}
	if diff := updateDiff(snap, prev, true); len(diff) != 0 {
		t.Fatalf("5 permanently missing tools must not be a diff, got %v", diff)
	}
	// But MORE missing than baseline (e.g. after a VM wipe) is.
	snap.ToolsInstalled, snap.ToolsMissing = 200, 53
	if diff := updateDiff(snap, prev, true); len(diff) == 0 {
		t.Fatal("regressed tools must be a diff")
	}
}

func TestUpdateValidateSource(t *testing.T) {
	dir := t.TempDir()
	// Empty dir: no recognised files, no error.
	pairs, err := updateValidateSource(dir)
	if err != nil || len(pairs) != 0 {
		t.Fatalf("empty source: pairs=%v err=%v", pairs, err)
	}
	// Bad brains.json is rejected.
	if err := os.WriteFile(filepath.Join(dir, "brains.json"), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := updateValidateSource(dir); err == nil {
		t.Fatal("bad brains.json must be rejected")
	}
	// Valid brains.json is accepted for both copies. The registry
	// validator requires the full 121-hunter set, so the fixture
	// is the repo's own brains.json (the test runs from the repo
	// root), not a hand-written minimal one.
	realBrains, err := os.ReadFile(filepath.Join("hunters", "brains.json"))
	if err != nil {
		t.Skipf("needs repo root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "brains.json"), realBrains, 0o644); err != nil {
		t.Fatal(err)
	}
	pairs, err = updateValidateSource(dir)
	if err != nil {
		t.Fatalf("valid brains.json rejected: %v", err)
	}
	if len(pairs) != 2 {
		t.Fatalf("expected 2 brains pairs (both copies), got %v", pairs)
	}
	// Bad catalog.json is rejected.
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := updateValidateSource(dir); err == nil {
		t.Fatal("bad catalog.json must be rejected")
	}
	// registry.yaml without the vendored-tree marker is rejected.
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), []byte(`{"version":1,"tools":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "registry.yaml"), []byte("vendor: nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := updateValidateSource(dir); err == nil {
		t.Fatal("registry.yaml without the PAT marker must be rejected")
	}
}

func TestUpdateBackupRollbackRoundTrip(t *testing.T) {
	// Run inside a temp dir shaped like a minimal repo root.
	root := t.TempDir()
	t.Chdir(root)
	for _, f := range []string{"hunters/brains.json", "core/hunters/brains.json", "tools/catalog.json", "tools/flow.json", "tools/pipelines.json", "payloads/registry.yaml"} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("original-"+f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile("shikari", []byte("binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	backupDir, err := updateBackup()
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	// Mutate everything, then roll back.
	for _, f := range updateTrackedFiles {
		if err := os.WriteFile(f, []byte("MUTATED"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile("shikari", []byte("binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := updateRollback(backupDir); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	for _, f := range updateTrackedFiles {
		got, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "original-"+f {
			t.Fatalf("%s: got %q, want original", f, got)
		}
	}
	got, _ := os.ReadFile("shikari")
	if string(got) != "binary-v1" {
		t.Fatalf("binary: got %q, want binary-v1", got)
	}
	// Protected files are never in the backup: scope, sessions, db.
	for _, f := range []string{"config/scope.yaml", "config/sessions.json", "shikari.db"} {
		if _, err := os.Stat(filepath.Join(backupDir, f)); !os.IsNotExist(err) {
			t.Fatalf("backup must never contain %s", f)
		}
	}
}

func TestUpdateNewestGoSourceSkipsDataDirs(t *testing.T) {
	root := t.TempDir()
	// A .go file under bin/ (tool output) must not count as source.
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "tool.go"), []byte("package main"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main"), 0o644); err != nil {
		t.Fatal(err)
	}
	newest, err := updateNewestGoSource(root)
	if err != nil {
		t.Fatal(err)
	}
	if newest.IsZero() {
		t.Fatal("expected a newest source time")
	}
}

func TestUpdateStateSaveLoadRoundTrip(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	st := &updateState{
		Files:             map[string]string{"tools/catalog.json": "abc"},
		BinarySHA256:      "b1",
		PayloadGenerators: 32,
		PayloadTotal:      13322,
		ToolsTotal:        253,
		ToolsInstalled:    248,
		ToolsMissing:      5,
		Truth:             "121/121",
		TwinConfirmed:     44,
	}
	if err := updateSaveState(st); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, ok, err := updateLoadState()
	if err != nil || !ok {
		t.Fatalf("load: ok=%v err=%v", ok, err)
	}
	if loaded.Files["tools/catalog.json"] != "abc" || loaded.TwinConfirmed != 44 || loaded.RemoteSource != updateRemoteSourceNone {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}
}

func TestUpdateIsPE(t *testing.T) {
	dir := t.TempDir()
	pe := filepath.Join(dir, "a.exe")
	if err := os.WriteFile(pe, []byte{'M', 'Z', 0, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	if !updateIsPE(pe) {
		t.Fatal("MZ file must be detected as PE")
	}
	elf := filepath.Join(dir, "a")
	if err := os.WriteFile(elf, []byte{0x7f, 'E', 'L', 'F'}, 0o644); err != nil {
		t.Fatal(err)
	}
	if updateIsPE(elf) {
		t.Fatal("ELF file must not be detected as PE")
	}
}

func TestUpdateGoToolchainIsCanonical(t *testing.T) {
	// The repo's canonical toolchain is ~/workspace/go/bin/go
	// (go1.27.1); /usr/bin/go is 1.22.2 and must NOT be used —
	// it builds a different binary for the same source.
	// On Windows the canonical toolchain is the Windows install
	// (C:\Program Files\Go\bin\go.exe, go1.26.3); there is no
	// ~/workspace/go. (plan/81)
	goBin, gofmtBin, err := updateGoToolchain()
	if err != nil {
		t.Fatalf("toolchain: %v", err)
	}
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(strings.ToLower(goBin), "go.exe") {
			t.Fatalf("go binary = %s, want a go.exe toolchain on Windows", goBin)
		}
		if _, err := os.Stat(goBin); err != nil {
			t.Fatalf("go binary missing: %v", err)
		}
		if _, err := exec.LookPath("gofmt"); err != nil {
			t.Fatalf("gofmt missing from PATH: %v", err)
		}
		return
	}
	if goBin != filepath.Join(os.Getenv("HOME"), "workspace", "go", "bin", "go") {
		t.Fatalf("go binary = %s, want the canonical ~/workspace/go/bin/go", goBin)
	}
	if _, err := os.Stat(gofmtBin); err != nil {
		t.Fatalf("gofmt binary missing: %v", err)
	}
}

func TestUpdateRestoreRunningBinary(t *testing.T) {
	// Regression test for the first live run: updateRollback
	// failed with ETXTBSY ("text file busy") because copyFile
	// truncates the running ./shikari binary. The fix copies to
	// a temp file and renames, which works on a running binary.
	sleepBin := "/bin/sleep"
	if _, err := os.Stat(sleepBin); err != nil {
		t.Skip("no /bin/sleep on this machine")
	}
	dir := t.TempDir()
	prog := filepath.Join(dir, "prog")
	orig, err := os.ReadFile(sleepBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prog, orig, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(prog, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	// A truncating write over a running binary must fail (this
	// is the old behaviour — proving the test setup is real).
	if err := copyFile(sleepBin, prog); err == nil {
		t.Fatal("expected a truncating write over a running binary to fail (ETXTBSY)")
	}
	// The rename-based restore must succeed and replace the bytes.
	backup := filepath.Join(dir, "backup")
	if err := os.WriteFile(backup, []byte("replacement"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := updateRestoreFile(backup, prog, true); err != nil {
		t.Fatalf("restore over a running binary: %v", err)
	}
	got, err := os.ReadFile(prog)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "replacement" {
		t.Fatalf("restored bytes = %q, want replacement", got)
	}
	// The old process must still be alive on its old inode.
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("running process died after restore: %v", err)
	}
}

func TestUpdateGoSourceFilesExcludeDataDirs(t *testing.T) {
	goBin, _, err := updateGoToolchain()
	if err != nil {
		t.Fatal(err)
	}
	files, err := updateGoSourceFiles(goBin)
	if err != nil {
		t.Skipf("needs repo root: %v", err)
	}
	if len(files) < 100 {
		t.Fatalf("expected 100+ Go source files, got %d", len(files))
	}
	for _, f := range files {
		if strings.Contains(f, ".apt-root") || strings.Contains(f, "/bin/") || strings.Contains(f, "third_party") {
			t.Fatalf("source file %q must not be under a data dir", f)
		}
		if !strings.HasSuffix(f, ".go") {
			t.Fatalf("source file %q must end in .go", f)
		}
	}
}

func TestUpdateGoPackageDirsExcludeDataDirs(t *testing.T) {
	goBin, _, err := updateGoToolchain()
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := updateGoPackageDirs(goBin)
	if err != nil {
		t.Skipf("needs repo root: %v", err)
	}
	if len(dirs) < 10 {
		t.Fatalf("expected 10+ package dirs, got %d", len(dirs))
	}
	for _, d := range dirs {
		if strings.Contains(d, ".apt-root") || strings.Contains(d, "/bin/") || strings.Contains(d, "third_party") {
			t.Fatalf("package dir %q must not be a data dir", d)
		}
	}
}

func TestUpdateCountTestResults(t *testing.T) {
	// Regression: the first live run counted "\tok " / "\tFAIL"
	// and reported "(0 packages ok, 0 FAIL)" for a real 91/0 pass.
	out := "ok  \tshikari\t1.2s\nok  \tshikari/tools\t271.2s\n?   \tshikari/none\t[no test files]\nFAIL\tshikari/broken\n--- FAIL: TestX (0.00s)\n"
	okCount, failCount := updateCountTestResults(out)
	if okCount != 2 {
		t.Fatalf("ok = %d, want 2", okCount)
	}
	if failCount != 1 {
		t.Fatalf("FAIL = %d, want 1", failCount)
	}
}

func TestPayloadGeneratorCountIs32(t *testing.T) {
	// Guards the update baseline: the command records 32 generators.
	snap, err := updateSnapshotNow()
	if err != nil {
		// Snapshot needs the repo root (catalog + payloads); when
		// run from another cwd it fails — skip, the live run
		// covers it.
		t.Skipf("snapshot needs repo root: %v", err)
	}
	if snap.PayloadGenerators != 32 {
		t.Fatalf("generators = %d, want 32", snap.PayloadGenerators)
	}
	if snap.PayloadTotal < 10000 {
		t.Fatalf("payload total = %d, want 10000+", snap.PayloadTotal)
	}
}
