package tools

// NEXT35 install interrupt .part partial proofs: started
// entry + .part appearing during the killed download is
// reconciled on read with real path+size; a finished
// failure persists partial/failed with the real wajah
// (RecordInstallFailed now has a caller in Install).

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func next35InstallEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	t.Setenv("SHIKARI_INSTALL_STATE", filepath.Join(dir, "install-state.json"))
	return dir
}

func TestNext35InstallInterruptPartialReconciledOnRead(t *testing.T) {
	dir := next35InstallEnv(t)
	// Human Ctrl-C shape: started entry persisted BEFORE the
	// download (part_path empty), .part created mid-download,
	// process killed before any outcome write.
	if err := RecordInstallStarted("katana"); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(dir, ".downloads", "katana_1.9.0_linux_amd64.zip.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, make([]byte, 54321), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := LoadInstallState()
	if len(entries) != 1 || entries[0].State != "partial" {
		t.Fatalf("entries=%+v want 1 partial", entries)
	}
	if entries[0].PartPath != part {
		t.Fatalf("part_path=%q want reconciled %q", entries[0].PartPath, part)
	}
	if !strings.Contains(entries[0].Detail, part) ||
		!strings.Contains(entries[0].Detail, "re-run to resume") {
		t.Fatalf("detail must name resume file: %q", entries[0].Detail)
	}
}

func TestNext35RecordInstallFailedPartialVsFailed(t *testing.T) {
	dir := next35InstallEnv(t)
	part := filepath.Join(dir, ".downloads", "nuclei_3.0_linux_amd64.zip.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, make([]byte, 999), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RecordInstallFailed("nuclei", errors.New("download nuclei: connection reset")); err != nil {
		t.Fatal(err)
	}
	if err := RecordInstallFailed("subfinder", errors.New("download subfinder: HTTP 403")); err != nil {
		t.Fatal(err)
	}
	byName := map[string]InstallStateEntry{}
	for _, e := range LoadInstallState() {
		byName[e.Name] = e
	}
	if byName["nuclei"].State != "partial" || byName["nuclei"].PartPath != part ||
		!strings.Contains(byName["nuclei"].Detail, "connection reset") {
		t.Fatalf("nuclei must be partial with wajah+part: %+v", byName["nuclei"])
	}
	if byName["subfinder"].State != "failed" || byName["subfinder"].PartPath != "" {
		t.Fatalf("subfinder must be failed no part: %+v", byName["subfinder"])
	}
}
