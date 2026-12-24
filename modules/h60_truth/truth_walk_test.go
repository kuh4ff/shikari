package h60_truth

// Wave-2 Worker L: truth walk regression tests.
//   - The H55 self/loader exclusions must match on Windows too
//     (filepath.WalkDir yields backslash paths there; a forward-
//     slash HasSuffix never matched, so truth.go flagged itself
//     x5 and the payloads loader x1).
//   - The walk must skip runtime/binary trees (dist, sessions,
//     runs, ...) so `truth` from the installed home finishes
//     instead of walking hundreds of MB of session/run data.
//   - Real references in source must still be flagged.

import (
	"os"
	"path/filepath"
	"testing"
)

func writeGo(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPayloadProvenanceExcludesSelfAndLoader(t *testing.T) {
	dir := t.TempDir()
	// The detector's own file defines the banned list. Banned
	// names are built by concatenation so this test file does not
	// itself become an H55 reference in the real repo scan.
	banned := []string{"Payloads" + "AllTheThings", "payload" + "box", "Hack" + "Tricks", "Sec" + "Lists"}
	writeGo(t, dir, "modules/h60_truth/truth.go",
		"package h60_truth\nvar banned = []string{\""+banned[0]+"\", \""+banned[1]+"\", \""+banned[2]+"\", \""+banned[3]+"\"}\nconst root = \""+VendoredPayloadRoot+"\"\n")
	// The loader is the single recorded exception for the vendored path.
	writeGo(t, dir, "core/payloads/payloads.go",
		"package payloads\nconst DefaultVendorRoot = \""+VendoredPayloadRoot+"\"\n")
	refs, err := PayloadProvenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 {
		t.Errorf("self/loader exclusions must hold on every OS, got refs %v", refs)
	}
}

func TestPayloadProvenanceStillFlagsRealRef(t *testing.T) {
	dir := t.TempDir()
	writeGo(t, dir, "core/wordlists.go",
		"package core\nconst wl = \""+"Sec"+"Lists"+"/Discovery/Web-Content/common.txt\"\n")
	refs, err := PayloadProvenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Errorf("real banned-list reference must still flag exactly once, got %v", refs)
	}
}

func TestTruthWalkSkipsRuntimeDirs(t *testing.T) {
	dir := t.TempDir()
	bad := "package bad\nconst wl = \"" + "Sec" + "Lists" + "/x\"\nvar api_key = \"abcd1234efgh5678\"\n"
	for _, d := range []string{"dist", "sessions", "runs", ".git", "node_modules", "third_party", "backups", "evidence", "bin", ".apt-root", "screenshots", "reports"} {
		writeGo(t, dir, d+"/bad.go", bad)
	}
	writeGo(t, dir, "core/ok.go", "package core\n")
	refs, err := PayloadProvenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 {
		t.Errorf("runtime dirs must be skipped by H55 walk, got %v", refs)
	}
	hits, files, err := SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("runtime dirs must be skipped by H36 walk, got %d hits in %v", hits, files)
	}
}

func TestSelfScanStillFlagsSourceSecret(t *testing.T) {
	dir := t.TempDir()
	writeGo(t, dir, "core/leak.go",
		"package core\nvar api_key = \"abcd1234efgh5678\"\n")
	hits, files, err := SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || len(files) != 1 {
		t.Errorf("source secret must still flag, got hits=%d files=%v", hits, files)
	}
}
