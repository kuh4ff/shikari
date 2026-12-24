package main

// Report P0 regression tests (24 Dec 2026 vercel run):
// sections har path par, bundle proof/error persist,
// manifest finished stamp preserve + report-end stamp.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func TestSessionReportSectionsAllFive(t *testing.T) {
	dir := t.TempDir()
	// Recorded auto-approve ON + one multiflow job row: the
	// sections must render the recorded state, not OFF/empty.
	if err := os.WriteFile(filepath.Join(dir, "run-manifest.json"),
		[]byte(`{"command":"validate","target":"vercel.com","auto_approve":true,"auto_approved_count":2,"auto_approved_gates":["sqlmap-deep","zap"],"finished":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "multiflow-jobs.jsonl"),
		[]byte("{\"job_id\":\"j1\",\"flow_id\":\"f1\",\"tool\":\"nuclei\",\"state\":\"ran\",\"mode\":\"signal\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	md := sessionReportSectionsMD(dir, "vercel.com")
	for _, section := range []string{"## Multiflow", "## Auto-approve", "## AI pipeline", "## Manual tasks", "## Payable", "Payable: 0 claimed", "Auto-approve: ON"} {
		if !strings.Contains(md, section) {
			t.Fatalf("session sections missing %q:\n%s", section, md)
		}
	}
	if err := assertReportSections("reports/report.md", md); err != nil {
		t.Fatalf("assertReportSections on full sections: %v", err)
	}
	if err := assertReportSections("reports/report.md", "# SHIKARI Report\n\nNo confirmed findings.\n"); err == nil {
		t.Fatal("assertReportSections must fail on the old 3-heading report shape")
	}
}

func TestBundleProofAndErrorPersist(t *testing.T) {
	dir := t.TempDir()
	bundleDir := filepath.Join(dir, "bundle-out")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "report.md"), []byte("# r"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeBundleProof(dir, bundleDir, "report")
	if _, err := os.Stat(bundleProofPath(dir)); err != nil {
		t.Fatalf("bundle proof not written: %v", err)
	}
	// Failure after success: proof removed, wajah persisted.
	writeBundleError(dir, "report", errors.New("bundle count assertion: boom"))
	if _, err := os.Stat(bundleProofPath(dir)); !os.IsNotExist(err) {
		t.Fatal("stale bundle proof must be removed on bundle failure")
	}
	data, err := os.ReadFile(bundleErrorPath(dir))
	if err != nil || !strings.Contains(string(data), "bundle count assertion: boom") {
		t.Fatalf("bundle error wajah not persisted: %v %q", err, data)
	}
	// Success after failure: error cleared.
	writeBundleProof(dir, bundleDir, "report")
	if _, err := os.Stat(bundleErrorPath(dir)); !os.IsNotExist(err) {
		t.Fatal("bundle error must be cleared on bundle success")
	}
}

func TestManifestFinishedPreservedAndStamped(t *testing.T) {
	dir := t.TempDir()
	scope := &core.Scope{Target: "vercel.com", RateLimitPerSec: 5}
	writeRunManifest(dir, "hunt", core.RunOptions{}, scope)
	markRunManifestFinished(dir)
	// The vercel bug: validate's manifest overwrote finished.
	writeRunManifest(dir, "validate", core.RunOptions{AutoApprove: true}, scope)
	var mf struct {
		Command    string `json:"command"`
		Finished   bool   `json:"finished"`
		FinishedAt string `json:"finished_at"`
		BundleDir  string `json:"bundle_dir"`
		BundleErr  string `json:"bundle_error"`
	}
	if !readJSONFile(filepath.Join(dir, "run-manifest.json"), &mf) {
		t.Fatal("manifest unreadable")
	}
	if !mf.Finished || mf.FinishedAt == "" {
		t.Fatalf("finished stamp lost across validate manifest: %+v", mf)
	}
	stampManifestReportEnd(dir, "", errors.New("report bundle failed: boom"))
	mf.BundleDir, mf.BundleErr = "", ""
	if !readJSONFile(filepath.Join(dir, "run-manifest.json"), &mf) || !mf.Finished || mf.BundleErr == "" {
		t.Fatalf("report-end stamp must keep finished + name bundle_error: %+v", mf)
	}
	stampManifestReportEnd(dir, "C:/Users/Lenovo/Downloads/SHIKARI/vercel-run-x", nil)
	mf.BundleDir, mf.BundleErr = "", ""
	if !readJSONFile(filepath.Join(dir, "run-manifest.json"), &mf) || mf.BundleDir == "" || mf.BundleErr != "" {
		t.Fatalf("report-end stamp must record bundle_dir and clear error: %+v", mf)
	}
}

// The exact vercel bundle killer: an over-cap JSONL artifact
// must truncate at a whole-line boundary with a JSON marker,
// never mid-line (assertBundleCounts then passes).
func TestTruncateBundleArtifactJSONLStaysValid(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString(`{"seq":1,"url":"https://vercel.com/x","body":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}` + "\n")
	}
	out := truncateBundleArtifact("journal/exchanges.jsonl", b.String(), 4096, 84805640)
	if len(out) > 4096+512 {
		t.Fatalf("truncated artifact over cap+marker: %d bytes", len(out))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, line := range lines {
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("line %d invalid JSON after truncation: %v", i+1, err)
		}
	}
	if !strings.Contains(lines[len(lines)-1], "shikari_bundle_artifact_cap") {
		t.Fatalf("last line must be the named cap marker: %s", lines[len(lines)-1])
	}
}
