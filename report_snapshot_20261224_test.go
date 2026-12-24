package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 0.162.8 fresh-user FAIL: validate log said rejected 49 =
// 3 hard + 46 info-advisory; report.md said 1 hard + 48 info.
// Root: rejectedSplit reclassified rejected.json rows by
// reason prefix -- a non-Info candidate whose reconfirm gate
// demoted it with "info-advisory:" wording is HARD in
// validate's count (it sits in rejected.json) but the report
// counted it info. Split is by origin now: hard =
// rejected.json rows, info = Info candidates moved by journal
// verdict. This fixture is that exact shape in miniature:
// 2 hard (one with info-advisory wording) + 2 info = 4.
func TestRejectedSplitOriginNotWording(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"inventory.json": `{"target":"lab.example","endpoints":[{}]}`,
		"candidates.json": `[
			{"id":"EV-INFO1","module":"bc_x","title":"Info one","url":"https://lab.example/a","severity":"Info","confidence":"Low"},
			{"id":"EV-INFO2","module":"bc_y","title":"Info two","url":"https://lab.example/b","severity":"Info","confidence":"Low"},
			{"id":"EV-HARD1","module":"inj_ssti","title":"SSTI","url":"https://lab.example/?q=x","severity":"High","confidence":"Low"},
			{"id":"EV-HARD2","module":"inj_hpp","title":"HPP diff","url":"https://lab.example/?a=1","severity":"Low","confidence":"Low"}]`,
		"findings.json":     `[]`,
		"rejected.json":     `[{"id":"EV-HARD1","reason":"no OAST callback observed"},{"id":"EV-HARD2","reason":"info-advisory: laneE3 gate - measured diff, no impact shown - not a finding"}]`,
		"needs-review.json": `[]`,
		"events.jsonl": "{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-INFO1\",\"verdict\":\"rejected\",\"detail\":\"info-advisory: never a finding\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-INFO2\",\"verdict\":\"rejected\",\"detail\":\"info-advisory: never a finding\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-HARD1\",\"verdict\":\"rejected\",\"detail\":\"no OAST callback observed\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-HARD2\",\"verdict\":\"rejected\",\"detail\":\"info-advisory: laneE3 gate - measured diff, no impact shown - not a finding\"}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := loadBundleModel(bundleOptions{RunDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Rejected) != 4 {
		t.Fatalf("rejected=%d want 4", len(m.Rejected))
	}
	hard, info := rejectedSplit(m.Rejected)
	if hard != 2 || info != 2 {
		t.Fatalf("split hard=%d info=%d want 2+2 (validate count; wording must not reclassify)", hard, info)
	}
	if !strings.Contains(m.Coverage, "rejected: 4 (2 hard + 2 info-advisory demoted)") {
		t.Fatalf("coverage split mismatch:\n%s", m.Coverage)
	}
	c := bundleCounts(m)
	if c["rejected"] != 4 || c["rejected_hard"] != 2 || c["info_advisory_demoted"] != 2 {
		t.Fatalf("bundleCounts split mismatch: %v", c)
	}
	md := professionalReportMD(m)
	if !strings.Contains(md, "Rejected in validation: 4 (2 hard + 2 info-advisory demoted)") {
		t.Fatalf("report.md split mismatch")
	}
	if strings.Contains(md, "info-advisory~") {
		t.Fatalf("approx split wording still in report.md")
	}
}

// Ek snapshot: bundle generation from a pre-loaded snapshot
// must not re-read the journal. Records landing after the
// snapshot (report-time H30/H41 rows in the real flow) belong
// to the next report, never half of this one -- before, the
// bundle reload made registry ran/skipped disagree with the
// report command's own coverage line.
func TestBundleUsesSnapshotNotReload(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"inventory.json":    `{"target":"lab.example","endpoints":[{}]}`,
		"candidates.json":   `[]`,
		"findings.json":     `[]`,
		"rejected.json":     `[]`,
		"needs-review.json": `[]`,
		"events.jsonl":      "",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := loadBundleModel(bundleOptions{RunDir: dir, Phase: "report"})
	if err != nil {
		t.Fatal(err)
	}
	coverageBefore := snapshot.Coverage
	// Journal grows after the snapshot, as it does mid-report.
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{\"type\":\"hunter_done\",\"step\":\"report\",\"item\":\"H30\",\"verdict\":\"done\",\"detail\":\"remediation report written\"}\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	out := filepath.Join(dir, "bundle-out")
	bundleDir, err := generateReportBundle(bundleOptions{RunDir: dir, OutRoot: out, Phase: "report", Snapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(filepath.Join(bundleDir, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), coverageBefore) {
		t.Fatalf("bundle report.md coverage is not the snapshot coverage line")
	}
}
