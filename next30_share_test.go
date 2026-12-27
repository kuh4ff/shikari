package main

import (
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/detect"
	"shikari/core/targets"
)

// NEXT30: share-link is a scheduled hunt module everywhere the
// schedule is named (known/default/all-run parity), and its
// candidates map to the share-scope registry class.
func TestNext30ShareModuleWiring(t *testing.T) {
	if bad := targets.ValidateModules([]string{"share-link"}); bad != "" {
		t.Fatalf("share-link not a known module: %q", bad)
	}
	found := false
	for _, m := range targets.DefaultModules {
		if m == "share-link" {
			found = true
		}
	}
	if !found {
		t.Fatal("share-link missing from DefaultModules (default hunt would never run it)")
	}
	if strings.Join(targets.DefaultModules, ",") != strings.Join(allRunModules(), ",") {
		t.Fatal("DefaultModules != allRunModules after share-link")
	}
	if got := detect.ClassForModule("share_link"); got != "share-scope" {
		t.Fatalf("ClassForModule(share_link) = %q, want share-scope", got)
	}
	row, ok := detect.ClassByName("share-scope")
	if !ok || !row.Confirmable || row.Signal1 == "" || row.Signal2 == "" || row.Signal1 == row.Signal2 {
		t.Fatalf("share-scope registry row not confirmable two-signal: %+v ok=%v", row, ok)
	}
}

// NEXT30: validate contract fails closed without the measured
// control marker, passes with it.
func TestNext30ShareValidateContract(t *testing.T) {
	cd := core.Candidate{ID: "EV-SHARE-001", Module: "share_link",
		Proof: "angle=extra-scope-fields share=sha256:abcd1234 control:pass (clean link)"}
	if c := contractFor(cd, "share_link", "reproduced without marker"); c.control != detect.ControlPending {
		t.Fatalf("no control marker: control=%s, want pending (fail closed)", c.control)
	}
	c := contractFor(cd, "share_link", "reproduced; control: clean control passed")
	if c.control != detect.ControlPass || c.class != "share-scope" {
		t.Fatalf("with marker: %+v, want pass/share-scope", c)
	}
	// Registry gate end-to-end on the contract evidence.
	gate := newRegistryGate(nil)
	ok, reason := gate.evaluateReconfirm(cd, "share_link", "reproduced; control: clean control passed")
	if !ok {
		t.Fatalf("registry gate refused share reconfirm: %s", reason)
	}
}

// NEXT30: report placement — a confirmed share finding lands
// under Confirmed findings, an unconfirmed share candidate
// under Unconfirmed candidates, raw token nowhere.
func TestNext30ShareReportSection(t *testing.T) {
	m := &bundleModel{
		Target: "127.0.0.1", RunID: "next30", Version: "test",
		GeneratedAt: time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC),
		Findings: []bundleFinding{
			{ID: "EV-SHARE-005", Module: "share_link",
				Title: "Share link response grants extra scope beyond the shared object (connectors,files)",
				URL:   "http://127.0.0.1/share/<redacted:d2e01698>", Severity: "Medium",
				Confidence: "High", Status: "confirmed", Fingerprint: "fps1",
				Proof:   "angle=extra-scope-fields share=sha256:d2e01698 control:pass",
				Control: "pass (clean link serves shared object only)"},
		},
		Candidates: []bundleFinding{
			{ID: "EV-SHARE-006", Module: "share_link",
				Title: "Read share link reaches a write/edit surface",
				URL:   "http://127.0.0.1/share/<redacted:d2e01698>/edit", Severity: "Medium",
				Status: "candidate", Fingerprint: "fps2"},
		},
		Patterns: []confirmedPattern{
			{Key: "k", Module: "share_link", Title: "Share link response grants extra scope", Copies: 1, IDs: []string{"EV-SHARE-005"}},
		},
	}
	md := professionalReportMD(m)
	confIdx := strings.Index(md, "## Confirmed findings")
	unconfIdx := strings.Index(md, "## Unconfirmed candidates")
	findingIdx := strings.Index(md, "EV-SHARE-005")
	candIdx := strings.Index(md, "EV-SHARE-006")
	if confIdx < 0 || unconfIdx < 0 || findingIdx < 0 || candIdx < 0 {
		t.Fatalf("report missing sections/rows: conf=%d unconf=%d finding=%d cand=%d", confIdx, unconfIdx, findingIdx, candIdx)
	}
	// Finding row inside Confirmed section (after its heading,
	// before Unconfirmed heading) — the counts pattern line may
	// name the ID earlier, so check the section slice.
	confSection := md[confIdx:unconfIdx]
	if !strings.Contains(confSection, "EV-SHARE-005") || !strings.Contains(confSection, "share_link") {
		t.Error("confirmed share finding not in Confirmed findings section")
	}
	if strings.Contains(confSection, "EV-SHARE-006") {
		t.Error("unconfirmed share candidate leaked into Confirmed findings section")
	}
	if !strings.Contains(md[unconfIdx:], "EV-SHARE-006") {
		t.Error("share candidate not in Unconfirmed candidates section")
	}
	if strings.Contains(md, "seeded-share-token") {
		t.Error("raw share token in report")
	}
}
