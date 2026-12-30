package main

// NEXT38: body-id uncertain rows name their own object in
// report.md, distinct counting is method+URL(+own-object).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNext38UncertainReportObjectNamed(t *testing.T) {
	dir := t.TempDir()
	rep := `{"extracted":2,"tested":2,"leaked":0,"uncertain_distinct":2,` +
		`"selection":"rule-engine: next38","uncertain_rows":[{` +
		`"method":"POST","url":"http://127.0.0.1/api/deal","kind":"body-id",` +
		`"a_role":"test-a","b_role":"test-b","a_baseline_status":204,"b_cross_status":204,` +
		`"control":"uncertain-empty-body","object_id":"101",` +
		`"reason":"named uncertain-empty-body: status alone never leaks"}]}`
	if err := os.WriteFile(filepath.Join(dir, "idor-report.json"), []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{
		Target: "127.0.0.1", RunID: "r38", Version: "0.162.30",
		GeneratedAt: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC),
		Coverage:    "journal: 1 records",
		Journal:     &journalData{Records: []journalRecord{{ID: "j1", Kind: "tool", Name: "nmap", Module: "tools_nmap", Status: "done", Source: "toolruns.jsonl"}}},
		Freshness:   bundleFreshness{Final: true},
	}
	loadReportSections(m, dir)
	md := professionalReportMD(m)
	for _, want := range []string{
		"IDOR uncertain: 2 distinct method+URL(+own-object) row(s), 1 named pair row(s)",
		"control=uncertain-empty-body object=101 reason:",
		"uncertain is NOT a candidate and NOT clean",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md missing %q", want)
		}
	}
}
