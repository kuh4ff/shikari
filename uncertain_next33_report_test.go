package main

// NEXT33: named uncertain rows must survive idor-report.json
// into report.md with their reason, labelled NOT a candidate.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	a01 "shikari/modules/a01_access"
)

func TestNext33UncertainReportNamedNotCandidate(t *testing.T) {
	dir := t.TempDir()
	rep := `{"extracted":4,"tested":4,"leaked":1,"uncertain_distinct":1,` +
		`"selection":"rule-engine: next33","uncertain_rows":[{` +
		`"method":"POST","url":"http://127.0.0.1/api/chats/101/share","kind":"template-write",` +
		`"a_role":"test-a","b_role":"test-b","a_baseline_status":204,"b_cross_status":204,` +
		`"control":"uncertain-empty-body",` +
		`"reason":"POST template-write: owner HTTP 204 empty and cross HTTP 204 empty, guest denied HTTP 401 - named uncertain-empty-body: status alone never leaks"}]}`
	if err := os.WriteFile(filepath.Join(dir, "idor-report.json"), []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{
		Target: "127.0.0.1", RunID: "r33", Version: "0.162.28",
		GeneratedAt: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC),
		Coverage:    "journal: 1 records",
		Journal:     &journalData{Records: []journalRecord{{ID: "j1", Kind: "tool", Name: "nmap", Module: "tools_nmap", Status: "done", Source: "toolruns.jsonl"}}},
		Freshness:   bundleFreshness{Final: true},
	}
	loadReportSections(m, dir)
	md := professionalReportMD(m)
	for _, want := range []string{
		"IDOR uncertain: 1 distinct method+URL(+own-object) row(s), 1 named pair row(s)",
		"uncertain is NOT a candidate and NOT clean",
		"IDOR uncertain (named, not candidate): POST http://127.0.0.1/api/chats/101/share pair test-a->test-b control=uncertain-empty-body",
		"status alone never leaks",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md missing %q", want)
		}
	}
}

func TestNext33UncertainWrapperCopy(t *testing.T) {
	deep := &a01.DeepReport{
		Extracted: 4, Tested: 4, Leaked: 1, Uncertain: 1,
		UncertainRows: []a01.UncertainRecord{{
			Method: "POST", URL: "http://127.0.0.1/api/chats/101/share",
			A: "test-a", B: "test-b", Control: "uncertain-empty-body",
			Reason: "status alone never leaks",
		}},
	}
	r := newIDORReport(nil, "rule-engine: next33", deep)
	if r.Uncertain != 1 || len(r.UncertainRows) != 1 || r.UncertainRows[0].Control != "uncertain-empty-body" {
		t.Fatalf("wrapper dropped uncertain accounting: %+v", r)
	}
}
