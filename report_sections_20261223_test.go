package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Report fix 23 Dec: multiflow/auto-approve/AI/manual
// sections always present (OFF/0 stated), payable line,
// done rows carry a derived reason (95 reason-missing band),
// truly unknown rows keep the bina-wajah bug marker.
func TestReportSections20261223(t *testing.T) {
	dir := t.TempDir()
	mf := `{"job_id":"j1","flow_id":"nmap.f1","tool":"nmap","state":"ran","mode":"on","job_driven_variants":449,"legacy_flows_remaining":0}
{"job_id":"j2","flow_id":"sqlmap.f1","tool":"sqlmap","state":"blocked","mode":"on","reason":"approve-required:approve:exploit","job_driven_variants":449,"legacy_flows_remaining":0}
{"job_id":"j3","flow_id":"hashcat.f1","tool":"hashcat","state":"task-card","mode":"on","job_driven_variants":449,"legacy_flows_remaining":0}
`
	if err := os.WriteFile(filepath.Join(dir, "multiflow-jobs.jsonl"), []byte(mf), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{
		Target: "lab.example", RunID: "r1", Version: "0.157.0",
		GeneratedAt: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		Coverage:    "journal: 1 records",
		Registry: []registryRow{
			{ID: "nmap", Kind: "tool", Name: "nmap", Module: "tools_nmap", Status: "ran", Reason: "", Runs: 1},
			{ID: "H99", Kind: "hunter", Name: "mystery", Module: "mystery", Status: "no-record", Reason: "", Runs: 0},
		},
		Scorecard: []hunterScore{
			{Module: "idor", Status: "done", Reason: "", Evaluation: "Ran clean."},
			{Module: "xss", Status: "no-signal", Reason: "", Evaluation: "No journal record."},
		},
		Journal: &journalData{Records: []journalRecord{
			{ID: "j1", Kind: "tool", Name: "nmap", Module: "tools_nmap", Status: "done", Reason: "", Source: "toolruns.jsonl"},
		}},
		Freshness: bundleFreshness{Final: true},
	}
	loadReportSections(m, dir)
	md := professionalReportMD(m)
	for _, want := range []string{
		"## Multiflow",
		"3 job record(s), 3 distinct job(s), 3 distinct flow(s), 3 distinct tool(s)",
		"blocked 1", "ran 1", "task-card 1",
		"Job-driven variants: 449; legacy flows remaining: 0",
		"## Auto-approve",
		"Auto-approve: OFF for this run. Gates auto-approved: 0.",
		"## AI pipeline",
		"AI pipeline: OFF. AI decisions: 0; AI cards: 0.",
		"## Manual tasks",
		"38 distinct flow(s) / 26 distinct tool(s)",
		"18 runnable", "20 task-card only",
		"manual panel was not used this run",
		"Payable: 0 claimed in this report. Confirmed != payable",
		"ran: journal record present",
		"no-signal: no journal record",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md missing %q", want)
		}
	}
	// Only the truly unknown no-record row keeps the marker.
	if n := strings.Count(md, "reason missing (bug: bina-wajah"); n != 1 {
		t.Fatalf("reason-missing lines = %d, want 1 (only no-record row)", n)
	}
	// ON states render too.
	m.AutoApprove = true
	m.AutoApprovedCount = 2
	m.AutoApprovedGates = []string{"exploit", "payloads"}
	m.AIEnabled = true
	m.AIModel = "test-model"
	m.AISummary = aiSummary{Decisions: 5, Cards: 2}
	md = professionalReportMD(m)
	for _, want := range []string{
		"Auto-approve: ON for this run",
		"2 distinct gate class(es) auto-approved [exploit, payloads]",
		"AI pipeline: ON (test-model). AI decisions recorded: 5",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("ON report.md missing %q", want)
		}
	}
	// No multiflow ledger: named not-recorded, never silent.
	m2 := &bundleModel{Target: "x", Coverage: "c", Freshness: bundleFreshness{Final: true},
		GeneratedAt: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	loadReportSections(m2, t.TempDir())
	if md2 := professionalReportMD(m2); !strings.Contains(md2, "Multiflow: not-recorded") {
		t.Fatal("missing multiflow not-recorded line")
	}
}
