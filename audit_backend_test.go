package main

// Backend deep-audit targeted tests (24 Dec 2026): gates
// har raasta, multiflow stale grants, validate/confirmed
// dedup partitions, report sections/tool output, first-run
// provisioning, tools install validation, pipeline marker.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

// Exploit bina approve ran 0: tuned dalfox stored-XSS
// (approve:exploit) must block at the runner on payloads-only
// args even if a stale worklist queued it; exact exploit
// token passes the recheck (dispatch then decides).
func TestAuditBackendRunnerGateRecheck(t *testing.T) {
	job := multiflow.Job{FlowID: "dalfox.f3-stored-flow", Tool: "dalfox", Target: "example.com"}
	if block := multiflowRunnerGateBlock(job, []string{"--payloads", "--approve", "payloads"}); !strings.Contains(block, "approve-required") {
		t.Fatalf("payloads-only must block exploit flow, got %q", block)
	}
	if block := multiflowRunnerGateBlock(job, nil); block == "" {
		t.Fatal("no approve must block exploit flow")
	}
	if block := multiflowRunnerGateBlock(job, []string{"--approve", "exploit"}); block != "" {
		t.Fatalf("exact exploit token must pass recheck, got %q", block)
	}
	if block := multiflowRunnerGateBlock(job, []string{"--auto-approve"}); block != "" {
		t.Fatalf("per-run auto-approve must pass recheck, got %q", block)
	}
	// Bridge exploit tools on payloads-only args block too.
	for _, tc := range []struct{ flow, tool string }{
		{"sqlmap.f4-waf-tamper-flow", "sqlmap"},
		{"ghauri.f1-differential-flow", "ghauri"},
		{"commix.f1-classic-detect", "commix"},
		{"metasploit.f3-aux-allowlist-check", "metasploit"},
	} {
		j := multiflow.Job{FlowID: tc.flow, Tool: tc.tool, Target: "example.com"}
		if block := multiflowRunnerGateBlock(j, []string{"--payloads", "--approve", "payloads"}); block == "" {
			t.Errorf("%s payloads-only must block at runner", tc.flow)
		}
	}
	// Grant key changes when approvals drop (stale WL rebuild).
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	on := multiflowGrantKey([]string{"--auto-approve"}, 0, s)
	off := multiflowGrantKey(nil, 0, s)
	if on == off {
		t.Fatal("grant key must differ auto-approve ON vs OFF")
	}
	if multiflowGrantKey(nil, 1, s) == off {
		t.Fatal("grant key must differ when live sessions appear")
	}
}

// Dedup: Param field distinct, host/scheme/default-port
// normalised, proof param terminators.
func TestAuditBackendDedupFingerprint(t *testing.T) {
	in := []core.Candidate{
		{ID: "A1", Module: "m", URL: "https://Example.com:443/search?q=1", CWE: "CWE-79", Param: "q", Title: "XSS"},
		{ID: "A2", Module: "m", URL: "https://example.com/search?q=2", CWE: "CWE-79", Proof: "param=q&x=1", Title: "XSS (candidate)"},
		{ID: "B1", Module: "m", URL: "https://example.com/search?lang=en", CWE: "CWE-79", Param: "lang", Title: "XSS"},
	}
	out, collapsed := dedupCandidates(in)
	if len(out) != 2 || collapsed != 1 {
		t.Fatalf("distinct=%d collapsed=%d want 2/1 (q once, lang distinct)", len(out), collapsed)
	}
	// Bundle fingerprint: payload variants same, param distinct.
	f1 := toBundleFinding(in[0], "confirmed", "")
	f2 := toBundleFinding(in[1], "candidate", "")
	f3 := toBundleFinding(in[2], "candidate", "")
	if f1.Fingerprint != f2.Fingerprint {
		t.Fatal("bundle fingerprint must collapse payload-value variants")
	}
	if f1.Fingerprint == f3.Fingerprint {
		t.Fatal("bundle fingerprint must keep distinct params distinct")
	}
}

// Partition precedence: confirmed ID also in rejected +
// needs-review ends confirmed only; counts sum exact.
func TestAuditBackendPartitionPrecedence(t *testing.T) {
	m := &bundleModel{
		Findings:    []bundleFinding{{ID: "C1", Fingerprint: "f1"}},
		Rejected:    []bundleFinding{{ID: "C1", Fingerprint: "f1"}, {ID: "R1", Fingerprint: "f2"}, {ID: "R1", Fingerprint: "f2b"}},
		NeedsReview: []bundleFinding{{ID: "C1", Fingerprint: "f1"}, {ID: "R1", Fingerprint: "f2"}, {ID: "N1", Fingerprint: "f3"}},
		Candidates:  []bundleFinding{{ID: "C1", Fingerprint: "f1"}, {ID: "U1", Fingerprint: "f4"}},
		RawCands:    99,
	}
	reconcileVerdictPartitions(m)
	if len(m.Findings) != 1 || len(m.Rejected) != 1 || len(m.NeedsReview) != 1 || len(m.Candidates) != 1 {
		t.Fatalf("partitions %d/%d/%d/%d want 1/1/1/1",
			len(m.Findings), len(m.Rejected), len(m.NeedsReview), len(m.Candidates))
	}
	if m.CandidatesTotal != 4 {
		t.Fatalf("CandidatesTotal=%d want 4 distinct (raw 99 must not invent rows)", m.CandidatesTotal)
	}
	counts := bundleCounts(m)
	if counts["candidates"] != 4 || counts["unvalidated"] != 1 {
		t.Fatalf("counts candidates=%d unvalidated=%d want 4/1", counts["candidates"], counts["unvalidated"])
	}
}

// Report sections: manual census-only accounting sums exact;
// multiflow legacy from largest table; excerpt UTF-8 safe.
func TestAuditBackendReportSections(t *testing.T) {
	dir := t.TempDir()
	entries := tools.ManualPanelEntries(tools.SeedFlowRegistry())
	if len(entries) == 0 {
		t.Fatal("manual census empty")
	}
	rows := []string{
		`{"flow_id":"` + entries[0].Flow.ID + `","status":"done"}`,
		`{"flow_id":"stale-flow-not-in-census","status":"done"}`,
		`{"flow_id":"another-stale","status":"skipped"}`,
	}
	if err := os.WriteFile(filepath.Join(dir, tools.ManualTasksFile),
		[]byte(strings.Join(rows, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	man := loadManualSummary(dir)
	if man.Done != 1 || man.Skipped != 0 || man.Touched != 1 {
		t.Fatalf("manual done/skipped/touched=%d/%d/%d want 1/0/1 (stale rows excluded)",
			man.Done, man.Skipped, man.Touched)
	}
	if man.Done+man.Skipped+man.Running+man.Pending != man.Flows {
		t.Fatalf("manual partition %d+%d+%d+%d != flows %d",
			man.Done, man.Skipped, man.Running, man.Pending, man.Flows)
	}
	// Multiflow legacy: old-format trailing row must not zero it.
	mf := []string{
		`{"job_id":"j1","flow_id":"f1","tool":"t1","state":"ran","job_driven_variants":449,"legacy_flows_remaining":7}`,
		`{"job_id":"j2","flow_id":"f2","tool":"t2","state":"blocked","job_driven_variants":0,"legacy_flows_remaining":0}`,
	}
	if err := os.WriteFile(filepath.Join(dir, "multiflow-jobs.jsonl"),
		[]byte(strings.Join(mf, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := loadMultiflowSummary(dir)
	if sum.JobDriven != 449 || sum.Legacy != 7 {
		t.Fatalf("multiflow jobdriven/legacy=%d/%d want 449/7", sum.JobDriven, sum.Legacy)
	}
	ex := cappedOutputExcerpt(strings.Repeat("é", 300), 240)
	if !utf8.ValidString(ex) {
		t.Fatal("capped excerpt must stay valid UTF-8")
	}
}

// First-run provisioning: --authorize=false is false, unknown
// bool value errors, value flag does not eat the next flag,
// unknown setup status never complete.
func TestAuditBackendSetupParse(t *testing.T) {
	opts, err := parseSetupArgs([]string{"--authorize=false", "--ca-install=false"})
	if err != nil || opts.authorize || opts.caInstall {
		t.Fatalf("--authorize=false must stay false: opts=%+v err=%v", opts, err)
	}
	if _, err := parseSetupArgs([]string{"--authorize=maybe"}); err == nil {
		t.Fatal("--authorize=maybe must error")
	}
	if _, err := parseSetupArgs([]string{"--target", "--authorize"}); err == nil {
		t.Fatal("--target must not consume --authorize as its value")
	}
	st := newSetupState()
	for id := range st.Steps {
		st.record(id, "PASS", "")
	}
	if !st.Complete {
		t.Fatal("all PASS must be complete")
	}
	st.record("tools", "BOGUS", "")
	if st.Complete {
		t.Fatal("unknown status must never read complete")
	}
}

// Tools install: unknown flag and typo'd category/wsl target
// fail before anything installs.
func TestAuditBackendToolsInstallValidation(t *testing.T) {
	if err := cmdToolsInstall([]string{"sqlmap", "--yse"}); err == nil ||
		!strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("unknown flag must error, got %v", err)
	}
	if err := cmdToolsInstall([]string{"sqlmap", "category:no-such-cat"}); err == nil ||
		!strings.Contains(err.Error(), "nothing installed") {
		t.Fatalf("typo category in multi-target must error up front, got %v", err)
	}
	if err := cmdToolsInstall([]string{"sqlmap", "wsl:no-such-tool-xyz"}); err == nil ||
		!strings.Contains(err.Error(), "nothing installed") {
		t.Fatalf("typo wsl target in multi-target must error up front, got %v", err)
	}
}

// Pipeline marker is target-bound.
func TestAuditBackendDiscoverMarkerTarget(t *testing.T) {
	dir := t.TempDir()
	oldWd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWd) }()
	if err := writeDiscoverDoneMarker("a.example.com"); err != nil {
		t.Fatal(err)
	}
	if !discoverDoneMarkerFor("A.Example.COM") {
		t.Fatal("same target (case-insensitive) marker must count")
	}
	if discoverDoneMarkerFor("b.example.com") {
		t.Fatal("stale marker for another target must not skip discover")
	}
}

// Home chdir failure falls back to cwd, named -- never claims
// the unusable home while staying in cwd.
func TestAuditBackendHomeChdirFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldWd, _ := os.Getwd()
	defer func() { _ = os.Chdir(oldWd) }()
	maybeChdirHome("setup", nil, filepath.Join(blocker, "home"))
	wd, _ := os.Getwd()
	if wd != oldWd {
		t.Fatalf("cwd moved to %s on home failure", wd)
	}
	if resolvedHome != oldWd || !strings.Contains(resolvedHomeSource, "unusable") {
		t.Fatalf("resolvedHome=%q source=%q want cwd + unusable named", resolvedHome, resolvedHomeSource)
	}
}
