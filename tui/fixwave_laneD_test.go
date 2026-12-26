package tui

// Fixwave lane D acceptance tests (18 Dec 2026): TUI truth
// P1-1..P1-8 from deepcheck-laneC. Each test pins the exact
// acceptance the deepcheck named.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// P1-1: Scanned=true with counts but no checkpoint = 0/7 done.
func TestFixwavePhaseTruthNoCheckpoint(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := Summary{Scanned: true, Endpoints: 9, Candidates: 3, Confirmed: 1, Rejected: 2}
	flags := phaseDoneFlags(sum, dir)
	for i, f := range flags {
		if f {
			t.Fatalf("phase %d done from counts/reports-dir inference, want 0/7: %v", i, flags)
		}
	}
	for i, st := range phaseStatuses(sum) {
		if st != "unknown" {
			t.Fatalf("phase %d status %q, want unknown (no record)", i, st)
		}
	}
	joined := strings.Join(phaseLinesFor(sum, dir), "\n")
	if strings.Contains(joined, "✓") {
		t.Fatalf("phase lines tick without checkpoint:\n%s", joined)
	}
	if !strings.Contains(joined, "9 endpoint(s)") || !strings.Contains(joined, "3 candidate(s)") {
		t.Fatalf("counts must stay as detail text:\n%s", joined)
	}
	// Each phase ticks only on its own done checkpoint.
	for i, key := range phaseStepKeys {
		s2 := Summary{Checkpoints: []CheckpointEvent{{Step: key, Status: "done"}}}
		f2 := phaseDoneFlags(s2, dir)
		for j, f := range f2 {
			if f != (j == i) {
				t.Fatalf("checkpoint %s: flags %v, want only phase %d done", key, f2, i)
			}
		}
	}
	// Failed/skipped records are their own status, never done.
	s3 := Summary{Checkpoints: []CheckpointEvent{
		{Step: "hunt", Status: "failed"},
		{Step: "validate", Status: "skipped"},
		{Step: "report", Status: "running"},
	}}
	st3 := phaseStatuses(s3)
	if st3[4] != "failed" || st3[5] != "skipped" || st3[6] != "running" {
		t.Fatalf("statuses %v, want failed/skipped/running at 4/5/6", st3)
	}
}

// P1-2: no-run flows hide pipeline (no pulsing DISCOVER);
// mixed statuses render exact glyphs; click region per node.
func TestFixwaveFlowNodeStates(t *testing.T) {
	st := GraphsFlowsState(GraphFlowInput{}, 1)
	if st.ShowPipeline {
		t.Fatal("no-run flows must hide pipeline, not pulse DISCOVER")
	}
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "BLOCKED") {
		t.Fatalf("no-run flows must keep BLOCKED row:\n%s", joined)
	}
	statuses := []string{"done", "running", "skipped", "failed", "unknown", "done", "unknown"}
	st = GraphsFlowsState(GraphFlowInput{PhaseStatus: statuses}, 1)
	if !st.ShowPipeline || st.ActivePhase != 1 {
		t.Fatalf("mixed flows show=%v active=%d, want true/1", st.ShowPipeline, st.ActivePhase)
	}
	frame, nodes := PipelineStatusNodes(phaseNames, statuses, 0, 200, true)
	for _, want := range []string{"✓ discover", "▸ LIVE HOSTS", "— endpoints", "✗ fingerprint", "? hunt"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("pipeline %q missing %q", frame, want)
		}
	}
	if len(nodes) != len(phaseNames) {
		t.Fatalf("nodes %d, want %d click regions", len(nodes), len(phaseNames))
	}
	// Unknown-only pipeline never pulses: frame-stable, no marker.
	a, _ := PipelineStatusNodes(phaseNames, nil, 0, 200, false)
	b, _ := PipelineStatusNodes(phaseNames, nil, 7, 200, false)
	if a != b || strings.Contains(a, "▸") || strings.Contains(a, "✓") {
		t.Fatalf("unknown pipeline must be static with no tick/pulse: %q vs %q", a, b)
	}
	// Rendered shell registers a click region per drawn node.
	reg := &HitRegistry{}
	_ = RenderShell(st, 150, 44, reg)
	phaseRegions := 0
	for _, r := range reg.Regions() {
		if strings.HasPrefix(r.Action, "phase.") {
			phaseRegions++
		}
	}
	if phaseRegions == 0 {
		t.Fatal("flows render must register phase click regions in same pass")
	}
}

// P1-3: embedded fallback gives 121 rows; disk override wins.
func TestFixwaveHunterEmbeddedFallback(t *testing.T) {
	t.Setenv("SHIKARI_BRAINS", filepath.Join(t.TempDir(), "missing.json"))
	// resolveBrainsPath returns the env path even when missing;
	// load must fall through to embedded, not blank.
	rows := loadHunterRegistry()
	if len(rows) != 121 {
		t.Fatalf("embedded registry rows %d, want 121", len(rows))
	}
	dw := 0
	for _, r := range rows {
		if r.Payloads.DetectorWired {
			dw++
		}
	}
	if dw != 8 {
		t.Fatalf("embedded detector_wired %d, want 8 (B6)", dw)
	}
	// Disk override wins when present and parseable.
	dir := t.TempDir()
	p := filepath.Join(dir, "brains.json")
	doc := `{"hunters":[{"id":"H99","slug":"x","name":"Override"}]}`
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_BRAINS", p)
	rows = loadHunterRegistry()
	if len(rows) != 1 || rows[0].ID != "H99" {
		t.Fatalf("disk override must win, got %+v", rows)
	}
}

// P1-4: start labels derive from counts.
func TestFixwaveStartMenuCountLabels(t *testing.T) {
	cases := []struct {
		in   StartInput
		want string
	}{
		{StartInput{SetupSummary: "setup 2/8 PASS", KeysSummary: "keys 3/15 ok"}, "[DEGRADED] guided setup"},
		{StartInput{SetupSummary: "setup 8/8 PASS", KeysSummary: "keys 15/15 ok"}, "[OK] guided setup"},
		{StartInput{SetupSummary: "setup 0/8 PASS", KeysSummary: "keys 0/15 ok"}, "[DEGRADED] guided setup"}, // NEXT20: optional rows never BLOCKED
		{StartInput{SetupPass: 5, SetupTotal: 5, SetupSummary: "setup recorded", KeysOK: 15, KeysTotal: 15, KeysSummary: "keys recorded"}, "[OK] guided setup"},
		{StartInput{SetupSummary: "setup state complete (recorded x)"}, "[DEGRADED] guided setup"},
	}
	for _, c := range cases {
		joined := strings.Join(StartMenuState(c.in).Rows, "\n")
		if !strings.Contains(joined, c.want) {
			t.Fatalf("input %+v: rows missing %q:\n%s", c.in, c.want, joined)
		}
	}
	joined := strings.Join(StartMenuState(StartInput{
		SetupSummary: "setup 2/8 PASS", KeysSummary: "keys 3/15 ok, 11 missing",
	}).Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] API keys") {
		t.Fatalf("partial keys must be DEGRADED:\n%s", joined)
	}
	// Availability rows carry no [OK] proof label.
	for _, row := range StartMenuState(StartInput{}).Rows {
		if strings.HasPrefix(row, "[OK] new hunt") || strings.HasPrefix(row, "[OK] command palette") || strings.HasPrefix(row, "[OK] help") {
			t.Fatalf("availability row labelled OK: %q", row)
		}
	}
}

// P1-5: chains.json confirmed hops separate; missing = BLOCKED.
func TestFixwaveChainsFileReader(t *testing.T) {
	dir := t.TempDir()
	p := LoadChainsFile(dir)
	lines := strings.Join(p.ChainFileLines([]string{"hypo-line"}), "\n")
	if !strings.Contains(lines, "BLOCKED") || !strings.Contains(lines, "hypo-line") {
		t.Fatalf("missing chains.json must BLOCK + keep hypotheses:\n%s", lines)
	}
	doc := `{"generated":"x","phase":"validate","target":"example.test","impact_claimed":1,"hosts":[{"host":"example.test","results":[{"ChainID":"chain.idor-authz","HopStates":{"idor-read":"confirmed","mass-assign":"evidenced"},"ImpactClaimed":false}],"next_hops_queued":[{"chain_id":"chain.idor-authz","step_id":"reset","hunter":"BC02","state":"hypothesised"}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "chains.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	p = LoadChainsFile(dir)
	if !p.Present || len(p.ConfirmedHops) != 1 || len(p.EvidencedHops) != 1 || len(p.QueuedHops) != 1 {
		t.Fatalf("projection %+v, want 1/1/1", p)
	}
	lines = strings.Join(p.ChainFileLines([]string{"hypo-line"}), "\n")
	for _, want := range []string{
		"confirmed hops (chains.json results):",
		"confirmed: example.test chain.idor-authz/idor-read",
		"evidenced (not confirmed): example.test chain.idor-authz/mass-assign",
		"queued next hop (hypothesis):",
		"hypotheses (plan, never findings):",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("chain lines missing %q:\n%s", want, lines)
		}
	}
}

// P1-6: accounting counts exact-match the fixture file.
func TestFixwaveAccountingProjection(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "journal"), 0o755); err != nil {
		t.Fatal(err)
	}
	type row struct {
		ID, Kind, Name, Status, Reason string
	}
	mk := func(id, kind, status, reason string) map[string]any {
		return map[string]any{"id": id, "kind": kind, "name": id, "status": status,
			"reason": reason, "runs": 0, "candidates": 0, "confirmed": 0, "rejected": 0}
	}
	rows := []map[string]any{
		mk("katana", "tool", "ran", "ran ok"),
		mk("ffuf", "tool", "degraded-empty", "empty output"),
		mk("nuclei", "tool", "failed", "templates missing"),
		mk("H01", "hunter", "ran", "ran ok"),
		mk("H02", "hunter", "skipped", "no session"),
		mk("H03", "hunter", "blocked", "approval gate"),
		mk("H04", "hunter", "not-applicable", "burp command owns it"),
		mk("H05", "hunter", "no-record", "no journal record"),
		mk("H06", "hunter", "no-record", "no journal record"),
		mk("H06", "hunter", "no-record", "duplicate row must dedup"),
	}
	data, _ := json.Marshal(map[string]any{"rows": rows})
	if err := os.WriteFile(filepath.Join(dir, "journal", "registry-accounting.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	p := LoadAccounting(dir)
	if !p.Present || len(p.Rows) != 9 || p.Tools != 3 || p.Hunters != 6 {
		t.Fatalf("projection rows=%d tools=%d hunters=%d, want 9/3/6 distinct", len(p.Rows), p.Tools, p.Hunters)
	}
	want := map[string]int{"ran": 2, "degraded-empty": 1, "failed": 1, "skipped": 1,
		"blocked": 1, "not-applicable": 1, "no-record": 2, "timeout": 0}
	for st, n := range want {
		if p.Counts[st] != n {
			t.Fatalf("count %s=%d want %d (all %v)", st, p.Counts[st], n, p.Counts)
		}
	}
	lines := strings.Join(p.AccountingLines(12), "\n")
	for _, sub := range []string{"9 rows distinct (3 tools + 6 hunters)", "no-record 2", "no-record x2"} {
		if !strings.Contains(lines, sub) {
			t.Fatalf("accounting lines missing %q:\n%s", sub, lines)
		}
	}
	// Missing file = BLOCKED, never zero.
	lines = strings.Join(LoadAccounting(t.TempDir()).AccountingLines(12), "\n")
	if !strings.Contains(lines, "BLOCKED") {
		t.Fatalf("missing accounting must BLOCK:\n%s", lines)
	}
	// Graphs accounting tab renders the lines.
	st := GraphsFlowsState(GraphFlowInput{AccountingLines: p.AccountingLines(12)}, 4)
	if !strings.Contains(strings.Join(st.Rows, "\n"), "registry accounting: 9 rows") {
		t.Fatalf("accounting tab rows:\n%s", strings.Join(st.Rows, "\n"))
	}
}

// P1-7: context fields render; old JSON without them is fine.
func TestFixwaveFindingContext(t *testing.T) {
	md := FindingMarkdownCtx("EV-X", "Reflected XSS", "CONFIRMED", "High", "h16", "High",
		"A03", "CWE-79", "https://example.test/?q=1", "proof", "",
		FindingContext{Param: "q", Context: "html-text", Signals: []string{"dom-trace", "control-diff"},
			Control: "benign marker not executed", Rung: "dom-trace"})
	for _, want := range []string{"## scenario / signals / control", "**param:** q",
		"**context:** html-text", "dom-trace, control-diff", "benign marker not executed", "**rung:** dom-trace"} {
		if !strings.Contains(md, want) {
			t.Fatalf("finding md missing %q:\n%s", want, md)
		}
	}
	// Old candidates.json (no new fields) parses + renders.
	var cands []core.Candidate
	old := `[{"id":"EV-1","module":"a01","title":"t","url":"https://x.test/","severity":"Low","confidence":"Low","owasp":"o","cwe":"c","proof":"p"}]`
	if err := json.Unmarshal([]byte(old), &cands); err != nil {
		t.Fatal(err)
	}
	md = FindingMarkdown(cands[0].ID, cands[0].Title, "CANDIDATE", cands[0].Severity,
		cands[0].Module, cands[0].Confidence, cands[0].OWASP, cands[0].CWE, cands[0].URL, cands[0].Proof, "")
	if !strings.Contains(md, "**param:** not recorded") || !strings.Contains(md, "**signals:** not recorded") {
		t.Fatalf("missing context must render not recorded:\n%s", md)
	}
	// New fields round-trip and stay omitempty when empty.
	c := core.Candidate{ID: "EV-2", Param: "q", Context: "attr-double",
		Signals: []string{"s1"}, Control: "ctl", Rung: "r1"}
	data, _ := json.Marshal(c)
	var back core.Candidate
	if err := json.Unmarshal(data, &back); err != nil || back.Param != "q" || back.Rung != "r1" {
		t.Fatalf("round trip %+v err %v", back, err)
	}
	empty, _ := json.Marshal(core.Candidate{ID: "EV-3"})
	if strings.Contains(string(empty), "param") {
		t.Fatalf("empty context fields must be omitempty: %s", empty)
	}
}

// P1-8: snapshot pill + in-shell refresh picks up new counts.
func TestFixwaveLaneASnapshotRefresh(t *testing.T) {
	// base "." (package dir): BuildLane2Data anchors the keys
	// store base globally; a TempDir base would leak into the
	// discover golden's inspector path in full-suite order.
	data := BuildLane2Data(".")
	if data.LaneA.SnapshotAt.IsZero() {
		t.Fatal("BuildLaneAData must stamp SnapshotAt")
	}
	pill := laneASnapshotPill(data)
	if !strings.HasPrefix(pill, "snapshot ") || !strings.HasSuffix(pill, ", r refresh") {
		t.Fatalf("pill %q, want snapshot HH:MM:SS, r refresh", pill)
	}
	st := LaneAState(data, 0, 0, 0, "")
	found := false
	for _, p := range st.Pills {
		if p == pill {
			found = true
		}
	}
	if !found {
		t.Fatalf("hub pills %v missing snapshot pill %q", st.Pills, pill)
	}
	// Refresh in-shell: age the snapshot, dispatch, time moves
	// and no host action is recorded.
	data.LaneA.SnapshotAt = time.Now().Add(-time.Hour)
	m := NewLane2Model(data)
	m.Screen = "lanea"
	m = m.Dispatch("lanea.refresh")
	if m.LastAction != "" {
		t.Fatalf("in-shell refresh must not dispatch to host, LastAction=%q", m.LastAction)
	}
	if time.Since(m.Data.LaneA.SnapshotAt) > time.Minute {
		t.Fatalf("refresh did not reload snapshot: %v", m.Data.LaneA.SnapshotAt)
	}
	if !strings.Contains(m.Note, "snapshot") {
		t.Fatalf("refresh note %q must name the new snapshot", m.Note)
	}
}
