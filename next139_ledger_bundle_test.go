package main

// NEXT139 report-main bundle tests (design 2026-12-29 §8):
// 7 ledger ship + epoch slice + legacy named + chained
// redaction verbatim + ladder/budget fail-closed +
// hypothesis source split + pattern/chain sections +
// manifest files-2 + snapshot partial + bundle regen.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	"shikari/discovery"
)

func n139Write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func n139Cell(endpoint string) core.CellRecord {
	return core.CellRecord{Endpoint: endpoint, Param: "q", ParamKind: "query",
		Class: "ssi", Method: "echo-directive", Runner: "ssi-deep",
		Verdict: core.CellProvenClean, Probes: 2, ControlOK: true,
		ControlStatus: 200, Signal: "no signal"}
}

func n139Ladder(endpoint string) core.LadderRecord {
	return core.LadderRecord{Endpoint: endpoint, Param: "q", ParamKind: "query",
		Class: "sqli", Runner: "sqli-deep", Rung: 1, SignalIn: "baseline",
		VariantRef: "sha256:abc", Reason: "signal se chuna", Outcome: "clean"}
}

func n139Model(dir string) *bundleModel {
	m := &bundleModel{RunDir: dir}
	m.Ledgers = loadLedgerBundle(dir)
	m.Cells = m.Ledgers.Cells
	m.Profiles = m.Ledgers.Profiles
	m.SurfaceChains = loadSurfaceChains(dir)
	return m
}

func n139Files(m *bundleModel) map[string][]byte {
	files := shipLedgerBundleFiles(m)
	files["report.md"] = []byte(professionalReportMD(m))
	return files
}

func n139Hyp(id, source, event, pattern string) string {
	ev := hypothesisEvent{TS: "2026-12-29T00:00:00Z", Event: event, Source: source,
		Hypothesis: planner.Hypothesis{ID: id, Endpoint: "GET /x", Class: "injection",
			Param: "q", Claim: "c", Falsification: "f", PatternID: pattern,
			Status: planner.StatusOpen}}
	if event == "closed" {
		ev.Hypothesis.Status = planner.StatusFalsified
	}
	b, _ := json.Marshal(ev)
	return string(b) + "\n"
}

func TestNext139SevenLedgersShipAndAbsentNamed(t *testing.T) {
	dir := t.TempDir()
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/a")}); err != nil {
		t.Fatal(err)
	}
	m := n139Model(dir)
	files := n139Files(m)
	for _, name := range ledgerNames139 {
		data := files["journal/"+name]
		if len(data) == 0 {
			t.Fatalf("journal/%s missing", name)
		}
		if name != "cells.jsonl" && !strings.Contains(string(data), `"status":"not-recorded"`) {
			t.Fatalf("journal/%s absent par not-recorded nahi: %s", name, data)
		}
	}
	var att ledgerAttestation
	if err := json.Unmarshal(files["journal/ledger-attestation.json"], &att); err != nil {
		t.Fatalf("attestation parse: %v", err)
	}
	if len(att.Ledgers) != 7 || !att.Ledgers["cells.jsonl"].Present ||
		att.Ledgers["cells.jsonl"].RowsShipped != 1 ||
		att.Ledgers["budget.jsonl"].Present {
		t.Fatalf("attestation galat: %+v", att)
	}
	if err := assertLedgerBundle(m, files); err != nil {
		t.Fatalf("assert: %v", err)
	}
	if len(epochTrackedFiles) != 11 {
		t.Fatalf("epochTrackedFiles %d != 11", len(epochTrackedFiles))
	}
}

func TestNext139EpochSliceNewLedgers(t *testing.T) {
	dir := t.TempDir()
	// Hunt-1 rows, fir epoch boundary (offsets = hunt-1 gin-ti),
	// fir hunt-2 rows. Fold + ship sirf hunt-2, previous named.
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/old")}); err != nil {
		t.Fatal(err)
	}
	n139Write(t, dir, "hypotheses.jsonl", n139Hyp("h-old", "default-inventory", "planned", ""))
	n139Write(t, dir, "patterns.jsonl",
		`{"ts":"t","pattern_id":"p-old","endpoint":"GET /old","param":"q","outcome":"still-open","reason":"r","hypothesis_id":"h-old"}`+"\n")
	offsets := map[string]int{}
	for _, name := range epochTrackedFiles {
		offsets[name] = countFileLines(filepath.Join(dir, name))
	}
	ep := journalEpoch{EpochID: "hunt-test-2", Command: "hunt",
		StartedAt: "2026-12-29T00:00:00Z", Offsets: offsets}
	b, _ := json.Marshal(ep)
	n139Write(t, dir, huntEpochsFile, string(b)+"\n")
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/new")}); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(filepath.Join(dir, "hypotheses.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(n139Hyp("h-new", "default-inventory", "planned", ""))
	_ = f.Close()
	f, _ = os.OpenFile(filepath.Join(dir, "patterns.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"ts":"t","pattern_id":"p-new","endpoint":"GET /new","param":"q","outcome":"candidate","reason":"r","hypothesis_id":"h-new"}` + "\n")
	_ = f.Close()

	m := n139Model(dir)
	if m.Ledgers.Cells.Summary.Total != 1 || m.Ledgers.Cells.PreviousRows != 1 {
		t.Fatalf("cells slice galat: %+v prev %d", m.Ledgers.Cells.Summary, m.Ledgers.Cells.PreviousRows)
	}
	if m.Ledgers.Hypotheses.Planned != 1 || m.Ledgers.Hypotheses.PreviousRows != 1 {
		t.Fatalf("hyp slice galat: %+v", m.Ledgers.Hypotheses)
	}
	if m.Ledgers.Patterns.Matched != 1 || m.Ledgers.Patterns.PreviousRows != 1 {
		t.Fatalf("pattern slice galat: %+v", m.Ledgers.Patterns)
	}
	files := n139Files(m)
	for _, name := range []string{"cells.jsonl", "hypotheses.jsonl", "patterns.jsonl"} {
		if strings.Contains(string(files["journal/"+name]), "old") {
			t.Fatalf("shipped %s me hunt-1 line ghuli: %s", name, files["journal/"+name])
		}
	}
	if err := assertLedgerBundle(m, files); err != nil {
		t.Fatalf("assert: %v", err)
	}
}

func TestNext139LegacyEpochOffsetNamed(t *testing.T) {
	dir := t.TempDir()
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/a")}); err != nil {
		t.Fatal(err)
	}
	// Purana epoch record: sirf 4 purane key, naye 7 absent.
	ep := journalEpoch{EpochID: "hunt-old", Command: "hunt", StartedAt: "2026-12-28T00:00:00Z",
		Offsets: map[string]int{"toolruns.jsonl": 0, "coverage.jsonl": 0,
			"multiflow-accounting.jsonl": 0, "flow-decisions.jsonl": 0}}
	b, _ := json.Marshal(ep)
	n139Write(t, dir, huntEpochsFile, string(b)+"\n")
	m := n139Model(dir)
	if !m.Ledgers.Cells.LegacyCumulative {
		t.Fatal("legacy cumulative named nahi")
	}
	if !strings.Contains(cellSectionMD(m), "cumulative") {
		t.Fatalf("section me legacy line nahi:\n%s", cellSectionMD(m))
	}
	found := false
	for _, n := range ledgerLegacyNames(m) {
		if n == "cells.jsonl" {
			found = true
		}
	}
	if !found {
		t.Fatal("manifest legacy list me cells nahi")
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("legacy bundle fail nahi hona chahiye: %v", err)
	}
}

func TestNext139ChainedRedactionVerbatim(t *testing.T) {
	dir := t.TempDir()
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/a")}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "cells.jsonl"))
	out, redacted := redactChainedJSONL(raw)
	if redacted != 0 || string(out) != string(raw) {
		t.Fatalf("secret-bina line verbatim nahi (redacted %d)", redacted)
	}
	if v := core.VerifyJSONLChainBytes(out, ""); !v.OK {
		t.Fatalf("bundle copy chain verify fail: %+v", v)
	}
	// Secret wali line: redacted ship, gin-ti sach, secret gayab.
	// Bool session field redact nahi hoga (NEXT139 hunt
	// differential: needs_session_pair:true -> "[REDACTED]"
	// string se shipped profiles corrupt ho gayi thi).
	boolLine := `{"endpoint_key":"GET h /a","needs_session_pair":true}` + "\n"
	out, redacted = redactChainedJSONL([]byte(boolLine))
	if redacted != 0 || string(out) != boolLine {
		t.Fatalf("bool session field badla (redacted %d): %s", redacted, out)
	}
	secret := `{"endpoint":"http://127.0.0.1/a","token":"supersecretvalue123","prev_hash":"","record_hash":"abc"}` + "\n"
	out, redacted = redactChainedJSONL([]byte(secret))
	if redacted != 1 || strings.Contains(string(out), "supersecretvalue123") {
		t.Fatalf("secret line redacted nahi (redacted %d): %s", redacted, out)
	}
}

func TestNext139LadderGateFailClosed(t *testing.T) {
	dir := t.TempDir()
	m := n139Model(dir)
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("absent ladder pass hona chahiye: %v", err)
	}
	sink, err := core.OpenLadderFileSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	sink.Emit(n139Ladder("http://127.0.0.1/a"))
	sink.Close()
	m = n139Model(dir)
	if !m.Ledgers.Ladder.Present || m.Ledgers.Ladder.Summary.Rungs != 1 {
		t.Fatalf("ladder load galat: %+v", m.Ledgers.Ladder)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("honest ladder fail: %v", err)
	}
	// Corrupt line jodo: gate fail.
	f, _ := os.OpenFile(filepath.Join(dir, "ladder.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("{corrupt\n")
	_ = f.Close()
	m = n139Model(dir)
	if err := assertLedgerBundle(m, n139Files(m)); err == nil {
		t.Fatal("corrupt ladder gate pass ho gaya")
	}
	// Tampered reason (chain break + empty wajah): gate fail.
	dir2 := t.TempDir()
	sink, _ = core.OpenLadderFileSink(dir2)
	sink.Emit(n139Ladder("http://127.0.0.1/a"))
	sink.Close()
	data, _ := os.ReadFile(filepath.Join(dir2, "ladder.jsonl"))
	data = []byte(strings.Replace(string(data), "signal se chuna", "", 1))
	_ = os.WriteFile(filepath.Join(dir2, "ladder.jsonl"), data, 0o600)
	m = n139Model(dir2)
	if err := assertLedgerBundle(m, n139Files(m)); err == nil {
		t.Fatal("tampered/empty-reason ladder gate pass ho gaya")
	}
}

func TestNext139BudgetGateFailClosed(t *testing.T) {
	plan := func(total, reserve, lease, base int) string {
		return fmt.Sprintf(`{"event":"budget-plan","total":%d,"reserve":%d,"reserve_reason":"r","allocations":[{"name":"sqli-deep","base_cap":%d,"lease":%d,"value":1,"reason":"r"}]}`+"\n",
			total, reserve, base, lease)
	}
	cases := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"honest", plan(100, 20, 80, 80), false},
		{"sum-na-jude", plan(100, 20, 70, 80), true},
		{"lease-base-se-bada", plan(120, 20, 100, 80), true},
		{"spent-reserve-se-bada", plan(100, 20, 80, 80) +
			`{"event":"chain-reserve-spend","spent":21,"generations":1,"probed":1}` + "\n", true},
		{"corrupt-line", plan(100, 20, 80, 80) + "{corrupt\n", true},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		n139Write(t, dir, "budget.jsonl", tc.content)
		m := n139Model(dir)
		err := assertLedgerBundle(m, n139Files(m))
		if tc.wantErr && err == nil {
			t.Fatalf("%s: gate pass ho gaya", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("%s: honest budget fail: %v", tc.name, err)
		}
	}
}

func TestNext139HypothesisSourceSplit(t *testing.T) {
	dir := t.TempDir()
	content := n139Hyp("h1", "default-inventory", "planned", "p1") +
		n139Hyp("h1", "default-inventory", "closed", "p1") +
		n139Hyp("h2", "default-inventory", "planned", "") +
		n139Hyp("h3", "plan-file", "planned", "") +
		n139Hyp("h4", "chain", "planned", "") +
		// Sirf-closed ID (hunt-1 planned, hunt-2 closed): denominator me.
		n139Hyp("h5", "default-inventory", "closed", "")
	n139Write(t, dir, "hypotheses.jsonl", content)
	m := n139Model(dir)
	h := m.Ledgers.Hypotheses
	if h.Planned != 5 || h.Closed != 2 || h.Open != 3 {
		t.Fatalf("hyp gin-ti galat: %+v", h)
	}
	sum := 0
	for _, s := range h.BySource {
		sum += s.Planned
		if s.Planned != s.Closed+s.Open {
			t.Fatalf("source %s sum nahi judta: %+v", s.Source, s)
		}
	}
	if sum != h.Planned {
		t.Fatalf("source partition %d != kul %d", sum, h.Planned)
	}
	if h.PatternSource != 1 {
		t.Fatalf("pattern subcount %d != 1", h.PatternSource)
	}
	sec := hypothesisSectionMD(m)
	if !strings.Contains(sec, "pattern-source: 1") || !strings.Contains(sec, "alag jod nahi") {
		t.Fatalf("section source split galat:\n%s", sec)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("assert: %v", err)
	}
}

func TestNext139PatternSectionAndGate(t *testing.T) {
	dir := t.TempDir()
	m := n139Model(dir)
	if !strings.Contains(patternSectionMD(m), "not-recorded") {
		t.Fatal("absent pattern named nahi")
	}
	n139Write(t, dir, "patterns.jsonl",
		`{"ts":"t","pattern_id":"p1","endpoint":"GET /a","param":"q","outcome":"candidate","reason":"r","hypothesis_id":"h1"}`+"\n"+
			`{"ts":"t","pattern_id":"p1","endpoint":"GET /b","param":"q","outcome":"falsified","reason":"r","hypothesis_id":"h2"}`+"\n"+
			`{"ts":"t","pattern_id":"p2","endpoint":"GET /c","param":"q","outcome":"still-open","reason":"r","hypothesis_id":"h3"}`+"\n")
	m = n139Model(dir)
	p := m.Ledgers.Patterns
	if p.Matched != 3 || p.Candidate != 1 || p.Falsified != 1 || p.Open != 1 || p.DistinctIDs != 2 {
		t.Fatalf("pattern gin-ti galat: %+v", p)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("assert: %v", err)
	}
	// Khaali reason: fail.
	n139Write(t, dir, "patterns.jsonl",
		`{"ts":"t","pattern_id":"p1","endpoint":"GET /a","param":"q","outcome":"candidate","reason":"","hypothesis_id":"h1"}`+"\n")
	m = n139Model(dir)
	if err := assertLedgerBundle(m, n139Files(m)); err == nil {
		t.Fatal("khaali-reason pattern gate pass ho gaya")
	}
}

func TestNext139ChainStaleNamed(t *testing.T) {
	dir := t.TempDir()
	ep := journalEpoch{EpochID: "hunt-cur", Command: "hunt", StartedAt: "2026-12-29T00:00:00Z",
		Offsets: map[string]int{}}
	for _, n := range epochTrackedFiles {
		ep.Offsets[n] = 0
	}
	b, _ := json.Marshal(ep)
	n139Write(t, dir, huntEpochsFile, string(b)+"\n")
	chains := func(epoch string) string {
		cb, _ := json.Marshal(chainLoopReport{Phase: "hunt", EpochID: epoch,
			DistinctHopsEvidenced: 2, DistinctHopsConfirmed: 0, ImpactClaimed: 0,
			Hosts: []chainHostReport{}})
		return string(cb)
	}
	// Stale stamp: live gin-ti nahi, named stale line.
	n139Write(t, dir, "chains.json", chains("hunt-purana"))
	m := n139Model(dir)
	sec := chainLiveSectionMD(m)
	if !strings.Contains(sec, "stale") || strings.Contains(sec, "hops evidenced") {
		t.Fatalf("stale chain section galat:\n%s", sec)
	}
	if !chainsStale(m) {
		t.Fatal("chainsStale false stale par")
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("stale named pass hona chahiye: %v", err)
	}
	// Match stamp: gin-ti section me.
	n139Write(t, dir, "chains.json", chains("hunt-cur"))
	m = n139Model(dir)
	sec = chainLiveSectionMD(m)
	if !strings.Contains(sec, "2 hops evidenced") {
		t.Fatalf("match chain section gin-ti nahi:\n%s", sec)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("assert: %v", err)
	}
}

func TestNext139ChainGenBudgetCrossCheck(t *testing.T) {
	dir := t.TempDir()
	n139Write(t, dir, "budget.jsonl",
		`{"event":"budget-plan","total":100,"reserve":20,"reserve_reason":"r","allocations":[{"name":"sqli-deep","base_cap":80,"lease":80,"value":1,"reason":"r"}]}`+"\n"+
			`{"event":"chain-reserve-spend","spent":5,"generations":1,"probed":1}`+"\n")
	n139Write(t, dir, "chain-generations.jsonl",
		`{"ts":"t","generation":1,"host":"h","chain_id":"c","step_id":"s","hunter":"x","budget":5,"probes":5,"outcome":"probed-clean","reason":"r"}`+"\n"+
			`{"ts":"t","generation":1,"host":"h","chain_id":"c","step_id":"s2","hunter":"y","budget":0,"probes":0,"outcome":"blocked:approve","reason":"r"}`+"\n")
	m := n139Model(dir)
	cg := m.Ledgers.ChainGen
	if cg.Generations != 1 || cg.Probed != 1 || cg.BlockedApprove != 1 || cg.Probes != 5 {
		t.Fatalf("chain-gen gin-ti galat: %+v", cg)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("cross-check honest fail: %v", err)
	}
	// Spend mismatch: fail.
	n139Write(t, dir, "chain-generations.jsonl",
		`{"ts":"t","generation":1,"host":"h","chain_id":"c","step_id":"s","hunter":"x","budget":9,"probes":9,"outcome":"probed-clean","reason":"r"}`+"\n")
	m = n139Model(dir)
	if err := assertLedgerBundle(m, n139Files(m)); err == nil {
		t.Fatal("spend mismatch gate pass ho gaya")
	}
}

func TestNext139ManifestShape(t *testing.T) {
	files := map[string][]byte{"a.txt": []byte("a"), "journal/b.jsonl": []byte("{}\n"),
		"manifest.json": []byte("{}"), "SHA256SUMS": []byte("")}
	entries, sums := manifestEntries139(files)
	if len(entries) != len(files)-2 {
		t.Fatalf("entries %d != files-2 %d", len(entries), len(files)-2)
	}
	files["SHA256SUMS"] = []byte(sums)
	if err := assertManifestShape(entries, files, sums); err != nil {
		t.Fatalf("honest manifest fail: %v", err)
	}
	broken := append([]manifestFileEntry{}, entries...)
	broken[0].SHA256 = "deadbeef"
	if err := assertManifestShape(broken, files, sums); err == nil {
		t.Fatal("todi entry gate pass ho gayi")
	}
	if err := assertManifestShape(entries[:1], files, sums); err == nil {
		t.Fatal("chhoti entries gate pass ho gayi")
	}
}

func TestNext139SnapshotPartialFails(t *testing.T) {
	dir := t.TempDir()
	m := n139Model(dir)
	// Absent snapshot: named pass.
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("absent snapshot fail: %v", err)
	}
	// Partial snapshot: catalog 152 par registry tool rows kam.
	m.Resolution = &resolutionSnapshot{CatalogTotal: 152, Source: "resolution-snapshot.json",
		Present: map[string]bool{}, Missing: map[string]bool{},
		PlatformBlocked: map[string]string{}}
	m.Registry = []registryRow{{ID: "httpx", Kind: "tool", Status: "ran", Runs: 1,
		Reason: "r", NamedState: "ran", NextAction: "none"}}
	if err := assertLedgerBundle(m, n139Files(m)); err == nil {
		t.Fatal("partial snapshot gate pass ho gaya")
	}
	blk := resolutionSnapshotManifest(m)
	if blk["present"] != true || blk["catalog_total"] != 152 || blk["tool_rows"] != 1 {
		t.Fatalf("snapshot block galat: %v", blk)
	}
}

func TestNext139BundleRegenFromJournal(t *testing.T) {
	dir := t.TempDir()
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{n139Cell("http://127.0.0.1/a")}); err != nil {
		t.Fatal(err)
	}
	n139Write(t, dir, "hypotheses.jsonl", n139Hyp("h1", "default-inventory", "planned", ""))
	ep := journalEpoch{EpochID: "hunt-1", Command: "hunt", StartedAt: "2026-12-29T00:00:00Z",
		Offsets: map[string]int{}}
	for _, n := range epochTrackedFiles {
		ep.Offsets[n] = 0
	}
	b, _ := json.Marshal(ep)
	n139Write(t, dir, huntEpochsFile, string(b)+"\n")
	m := n139Model(dir)
	files := n139Files(m)
	// Bundle dir banao: journal/* + epoch journal me.
	bundle := t.TempDir()
	for name, data := range files {
		n139Write(t, bundle, name, string(data))
	}
	n139Write(t, bundle, "journal/"+huntEpochsFile, string(b)+"\n")
	m2 := n139Model(bundle)
	if m2.Ledgers.Cells.Summary.Total != m.Ledgers.Cells.Summary.Total ||
		m2.Ledgers.Hypotheses.Planned != m.Ledgers.Hypotheses.Planned ||
		m2.Ledgers.Cells.PreviousRows != 0 {
		t.Fatalf("regen gin-ti alag: cells %+v hyp %+v", m2.Ledgers.Cells.Summary, m2.Ledgers.Hypotheses)
	}
	if err := assertLedgerBundle(m2, n139Files(m2)); err != nil {
		t.Fatalf("regen assert fail: %v", err)
	}
	// Profiles byte reader smoke (discovery).
	prof := discovery.EndpointProfile{EndpointKey: "GET h /a", Method: "GET",
		PathTemplate: "/a", Kind: "route", AuthState: "auth-unknown",
		Stage: "offline", Provenance: []string{"inventory"}, TS: "t"}
	if _, err := discovery.WriteProfiles(dir, []discovery.EndpointProfile{prof}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "profiles.jsonl"))
	recs, verify, corrupt := discovery.ReadProfilesBytes(raw)
	if len(recs) != 1 || !verify.OK || corrupt != 0 {
		t.Fatalf("ReadProfilesBytes galat: %d %+v %d", len(recs), verify, corrupt)
	}
}

// Band-verify fix (29 Dec 2026, C-A11/D6): bundle-dir regen
// source bundle ko mutate nahi karega. Pehle cmdReport bundle
// ko run-dir samajh kar usi me reports/*, checkpoints/events/
// coverage/exchanges/toolruns.jsonl aur run-manifest.json
// ghusa deta tha -- FINAL bundle files-2 toot gaya (5338 file,
// 5326 entries). Source tree byte-identical rehna chahiye aur
// naya regen bundle khud entries = files-2 par khada ho.
func TestNext139RegenSourceBundleUnmutated(t *testing.T) {
	bundle := t.TempDir()
	n139Write(t, bundle, "manifest.json", "{\"tool\":\"SHIKARI\",\"files\":[]}\n")
	n139Write(t, bundle, "SHA256SUMS", "abc  report.md\n")
	n139Write(t, bundle, "findings.json",
		"{\"tool\":\"SHIKARI\",\"target\":\"127.0.0.1\",\"findings\":[],\"candidates\":[]}\n")
	n139Write(t, bundle, "inventory.json", "{\"target\":\"127.0.0.1\",\"endpoints\":[]}\n")
	n139Write(t, bundle, "report.md", "# seeded bundle\n")
	snap := func(root string) map[string]string {
		out := map[string]string{}
		err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			h := sha256.Sum256(data)
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = hex.EncodeToString(h[:])
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := snap(bundle)
	outRoot := t.TempDir()
	if err := cmdReport([]string{"--run", bundle, "--bundle",
		"--bundle-out", outRoot}); err != nil {
		t.Fatalf("cmdReport regen: %v", err)
	}
	after := snap(bundle)
	if len(after) != len(before) {
		var extra []string
		for name := range after {
			if _, ok := before[name]; !ok {
				extra = append(extra, name)
			}
		}
		t.Fatalf("source bundle mutate hua: %d -> %d file, extra %v",
			len(before), len(after), extra)
	}
	for name, h := range before {
		if after[name] != h {
			t.Fatalf("source bundle file badli: %s", name)
		}
	}
	// Naya regen bundle: entries = files-2, sums line = entries.
	dirs, err := os.ReadDir(outRoot)
	if err != nil {
		t.Fatal(err)
	}
	regen := ""
	for _, d := range dirs {
		if d.IsDir() {
			if regen != "" {
				t.Fatalf("regen out me ek se zyada bundle dir: %v", dirs)
			}
			regen = filepath.Join(outRoot, d.Name())
		}
	}
	if regen == "" {
		t.Fatalf("regen bundle dir nahi bana: %v", dirs)
	}
	disk := snap(regen)
	var man struct {
		Files []manifestFileEntry `json:"files"`
	}
	data, err := os.ReadFile(filepath.Join(regen, "manifest.json"))
	if err != nil || json.Unmarshal(data, &man) != nil {
		t.Fatalf("regen manifest parse: %v", err)
	}
	if len(man.Files) != len(disk)-2 {
		t.Fatalf("regen entries %d != files-2 %d", len(man.Files), len(disk)-2)
	}
	sums, err := os.ReadFile(filepath.Join(regen, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.TrimRight(string(sums), "\n"), "\n") + 1; n != len(man.Files) {
		t.Fatalf("regen SHA256SUMS line %d != entries %d", n, len(man.Files))
	}
}
