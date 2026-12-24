package main

// Lane H1 (20 Dec 2026): P1-P7 next-wave regression tests.
// Fail-first against 0.143: P1 pretty .json redactor, P2
// starved headline sum, P3 payload approval threading, P4
// validate partition one truth, P6 katana proof, P7 routing
// reselect rows.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// P1: pretty-printed .json must round-trip as valid JSON with
// secrets redacted; .jsonl broken line stays a named record.
func TestRedactPrettyJSONLaneH1(t *testing.T) {
	pretty := "{\n  \"tool\": \"subjs\",\n  \"deferred\": [\n    \"subjs\",\n    \"gau\"\n  ],\n  \"api_key\": \"sk-secretvalue123456\"\n}\n"
	out := redactArtifactText("journal/deferred-discover.json", []byte(pretty))
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("pretty .json no longer valid JSON: %v\n%s", err, out)
	}
	if strings.Contains(out, "sk-secretvalue123456") {
		t.Fatalf("secret survived redaction:\n%s", out)
	}
	if v["tool"] != "subjs" {
		t.Fatalf("round-trip lost data: %v", v)
	}
	// Array-root pretty JSON too (missing-tools.json shape).
	arr := "[\n  {\"tool\": \"a\", \"reason\": \"tool-missing\"},\n  {\"tool\": \"b\", \"reason\": \"tool-missing\"}\n]\n"
	out = redactArtifactText("journal/missing-tools.json", []byte(arr))
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("pretty array .json broken: err=%v rows=%v out=%s", err, rows, out)
	}
	// .jsonl: valid line + broken line -> broken stays named.
	jsonl := "{\"a\":1}\nnot json token=abc123456789\n"
	out = redactArtifactText("journal/events.jsonl", []byte(jsonl))
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("jsonl lines=%d out=%s", len(lines), out)
	}
	for _, ln := range lines {
		var anyv any
		if json.Unmarshal([]byte(ln), &anyv) != nil {
			t.Fatalf("jsonl line not valid JSON: %s", ln)
		}
	}
	if !strings.Contains(lines[1], "unparseable_source_line_redacted") {
		t.Fatalf("broken jsonl line not named: %s", lines[1])
	}
	if strings.Contains(out, "abc123456789") {
		t.Fatalf("jsonl secret survived:\n%s", out)
	}
	// Broken .json document falls back line-mode, still valid
	// JSONL records, never raw broken text.
	out = redactArtifactText("journal/broken.json", []byte("{\n  bad json here\n}\n"))
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		var anyv any
		if json.Unmarshal([]byte(ln), &anyv) != nil {
			t.Fatalf("broken .json fallback line invalid: %s", ln)
		}
	}
}

// P2: registry headline categories must sum to the row count,
// starved:no-surface included (0.143: 361 != 374).
func TestRegistryHeadlineSumLaneH1(t *testing.T) {
	m := &bundleModel{
		Target: "lab.example", RunID: "r1", Version: "0.143.0",
		GeneratedAt: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC),
		Freshness:   bundleFreshness{Final: true},
		Registry: []registryRow{
			{ID: "katana", Kind: "tool", Name: "katana", Status: "ran", Reason: "ran OK", Runs: 1},
			{ID: "cdncheck", Kind: "tool", Name: "cdncheck", Status: "degraded-empty", Reason: "0 bytes", Runs: 1},
			{ID: "subjs", Kind: "tool", Name: "subjs", Status: "skipped", Reason: "budget", Runs: 0},
			{ID: "sqlmap", Kind: "tool", Name: "sqlmap", Status: "blocked", Reason: "approve-gated", Runs: 0},
			{ID: "arjun", Kind: "tool", Name: "arjun", Status: "failed", Reason: "crash", Runs: 1},
			{ID: "gospider", Kind: "tool", Name: "gospider", Status: "timeout", Reason: "soft timeout", Runs: 1},
			{ID: "wpscan", Kind: "tool", Name: "wpscan", Status: "not-applicable", Reason: "no wordpress", Runs: 0},
			{ID: "BC03", Kind: "hunter", Name: "brute", Status: "starved:no-surface", Reason: "no login endpoint", Runs: 1},
			{ID: "BC06", Kind: "hunter", Name: "csv", Status: "starved:no-surface", Reason: "no export endpoint", Runs: 1},
			{ID: "H09", Kind: "hunter", Name: "partial", Status: "degraded:partial", Reason: "partial chunks", Runs: 1},
		},
	}
	md := professionalReportMD(m)
	i := strings.Index(md, "distinct by id): ")
	if i < 0 {
		t.Fatalf("registry headline missing:\n%s", md)
	}
	seg := md[i+len("distinct by id): "):]
	if j := strings.Index(seg, ". Zero silent absence"); j >= 0 {
		seg = seg[:j]
	}
	if !strings.Contains(seg, "starved:no-surface 2") {
		t.Fatalf("headline omits starved: %q", seg)
	}
	sum := 0
	for _, n := range regexp.MustCompile(`\d+`).FindAllString(seg, -1) {
		v, _ := strconv.Atoi(n)
		sum += v
	}
	if sum != len(m.Registry) {
		t.Fatalf("headline sum=%d rows=%d seg=%q", sum, len(m.Registry), seg)
	}
}

func laneH1Fixture(t *testing.T, payloadMode string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"inventory.json": `{"target":"lab.example","endpoints":[{},{},{}]}`,
		"candidates.json": `[
			{"id":"EV-INFO1","module":"bc_x","title":"Info one","url":"https://lab.example/a","severity":"Info","confidence":"Low"},
			{"id":"EV-INFO2","module":"bc_y","title":"Info two","url":"https://lab.example/b","severity":"Info","confidence":"Low"},
			{"id":"EV-HARD","module":"inj_ssti","title":"SSTI","url":"https://lab.example/?q=x","severity":"High","confidence":"Low"},
			{"id":"EV-NR","module":"inj_hpp","title":"HPP","url":"https://lab.example/?a=1","severity":"Low","confidence":"Low"}]`,
		"findings.json":     `[]`,
		"rejected.json":     `[{"id":"EV-HARD","reason":"no OAST callback observed"}]`,
		"needs-review.json": `[{"id":"EV-NR","reason":"needs-review: target unreachable"}]`,
		"events.jsonl": "{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-INFO1\",\"verdict\":\"rejected\",\"detail\":\"info-advisory: never a finding\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-INFO2\",\"verdict\":\"rejected\",\"detail\":\"info-advisory: never a finding\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-HARD\",\"verdict\":\"rejected\",\"detail\":\"no OAST callback observed\"}\n" +
			"{\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-NR\",\"verdict\":\"needs-review\",\"detail\":\"needs-review: target unreachable\"}\n",
		"payload-stats.json": `{"mode":"` + payloadMode + `","armed":` + map[string]string{"on": "true", "off": "false"}[payloadMode] + `,"probes_sent_total":562}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// P4: one partition truth. Coverage line, counts map and the
// rejected split (hard rejected.json vs info-advisory demoted)
// must agree: unconfirmed 0, rejected 3 = 1 hard + 2 info,
// needs-review 1. 0.143 said coverage 32/4 vs counts 0/36.
func TestValidatePartitionOneTruthLaneH1(t *testing.T) {
	m, err := loadBundleModel(bundleOptions{RunDir: laneH1Fixture(t, "on")})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Candidates) != 0 || len(m.Rejected) != 3 || len(m.NeedsReview) != 1 {
		t.Fatalf("partitions cand=%d rej=%d nr=%d want 0/3/1", len(m.Candidates), len(m.Rejected), len(m.NeedsReview))
	}
	for _, want := range []string{
		"unconfirmed candidates: 0 distinct",
		"rejected: 3 (1 hard + 2 info-advisory demoted)",
		"needs-review: 1",
	} {
		if !strings.Contains(m.Coverage, want) {
			t.Fatalf("coverage missing %q:\n%s", want, m.Coverage)
		}
	}
	c := bundleCounts(m)
	if c["rejected"] != 3 || c["rejected_hard"] != 1 || c["info_advisory_demoted"] != 2 ||
		c["needs_review"] != 1 || c["unconfirmed_candidates"] != 0 {
		t.Fatalf("bundleCounts partition mismatch: %v", c)
	}
	if c["rejected_hard"]+c["info_advisory_demoted"] != c["rejected"] {
		t.Fatalf("rejected split does not sum: %v", c)
	}
	md := professionalReportMD(m)
	if !strings.Contains(md, "Rejected in validation: 3 (1 hard + 2 info-advisory demoted)") {
		t.Fatalf("report.md counts line partition mismatch")
	}
}

// P3: payload approval recorded (payload-stats mode=on) must
// thread into registry classification: payload-class tools are
// NOT "no approval was recorded"; exploit class stays blocked.
// Approval is never inferred: mode=off keeps approve-gated.
func TestPayloadApprovalThreadingLaneH1(t *testing.T) {
	rowFor := func(m *bundleModel, id string) registryRow {
		for _, r := range m.Registry {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("registry row %s missing", id)
		return registryRow{}
	}
	m, err := loadBundleModel(bundleOptions{RunDir: laneH1Fixture(t, "on")})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"bxss", "dirsearch", "ffuf", "feroxbuster"} {
		r := rowFor(m, id)
		if strings.Contains(r.Reason, "no approval was recorded") {
			t.Fatalf("%s still approve-blocked despite recorded payload approval: %s", id, r.Reason)
		}
		if r.Status == "blocked" && strings.Contains(r.Reason, "approve-gated") {
			t.Fatalf("%s blocked approve-gated despite approval: %s", id, r.Reason)
		}
	}
	if r := rowFor(m, "dirsearch"); !strings.Contains(r.Reason, "payload approval was recorded") {
		t.Fatalf("dirsearch reason must name recorded approval + real absence cause: %s", r.Reason)
	}
	// Exploit class: payload approval NEVER unblocks it.
	// (Registry row may read missing-binary first on a machine
	// without sqlmap installed -- still blocked, never
	// not-scheduled with approval noted.)
	for _, id := range []string{"sqlmap", "ghauri"} {
		r := rowFor(m, id)
		if r.Status != "blocked" || strings.Contains(r.Reason, "payload approval was recorded") {
			t.Fatalf("%s exploit gate weakened: status=%s reason=%s", id, r.Status, r.Reason)
		}
	}
	// Direct classify proof with a resolvable binary: armed
	// payload approval satisfies ONLY the payload gate.
	armed := runApprovals{PayloadArmed: true, Source: "payload-stats.json mode=on"}
	fake := tools.Tool{Name: "sqlmap", Binary: "go", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason := classifyToolNoEvidence(fake, tools.ToolContract{Name: "sqlmap", FeedsHunt: true, ApproveGate: "exploit"}, true, armed)
	if st != "blocked" || !strings.Contains(reason, "approve_gate=exploit") {
		t.Fatalf("exploit classify with payload approval: %s %s", st, reason)
	}
	st, reason = classifyToolNoEvidence(fake, tools.ToolContract{Name: "ffuf", FeedsHunt: true, ApproveGate: "payload"}, true, armed)
	if st == "blocked" || !strings.Contains(reason, "payload approval was recorded") {
		t.Fatalf("payload classify with approval: %s %s", st, reason)
	}
	st, reason = classifyToolNoEvidence(fake, tools.ToolContract{Name: "ffuf", FeedsHunt: true, ApproveGate: "payload"}, true, runApprovals{})
	if st != "blocked" || !strings.Contains(reason, "no approval was recorded") {
		t.Fatalf("payload classify without approval: %s %s", st, reason)
	}
	// No approval recorded: payload class stays approve-gated.
	m2, err := loadBundleModel(bundleOptions{RunDir: laneH1Fixture(t, "off")})
	if err != nil {
		t.Fatal(err)
	}
	if r := rowFor(m2, "dirsearch"); r.Status != "blocked" || !strings.Contains(r.Reason, "no approval was recorded") {
		t.Fatalf("dirsearch without approval must stay approve-gated: status=%s reason=%s", r.Status, r.Reason)
	}
}

// P6: katana-shaped status (parsed>0, raw saved) is productive,
// never degraded empty-unproven; a proven-empty status (raw +
// parser + channel answer, parsed 0) is empty, and an unproven
// zero-channel status stays degraded.
func TestKatanaOutcomeProofLaneH1(t *testing.T) {
	katana := discovery.ToolStatus{Tool: "katana", Found: true, Ran: true, Status: "ok",
		ExitCode: 0, StdoutBytes: 526835, Parsed: 400, NewItems: 316,
		RawSaved: true, RawPath: "discovery/raw/katana.out", ParserRan: true}
	if got := toolStatusOutcome(katana); got != "productive" {
		t.Fatalf("katana outcome=%s want productive", got)
	}
	provenEmpty := discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true, Status: "ok",
		ExitCode: 0, StdoutBytes: 128, Parsed: 0, RawSaved: true, ParserRan: true}
	if got := toolStatusOutcome(provenEmpty); got != "empty" {
		t.Fatalf("proven empty outcome=%s want empty", got)
	}
	unproven := discovery.ToolStatus{Tool: "afrog", Found: true, Ran: true, Status: "ok", ExitCode: 0}
	if got := toolStatusOutcome(unproven); got != "degraded" {
		t.Fatalf("unproven zero-channel outcome=%s want degraded", got)
	}
}

// P7: routing ledger reselect phase-rows are labelled in counts
// (598 lines / 594 distinct flows = 4 reselect rows, not dupes),
// and selected is distinct flows as well as rows.
func TestRoutingLedgerReselectCountsLaneH1(t *testing.T) {
	dir := t.TempDir()
	ledger := strings.Join([]string{
		`{"flow_id":"a.f1","tool":"a","phase":"hunt","selected":true,"decision_reason":"selected:signals=x"}`,
		`{"flow_id":"b.f1","tool":"b","phase":"hunt","selected":false,"decision_reason":"skipped:signal-absent:port.open"}`,
		`{"flow_id":"b.f1","tool":"b","phase":"hunt","selected":true,"decision_reason":"reselect:post-modules;selected:signals=port.open"}`,
		`{"flow_id":"c.f1","tool":"c","phase":"discover","selected":false,"decision_reason":"skipped:signal-absent:x"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "flow-decisions.jsonl"), []byte(ledger), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{}
	_, counts, _ := bundleLedgerFiles(m, dir)
	if counts["ledger_lines"] != 4 || counts["distinct_flow_ids"] != 3 {
		t.Fatalf("ledger counts lines/distinct wrong: %v", counts)
	}
	if counts["reselect_rows"] != 1 {
		t.Fatalf("reselect_rows=%d want 1 (counts=%v)", counts["reselect_rows"], counts)
	}
	if counts["selected_distinct_flows"] != 2 {
		t.Fatalf("selected_distinct_flows=%d want 2 (counts=%v)", counts["selected_distinct_flows"], counts)
	}
	if counts["ledger_lines"]-counts["reselect_rows"] != counts["distinct_flow_ids"] {
		t.Fatalf("lines-reselect must equal distinct flows here: %v", counts)
	}
}

// P3: session discover argv threads the recorded payload
// approval; without it, no payload flags (never inferred).
func TestDiscoverArgsPayloadThreadingLaneH1(t *testing.T) {
	armed := strings.Join(discoverArgsFor("lab.example", true, false, false), " ")
	if armed != "--target lab.example --deep --payloads --approve payloads" {
		t.Fatalf("armed discover args=%q", armed)
	}
	plain := strings.Join(discoverArgsFor("lab.example", false, true, false), " ")
	if plain != "--target lab.example --deep --aggressive" {
		t.Fatalf("unarmed discover args=%q (approval must not be inferred)", plain)
	}
}

// P6: the record funnel must not re-gate a proven empty
// against zero proof (katana degraded empty-unproven bug),
// and must still degrade an unproven empty.
func TestRecordOutcomeProofThreadingLaneH1(t *testing.T) {
	dir := t.TempDir()
	events.ResetProgress()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() { _ = em.Close(); events.SetCurrent(nil); events.ResetProgress() }()
	strat := &strategy.Strategy{Tool: "katana", Variants: []string{"base"}}
	ctx := strategy.InvocationContext{Tool: "katana", Phase: "discover", Target: "lab.example"}
	proven := discovery.ToolStatus{Tool: "katana", Found: true, Ran: true, Status: "ok",
		ExitCode: 0, StdoutBytes: 4096, Parsed: 0, RawSaved: true,
		RawPath: "discovery/raw/katana.out", ParserRan: true, Note: "ran OK, 0 URLs crawled"}
	recordStatusOutcome(dir, nil, strat, ctx, proven)
	unproven := discovery.ToolStatus{Tool: "afrog", Found: true, Ran: true, Status: "ok", ExitCode: 0, Note: "ran OK"}
	strat2 := &strategy.Strategy{Tool: "afrog", Variants: []string{"base"}}
	ctx2 := strategy.InvocationContext{Tool: "afrog", Phase: "hunt", Target: "lab.example"}
	recordStatusOutcome(dir, nil, strat2, ctx2, unproven)
	// Hunt runner with no proof at all: empty still degrades.
	strat3 := &strategy.Strategy{Tool: "nosqli", Variants: []string{"base"}}
	ctx3 := strategy.InvocationContext{Tool: "nosqli", Phase: "hunt", Target: "lab.example"}
	recordRunnerOutcome(dir, nil, strat3, ctx3, "empty", "")
	_ = em.Close()
	events.SetCurrent(nil)
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	verdict := map[string]string{}
	reason := map[string]string{}
	for _, ev := range evs {
		if ev.Type == "strategy_outcome" {
			verdict[ev.Item] = ev.Verdict
			reason[ev.Item] = ev.Detail
		}
	}
	if verdict["katana"] != "empty" {
		t.Fatalf("katana proven empty recorded %q (%s), want empty", verdict["katana"], reason["katana"])
	}
	if strings.Contains(reason["katana"], "empty-unproven") {
		t.Fatalf("katana reason still empty-unproven: %s", reason["katana"])
	}
	if verdict["afrog"] != "degraded" {
		t.Fatalf("afrog unproven recorded %q, want degraded", verdict["afrog"])
	}
	if verdict["nosqli"] != "degraded" {
		t.Fatalf("nosqli no-proof empty recorded %q, want degraded", verdict["nosqli"])
	}
}
