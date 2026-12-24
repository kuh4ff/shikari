package main

// Brain v2 Phase C C3 — validate feedback + candidate tagging
// (DESIGN.md §5.3/§6.1/§8 C3).
//
// TestCandidateStrategyTag pins §5.3: the tag survives the
// candidates.json round-trip, and an untagged candidate produces
// no feedback row at validate. TestValidateFeedbackHook pins
// §6.1: recordValidateFeedback (the emitVerdict hook) records
// the validate-time row (a second row for the same strategy)
// with the run's target type, and updates the audit trail's
// validate_outcome. TestValidateHookEndToEnd pins the wiring
// itself: cmdValidate on a tagged candidate records the row —
// the helper-only test would still pass if the emitVerdict call
// were deleted. TestParseHistoryAge pins the
// --strategy-history-age flag values (§5.2).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/tools"
)

func TestCandidateStrategyTag(t *testing.T) {
	// The tag survives the candidates.json round-trip.
	in := []core.Candidate{{
		ID: "c1", Module: "nuclei", Title: "t", URL: "https://example.test/",
		Severity: "Medium", Confidence: "High", Proof: "p",
		StrategyKey: "a3f9c21ea3f9c21e", StrategyTool: "nuclei",
		StrategyVariants: []string{"S97", "sev-high", "S66"},
	}}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out []core.Candidate
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out) != 1 || out[0].StrategyKey != "a3f9c21ea3f9c21e" ||
		out[0].StrategyTool != "nuclei" || len(out[0].StrategyVariants) != 3 {
		t.Fatalf("tag did not survive the round-trip: %+v", out)
	}
	// tagCandidates stamps the tag from a real strategy; a nil
	// strat leaves candidates untagged.
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	approvals := map[string]bool{}
	for gate := range tools.KnownApproveValues {
		approvals[gate] = true
	}
	eng, err := strategy.NewEngine(profs, nil, approvals, "", 3)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	s, err := eng.Select("nuclei", strategy.InvocationContext{
		Target: "hostinger.com", TargetType: "e-commerce", RunID: "tag-1", Index: 0,
	})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	tagged := tagCandidates([]core.Candidate{{ID: "c2"}}, &s)
	if tagged[0].StrategyKey != s.Key() || tagged[0].StrategyTool != "nuclei" ||
		len(tagged[0].StrategyVariants) != len(s.Variants) {
		t.Fatalf("tagCandidates stamped %+v, want key %s tool nuclei", tagged[0], s.Key())
	}
	untagged := tagCandidates([]core.Candidate{{ID: "c3"}}, nil)
	if untagged[0].StrategyKey != "" || untagged[0].StrategyTool != "" {
		t.Fatalf("nil strat must leave candidates untagged: %+v", untagged[0])
	}
	// An untagged candidate produces no feedback row at
	// validate (no store file is even created).
	dir := t.TempDir()
	recordValidateFeedback(dir, core.Candidate{ID: "c3"}, store.StrategyRejected)
	if _, err := os.Stat(store.DefaultPath(dir)); err == nil {
		t.Fatalf("untagged candidate created a store — no feedback row must be recorded")
	}
}

func TestValidateFeedbackHook(t *testing.T) {
	dir := t.TempDir()
	// A run dir with a plan (target type e-commerce) and an
	// audit entry for the strategy under test.
	if err := os.WriteFile(filepath.Join(dir, "targettype-plan.json"),
		[]byte(`{"target":"hostinger.com","class":"e-commerce"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	approvals := map[string]bool{}
	for gate := range tools.KnownApproveValues {
		approvals[gate] = true
	}
	eng, err := strategy.NewEngine(profs, nil, approvals, "", 3)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	s, err := eng.Select("nuclei", strategy.InvocationContext{
		Target: "hostinger.com", TargetType: "e-commerce", RunID: "vfh-1", Index: 0,
	})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	ctx := strategy.InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "hostinger.com",
		TargetType: "e-commerce", RunID: "vfh-1", Index: 0, Budget: 3}
	if err := strategy.WriteStrategyRecord(dir, s, ctx, store.StrategyConfirmed); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	// The tool-time row already exists (the hunt recorded it).
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.RecordStrategy(store.StrategyRecord{
		Tool: "nuclei", TargetType: "e-commerce", Variants: s.Variants,
		Outcome: store.StrategyConfirmed,
		// An hour ago — strictly older than the validate row,
		// so recency is deterministic, not a same-second id tie.
		RecordedAt: time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("tool-time record: %v", err)
	}
	_ = st.Close()

	// Validate rejects the tagged candidate: a SECOND row for
	// the same strategy, target type from the plan.
	cd := core.Candidate{ID: "c1", StrategyKey: s.Key(), StrategyTool: "nuclei",
		StrategyVariants: append([]string{}, s.Variants...)}
	recordValidateFeedback(dir, cd, store.StrategyRejected)
	st2, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	rec, ok, err := st2.LookupStrategy("nuclei", "e-commerce", s.Key())
	if err != nil || !ok {
		t.Fatalf("validate row missing: ok=%v err=%v", ok, err)
	}
	if rec.Outcome != store.StrategyRejected {
		t.Fatalf("validate row outcome=%q, want rejected (the newer row must win)", rec.Outcome)
	}
	if rec.TargetType != "e-commerce" {
		t.Fatalf("validate row target_type=%q, want e-commerce (from targettype-plan.json)", rec.TargetType)
	}
	c, err := st2.Counts()
	if err != nil || c.Strategy != 2 {
		t.Fatalf("strategy rows = %d, want 2 (tool-time confirmed + validate rejected)", c.Strategy)
	}
	// The audit trail's validate_outcome is set on the entry.
	raw, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("read strategy.json: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("strategy.json: %v", err)
	}
	if len(recs) != 1 || recs[0]["validate_outcome"] != "rejected" {
		t.Fatalf("validate_outcome=%v, want rejected: %s", recs[0]["validate_outcome"], strings.TrimSpace(string(raw)))
	}
	// A verdict that is neither confirmed nor rejected records
	// nothing (emitVerdict only ever emits those two).
	before, _ := st2.Counts()
	recordValidateFeedback(dir, cd, "bogus")
	after, _ := st2.Counts()
	if after.Strategy != before.Strategy {
		t.Fatalf("bogus verdict recorded a row: %d -> %d", before.Strategy, after.Strategy)
	}
	// Close st2 BEFORE assertStoreClosed: on Windows os.Remove
	// fails while any handle is open (Linux allows it), so the
	// deferred close ran too late. store.Close is not
	// idempotent — no defer remains for st2.
	_ = st2.Close()
	assertStoreClosed(t, dir)
}

// TestValidateHookEndToEnd pins the emitVerdict wiring itself
// (§6.1): a tagged candidate rejected by cmdValidate (scope-block,
// deterministic, no network) must gain a validate-time row in
// strategy_history and a validate_outcome in the audit. The
// helper-only TestValidateFeedbackHook would still pass if the
// emitVerdict call were deleted; this test fails then — it is
// the N3 negative control's target.
func TestValidateHookEndToEnd(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "targettype-plan.json"),
		[]byte(`{"target":"kuashal.tech","class":"e-commerce"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	approvals := map[string]bool{}
	for gate := range tools.KnownApproveValues {
		approvals[gate] = true
	}
	eng, err := strategy.NewEngine(profs, nil, approvals, "", 3)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	s, err := eng.Select("nuclei", strategy.InvocationContext{
		Target: "kuashal.tech", TargetType: "e-commerce", RunID: "vhe-1", Index: 0,
	})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	eng.Close()
	ctx := strategy.InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "kuashal.tech",
		TargetType: "e-commerce", RunID: "vhe-1", Index: 0, Budget: 3}
	if err := strategy.WriteStrategyRecord(dir, s, ctx, store.StrategyConfirmed); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.RecordStrategy(store.StrategyRecord{
		Tool: "nuclei", TargetType: "e-commerce", Variants: s.Variants,
		Outcome: store.StrategyConfirmed,
		// An hour ago — strictly older than the validate row,
		// so recency is deterministic, not a same-second id tie.
		RecordedAt: time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("tool-time record: %v", err)
	}
	_ = st.Close()
	// The scope-blocked candidate, tagged with the strategy it
	// came from. Mirrors TestValidateScopeBlockedRecorded
	// (deterministic, no network); only this one candidate, so
	// exactly one verdict is emitted.
	cands, err := json.Marshal([]core.Candidate{{
		ID: "EV-H32-002", Module: "h32_dns", Title: "dangling CNAME",
		URL:      "https://api-escrower-backend-2026.azurewebsites.net",
		Severity: "Medium", Confidence: "Low",
		OWASP: "OWASP:2025 A05", CWE: "CWE-451", Proof: "x",
		StrategyKey: s.Key(), StrategyTool: "nuclei",
		StrategyVariants: append([]string{}, s.Variants...),
	}})
	if err != nil {
		t.Fatalf("marshal candidates: %v", err)
	}
	writeValidateFixture(t, dir,
		"target: kuashal.tech\nin_scope:\n  - kuashal.tech\nrate_limit: 5\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		string(cands))
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	st2, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	counts, _ := st2.Counts()
	if counts.Strategy != 2 {
		t.Fatalf("want 2 strategy rows (tool-time + validate), got %d", counts.Strategy)
	}
	rec, ok, err := st2.LookupStrategy("nuclei", "e-commerce", s.Key())
	if err != nil || !ok {
		t.Fatalf("validate row missing: ok=%v err=%v", ok, err)
	}
	if rec.Outcome != store.StrategyRejected {
		t.Fatalf("validate row outcome=%q, want rejected", rec.Outcome)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("read strategy.json: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("strategy.json: %v", err)
	}
	if len(recs) != 1 || recs[0]["validate_outcome"] != "rejected" {
		t.Fatalf("validate_outcome=%v, want rejected: %s", recs[0]["validate_outcome"], strings.TrimSpace(string(raw)))
	}
	// Close st2 BEFORE assertStoreClosed: on Windows os.Remove
	// fails while any handle is open (Linux allows it), so the
	// deferred close ran too late. store.Close is not
	// idempotent — no defer remains for st2.
	_ = st2.Close()
	assertStoreClosed(t, dir)
}

func TestParseHistoryAge(t *testing.T) {
	cases := map[string]int64{
		"0":   0,
		"72h": 72,
		"7d":  7 * 24,
		"30d": 30 * 24,
		"1d":  24,
	}
	for raw, wantHours := range cases {
		d, err := parseHistoryAge(raw)
		if err != nil {
			t.Fatalf("parseHistoryAge(%q): %v", raw, err)
		}
		if int64(d.Hours()) != wantHours {
			t.Fatalf("parseHistoryAge(%q) = %v, want %dh", raw, d, wantHours)
		}
	}
	for _, bad := range []string{"bogus", "-1d", "-5h", "3w", "d"} {
		if _, err := parseHistoryAge(bad); err == nil {
			t.Fatalf("parseHistoryAge(%q) must be an error", bad)
		}
	}
	// The flag reaches the engine with the 30d default and an
	// explicit override.
	dir := t.TempDir()
	chdir(t, dir)
	eng, _, err := buildStrategyEngine(nil, dir)
	if err != nil || eng == nil {
		t.Fatalf("buildStrategyEngine: %v eng=%v", err, eng)
	}
	if eng.HistoryMaxAge.Hours() != 30*24 {
		t.Fatalf("default HistoryMaxAge = %v, want 720h (30d)", eng.HistoryMaxAge)
	}
	eng.Close()
	eng2, _, err := buildStrategyEngine([]string{"--strategy-history-age", "7d"}, dir)
	if err != nil || eng2 == nil {
		t.Fatalf("buildStrategyEngine 7d: %v eng=%v", err, eng2)
	}
	if eng2.HistoryMaxAge.Hours() != 7*24 {
		t.Fatalf("HistoryMaxAge = %v, want 168h (7d)", eng2.HistoryMaxAge)
	}
	eng2.Close()
	if _, _, err := buildStrategyEngine([]string{"--strategy-history-age", "bogus"}, dir); err == nil {
		t.Fatalf("a bad --strategy-history-age must fail loudly")
	}
	assertStoreClosed(t, dir)
}
