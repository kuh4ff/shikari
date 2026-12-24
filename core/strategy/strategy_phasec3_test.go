// Brain v2 Phase C C3 tests (feedback live, DESIGN.md §6.2/§8):
// the §6.2 loop end to end, rejected-wins recency, aging, the
// WAF weights rule, and the audit fields. All tests use a real
// *store.Store as History (the fake in strategy_test.go cannot
// hold rows). RecordedAt values are explicit and increasing so
// recency is deterministic (newID ties within one second are
// random — never rely on insertion order alone).
package strategy

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/store"
)

func mustStoreEngine(t *testing.T, st *store.Store, maxAge time.Duration) *Engine {
	t.Helper()
	e := mustEngine(t, st, allApprovals())
	e.HistoryMaxAge = maxAge
	return e
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "shikari.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func recordAt(t *testing.T, st *store.Store, tool, targetType string, variants []string, outcome string, at time.Time) {
	t.Helper()
	if err := st.RecordStrategy(store.StrategyRecord{
		Tool: tool, TargetType: targetType, Variants: variants,
		Outcome: outcome, RecordedAt: at.UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
}

// firstCandidate returns the strategy Select builds first for a
// runID (nil history = no history influence, pure seed).
func firstCandidate(t *testing.T, runID string) Strategy {
	t.Helper()
	e := mustEngine(t, nil, allApprovals())
	s, err := e.Select("nuclei", InvocationContext{
		Target: "hostinger.com", TargetType: "e-commerce",
		RunID: runID, Index: 0,
	})
	if err != nil {
		t.Fatalf("Select(%s): %v", runID, err)
	}
	return s
}

// runIDForKey finds a runID whose first candidate has the given
// key (seed search — deterministic, the engine is seeded).
// One engine is reused for the whole search (profile load is
// not free).
func runIDForKey(t *testing.T, key string) string {
	t.Helper()
	e := mustEngine(t, nil, allApprovals())
	for i := 0; i < 2000; i++ {
		runID := "fb-search-" + itoa(i)
		s, err := e.Select("nuclei", InvocationContext{
			Target: "hostinger.com", TargetType: "e-commerce",
			RunID: runID, Index: 0,
		})
		if err != nil {
			t.Fatalf("Select(%s): %v", runID, err)
		}
		if s.Key() == key {
			return runID
		}
	}
	t.Fatalf("no runID in 2000 builds first candidate %s", key)
	return ""
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := []byte{}
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

// TestFeedbackLoopEndToEnd is the §6.2 scenario, step by step:
// S(empty) -> demote, S(confirmed) -> promote, S(rejected at
// validate) -> demote on the next Select. "S96"/"S97" here are
// whatever the seed picks first (s1) and its demotion retry
// (s2) — the scenario is about the loop, not the literal IDs.
func TestFeedbackLoopEndToEnd(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "fb-loop-1", Index: 0}

	// Step 1: hunt N selects s1; the tool produces 0
	// candidates -> (nuclei, e-commerce, s1, empty).
	eng := mustStoreEngine(t, st, DefaultHistoryMaxAge)
	s1, err := eng.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select s1: %v", err)
	}
	recordAt(t, st, "nuclei", "e-commerce", s1.Variants, store.StrategyEmpty, now.Add(-30*time.Minute)) // post poison-cutoff (fixwave 2026-12-19): pre-fix empty rows are ignored by design

	// Step 2: hunt N+1, same ctx: s1 is demoted (exact empty
	// row), the engine retries and selects s2.
	s2, err := eng.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select s2: %v", err)
	}
	if s2.Key() == s1.Key() {
		t.Fatalf("demoted s1 was selected again: %s", s1.Key())
	}
	if s2.HistorySource != "exact" || len(s2.Demoted) != 1 || s2.Demoted[0] != s1.Key() {
		t.Fatalf("s2 audit: source=%q demoted=%v, want exact/[s1]", s2.HistorySource, s2.Demoted)
	}
	if !strings.Contains(s2.Reason, "demoted") {
		t.Fatalf("s2 Reason lacks the demotion note: %q", s2.Reason)
	}
	// Step 3: the tool produces candidates -> confirmed.
	recordAt(t, st, "nuclei", "e-commerce", s2.Variants, store.StrategyConfirmed, now.Add(-20*time.Minute))

	// Step 4: validate rejects one candidate -> a SECOND row
	// for the same strategy (append-only, not an update).
	recordAt(t, st, "nuclei", "e-commerce", s2.Variants, store.StrategyRejected, now.Add(-10*time.Minute))

	// Step 5: hunt N+2 must build s2 first (find a runID whose
	// seed does) and demote it — the newer rejected row wins
	// over the older confirmed row (§5.1 rule 1).
	runID2 := runIDForKey(t, s2.Key())
	ctx2 := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: runID2, Index: 0}
	s3, err := eng.Select("nuclei", ctx2)
	if err != nil {
		t.Fatalf("Select s3: %v", err)
	}
	if s3.Key() == s2.Key() {
		t.Fatalf("validate-rejected s2 was selected again: %s", s2.Key())
	}
	found := false
	for _, k := range s3.Demoted {
		if k == s2.Key() {
			found = true
		}
	}
	if !found {
		t.Fatalf("s3 demoted=%v, want it to contain s2 %s", s3.Demoted, s2.Key())
	}

	// Step 6: s3 confirmed at tool time AND at validate time
	// (two rows, same outcome) -> the next Select promotes it.
	recordAt(t, st, "nuclei", "e-commerce", s3.Variants, store.StrategyConfirmed, now.Add(-30*time.Minute))
	recordAt(t, st, "nuclei", "e-commerce", s3.Variants, store.StrategyConfirmed, now)
	runID3 := runIDForKey(t, s3.Key())
	ctx3 := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: runID3, Index: 0}
	s4, err := eng.Select("nuclei", ctx3)
	if err != nil {
		t.Fatalf("Select s4: %v", err)
	}
	if !s4.HistoryUsed || s4.Key() != s3.Key() {
		t.Fatalf("s3 was not promoted: history_used=%v key=%s want %s", s4.HistoryUsed, s4.Key(), s3.Key())
	}
	if s4.HistorySource != "exact" {
		t.Fatalf("s4 history_source=%q, want exact", s4.HistorySource)
	}
}

// TestFeedbackRejectedWins: a confirmed row followed by a newer
// rejected row for the same (tool, target-type, strategy) ->
// the engine demotes (§5.1 rule 1). The control case (confirmed
// only) promotes.
func TestFeedbackRejectedWins(t *testing.T) {
	now := time.Now().UTC()
	s0 := firstCandidate(t, "fb-rw-1")
	// Control: confirmed only -> promote.
	stC := openTestStore(t)
	recordAt(t, stC, "nuclei", "e-commerce", s0.Variants, store.StrategyConfirmed, now.Add(-2*time.Hour))
	engC := mustStoreEngine(t, stC, DefaultHistoryMaxAge)
	promoted, err := engC.Select("nuclei", InvocationContext{
		Target: "hostinger.com", TargetType: "e-commerce", RunID: "fb-rw-1", Index: 0,
	})
	if err != nil {
		t.Fatalf("control Select: %v", err)
	}
	if !promoted.HistoryUsed || promoted.Key() != s0.Key() {
		t.Fatalf("confirmed-only row was not promoted: history_used=%v key=%s want %s",
			promoted.HistoryUsed, promoted.Key(), s0.Key())
	}
	// Rejected wins: a newer rejected row for the same strategy.
	st := openTestStore(t)
	recordAt(t, st, "nuclei", "e-commerce", s0.Variants, store.StrategyConfirmed, now.Add(-2*time.Hour))
	recordAt(t, st, "nuclei", "e-commerce", s0.Variants, store.StrategyRejected, now.Add(-1*time.Hour))
	eng := mustStoreEngine(t, st, DefaultHistoryMaxAge)
	demoted, err := eng.Select("nuclei", InvocationContext{
		Target: "hostinger.com", TargetType: "e-commerce", RunID: "fb-rw-1", Index: 0,
	})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if demoted.Key() == s0.Key() {
		t.Fatalf("newer rejected row did not demote: %s selected again", s0.Key())
	}
	if len(demoted.Demoted) == 0 || demoted.Demoted[0] != s0.Key() {
		t.Fatalf("demoted=%v, want [s0 %s]", demoted.Demoted, s0.Key())
	}
	if demoted.HistoryUsed {
		t.Fatalf("a demoted retry must not claim history_used")
	}
}

// TestFeedbackAging: a row older than the window is ignored
// (lookup returns no history; history_aged_out is true in the
// audit). Controls: no aging (maxAge 0) promotes the old row;
// a recent row promotes inside the window.
func TestFeedbackAging(t *testing.T) {
	now := time.Now().UTC()
	s0 := firstCandidate(t, "fb-age-1")
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "fb-age-1", Index: 0}

	st := openTestStore(t)
	recordAt(t, st, "nuclei", "e-commerce", s0.Variants, store.StrategyConfirmed, now.Add(-42*24*time.Hour))
	// Store level: the aged lookup misses; the un-aged wrapper finds it.
	if _, ok, err := st.LookupStrategyAged("nuclei", "e-commerce", s0.Key(), DefaultHistoryMaxAge); err != nil || ok {
		t.Fatalf("aged lookup must miss a 42d-old row: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.LookupStrategy("nuclei", "e-commerce", s0.Key()); err != nil || !ok {
		t.Fatalf("un-aged lookup must find the 42d-old row: ok=%v err=%v", ok, err)
	}
	if age, agedOut, err := st.HistoryAgedOut("nuclei", DefaultHistoryMaxAge); err != nil || !agedOut || math.Abs(age-42) > 0.2 {
		t.Fatalf("HistoryAgedOut = (%.1f, %v, %v), want (42.0, true, nil)", age, agedOut, err)
	}
	// Engine level: 30d window ignores the row — fresh
	// candidate, aged out in the audit.
	eng := mustStoreEngine(t, st, DefaultHistoryMaxAge)
	sel, err := eng.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if sel.HistoryUsed {
		t.Fatalf("a 42d-old row must not promote: history_used=true")
	}
	if sel.HistorySource != "none" || sel.HistoryAgeDays != -1 || !sel.HistoryAgedOut {
		t.Fatalf("audit: source=%q age=%.1f aged_out=%v, want none/-1/true",
			sel.HistorySource, sel.HistoryAgeDays, sel.HistoryAgedOut)
	}
	if !strings.Contains(sel.Reason, "aged out (42.0d > 30d)") {
		t.Fatalf("Reason lacks the aging decision: %q", sel.Reason)
	}
	// Control 1: maxAge 0 (no aging) promotes the old row.
	eng0 := mustStoreEngine(t, st, 0)
	sel0, err := eng0.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select no-aging: %v", err)
	}
	if !sel0.HistoryUsed || sel0.Key() != s0.Key() || sel0.HistoryAgedOut {
		t.Fatalf("no-aging Select must promote the old row: history_used=%v key=%s aged_out=%v",
			sel0.HistoryUsed, sel0.Key(), sel0.HistoryAgedOut)
	}
	// Control 2: a 10d-old row promotes inside the 30d window.
	st2 := openTestStore(t)
	recordAt(t, st2, "nuclei", "e-commerce", s0.Variants, store.StrategyConfirmed, now.Add(-10*24*time.Hour))
	eng2 := mustStoreEngine(t, st2, DefaultHistoryMaxAge)
	sel2, err := eng2.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select recent: %v", err)
	}
	if !sel2.HistoryUsed || sel2.Key() != s0.Key() || sel2.HistoryAgedOut {
		t.Fatalf("recent row must promote: history_used=%v key=%s aged_out=%v",
			sel2.HistoryUsed, sel2.Key(), sel2.HistoryAgedOut)
	}
	if math.Abs(sel2.HistoryAgeDays-10) > 0.2 {
		t.Fatalf("history_age_days=%.1f, want ~10", sel2.HistoryAgeDays)
	}
}

// TestWAFWeights pins §5.4: waf-block / rate-limit prefer
// encoding S03/S06/S09 + timing S61/S64 for the SQLi/XSS
// families only; challenge applies no preference and notes it.
func TestWAFWeights(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	// Direct weights: dalfox gets the WAF preference.
	w := e.weightsForTool("dalfox", InvocationContext{WAFSignal: "waf-block"})
	if got := w.dims["encoding"]; len(got) < 3 || got[0] != "S03" || got[1] != "S06" || got[2] != "S09" {
		t.Fatalf("dalfox waf-block encoding weights=%v, want [S03 S06 S09 ...]", got)
	}
	if got := w.dims["timing"]; len(got) < 2 || got[0] != "S61" || got[1] != "S64" {
		t.Fatalf("dalfox waf-block timing weights=%v, want [S61 S64 ...]", got)
	}
	// rate-limit behaves the same.
	w = e.weightsForTool("sqlmap", InvocationContext{WAFSignal: "rate-limit"})
	if got := w.dims["encoding"]; len(got) < 3 || got[0] != "S03" {
		t.Fatalf("sqlmap rate-limit encoding weights=%v, want S03 first", got)
	}
	// A non-adjacent tool gets no WAF preference.
	w = e.weightsForTool("nuclei", InvocationContext{WAFSignal: "waf-block"})
	for _, vals := range w.dims {
		for _, v := range vals {
			if v == "S03" || v == "S06" || v == "S09" {
				t.Fatalf("nuclei must not get WAF encoding weights, got %v", w.dims)
			}
		}
	}
	// Challenge: no preference, and Select notes it — the
	// selection is byte-identical to the no-signal selection
	// for the same seed.
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "fb-waf-1", Index: 0}
	plain, err := e.Select("dalfox", ctx)
	if err != nil {
		t.Fatalf("Select plain: %v", err)
	}
	chalCtx := ctx
	chalCtx.WAFSignal = "challenge"
	chal, err := e.Select("dalfox", chalCtx)
	if err != nil {
		t.Fatalf("Select challenge: %v", err)
	}
	if chal.Key() != plain.Key() {
		t.Fatalf("challenge must not change the selection: %s vs %s", chal.Key(), plain.Key())
	}
	if !strings.Contains(chal.Reason, "waf_signal: challenge, no bypass attempted") {
		t.Fatalf("challenge Reason lacks the audit note: %q", chal.Reason)
	}
	// Distribution: over 200 seeds the WAF preference draws
	// the preferred encodings more often than the unweighted
	// draw (deterministic — seeded).
	count := func(signal string) int {
		n := 0
		for i := 0; i < 200; i++ {
			c := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce",
				RunID: "fb-waf-dist-" + itoa(i), Index: 0, WAFSignal: signal}
			s, err := e.Select("dalfox", c)
			if err != nil {
				t.Fatalf("Select dist: %v", err)
			}
			if enc, ok := s.Picks["encoding"]; ok && (enc == "S03" || enc == "S06" || enc == "S09") {
				n++
			}
		}
		return n
	}
	weighted, unweighted := count("waf-block"), count("")
	if weighted <= unweighted {
		t.Fatalf("WAF weights did not prefer encodings: weighted=%d unweighted=%d (want weighted > unweighted)", weighted, unweighted)
	}
	t.Logf("dalfox encoding preference: waf-block %d/200 vs unweighted %d/200", weighted, unweighted)
}

// TestAuditFields pins §6.3: the audit record carries the
// feedback fields, and UpdateStrategyOutcome sets
// validate_outcome on the matching entry (most recent match).
func TestAuditFields(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	s0 := firstCandidate(t, "fb-audit-1")
	recordAt(t, st, "nuclei", "e-commerce", s0.Variants, store.StrategyConfirmed, now.Add(-2*time.Hour))
	eng := mustStoreEngine(t, st, DefaultHistoryMaxAge)
	eng.Budget = 3
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "fb-audit-1", Index: 0, Budget: eng.Budget}
	sel, err := eng.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if !sel.HistoryUsed {
		t.Fatalf("expected a promoted selection")
	}
	dir := t.TempDir()
	if err := WriteStrategyRecord(dir, sel, ctx, store.StrategyConfirmed); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("read strategy.json: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("strategy.json has %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec["history_source"] != "exact" {
		t.Fatalf("history_source=%v, want exact", rec["history_source"])
	}
	if rec["strategy_key"] != sel.Key() {
		t.Fatalf("strategy_key=%v, want %s", rec["strategy_key"], sel.Key())
	}
	if rec["promoted_from"] != sel.Key() {
		t.Fatalf("promoted_from=%v, want %s", rec["promoted_from"], sel.Key())
	}
	if rec["budget_used"] != float64(1) || rec["budget"] != float64(3) {
		t.Fatalf("budget_used=%v budget=%v, want 1/3", rec["budget_used"], rec["budget"])
	}
	if age, ok := rec["history_age_days"].(float64); !ok || age < 0 {
		t.Fatalf("history_age_days=%v, want >= 0", rec["history_age_days"])
	}
	if _, ok := rec["validate_outcome"]; ok {
		t.Fatalf("validate_outcome must be absent while unvalidated, got %v", rec["validate_outcome"])
	}
	// UpdateStrategyOutcome sets it on the matching entry.
	if err := UpdateStrategyOutcome(dir, sel.Key(), store.StrategyRejected); err != nil {
		t.Fatalf("UpdateStrategyOutcome: %v", err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "strategy.json"))
	_ = json.Unmarshal(raw, &recs)
	if recs[0]["validate_outcome"] != "rejected" {
		t.Fatalf("validate_outcome=%v, want rejected", recs[0]["validate_outcome"])
	}
	// No match is a no-op (nil), a bad outcome is an error, a
	// missing file is an error.
	if err := UpdateStrategyOutcome(dir, "deadbeefdeadbeef", store.StrategyConfirmed); err != nil {
		t.Fatalf("no-match update must be a no-op nil: %v", err)
	}
	if err := UpdateStrategyOutcome(dir, sel.Key(), "bogus"); err == nil {
		t.Fatalf("bad outcome must be an error")
	}
	if err := UpdateStrategyOutcome(filepath.Join(dir, "missing"), sel.Key(), store.StrategyConfirmed); err == nil {
		t.Fatalf("missing strategy.json must be an error")
	}
}
