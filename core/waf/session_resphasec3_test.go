// Resilience Phase C C3 tests (DESIGN.md §6 C3): the feedback
// loop (§3.3 — variant order from history) and the shared hunt
// budget (§3.5).
package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/proxy"
	"shikari/core/store"
)

// openWAFTestStore opens a throwaway store for one test (the
// real *store.Store — the Session consults history through
// its Recorder, so the test needs the real lookup, not the
// narrow fakeRecorder from waf_test.go).
func openWAFTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "waf-test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// seedWAFRow writes one history row. recordedAt zero means
// "now" (RecordStrategy fills it in).
func seedWAFRow(t *testing.T, st *store.Store, tool, targetType string, variants []string, outcome, note string, recordedAt time.Time) {
	t.Helper()
	rec := store.StrategyRecord{Tool: tool, TargetType: targetType, Variants: variants, Outcome: outcome, Note: note}
	if !recordedAt.IsZero() {
		rec.RecordedAt = recordedAt.UTC().Format(time.RFC3339)
	}
	if err := st.RecordStrategy(rec); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
}

// nextIDs drains n Next calls for one point and returns the
// variant ids in order (failing the test when a call refuses).
func nextIDs(t *testing.T, s *Session, pointKey, kind string, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		v, _, ok := s.Next(SignalWAFBlock, pointKey, kind)
		if !ok {
			t.Fatalf("Next #%d refused, want allowed", i+1)
		}
		ids = append(ids, v.ID)
	}
	return ids
}

// readStrategyJSON reads <dir>/strategy.json as a generic
// record list (for audit-field assertions).
func readStrategyJSON(t *testing.T, dir string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json not written: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	return recs
}

func joinIDs(ids []string) string { return strings.Join(ids, ",") }

// TestWAFVariantOrderFromHistory (the headline test): history
// holds (sqli-deep, e-commerce, [double-encode]) -> confirmed
// and ([comment-spaces]) -> empty. Next must try
// double-encode first and comment-spaces LAST — demoted, not
// deleted: all four variants are still tried. The confirmed
// row is seeded 2 days old so the selection record's
// history_age_days is observable (a just-now row ages 0.0 and
// omitempty drops it — the audit.go note).
func TestWAFVariantOrderFromHistory(t *testing.T) {
	dir := t.TempDir()
	st := openWAFTestStore(t)
	now := time.Now()
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyConfirmed,
		"waf waf-block -> double-encode (status 200)", now.Add(-48*time.Hour))
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"comment-spaces"}, store.StrategyEmpty,
		"waf waf-block -> comment-spaces (status 403)", now)
	// MaxPerPoint 4 (test-only, to observe all four variants —
	// the production bound is 3/point; the ORDER is what this
	// test pins).
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", AuditDir: dir, Recorder: st, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	ids := make([]string, 0, 4)
	for i := 0; i < 4; i++ {
		v, _, ok := s.Next(SignalWAFBlock, "p1", "query")
		if !ok {
			t.Fatalf("Next #%d refused, want allowed", i+1)
		}
		ids = append(ids, v.ID)
		// Report each attempt (blocked) as the probe loop
		// would — the order is cached per point, so the fresh
		// empty rows Report writes must NOT reorder the point
		// mid-flight (without the cache, the empty row for
		// double-encode written here would demote it before
		// the next Next and the order below would break).
		s.Report("p1", v, SignalWAFBlock, 403)
	}
	want := "double-encode,browser-ua,post-method,comment-spaces"
	if got := joinIDs(ids); got != want {
		t.Errorf("variant order = %q, want %q (confirmed first, empty last, both tried)", got, want)
	}
	// The audit trail: exactly 4 records (one per selection —
	// Report UPDATES the pending record, it does not write a
	// second one), each with its outcome filled in.
	recs := readStrategyJSON(t, dir)
	if len(recs) != 4 {
		t.Fatalf("strategy.json records = %d, want 4 (one per selection, Report updates in place)", len(recs))
	}
	for i, r := range recs {
		if r["outcome"] != "empty" {
			t.Errorf("record %d outcome = %v, want empty (all four reported blocked)", i, r["outcome"])
		}
		if r["point_key"] != "p1" {
			t.Errorf("record %d point_key = %v, want p1", i, r["point_key"])
		}
	}
	first := recs[0]
	if first["history_source"] != "exact" {
		t.Errorf("first record history_source = %v, want exact", first["history_source"])
	}
	if first["history_age_days"] != float64(2) {
		t.Errorf("first record history_age_days = %v, want 2 (row seeded 48h ago)", first["history_age_days"])
	}
	demoted, _ := first["demoted"].([]any)
	if len(demoted) != 1 || demoted[0] != "comment-spaces" {
		t.Errorf("first record demoted = %v, want [comment-spaces]", first["demoted"])
	}
}

// TestWAFVariantOrderNoHistory: an empty store (and a nil
// recorder) means the fixed catalog order — today's
// behaviour, byte-identical.
func TestWAFVariantOrderNoHistory(t *testing.T) {
	st := openWAFTestStore(t)
	want := "double-encode,comment-spaces,browser-ua,post-method"
	for _, tc := range []struct {
		name string
		rec  HistoryRecorder
	}{
		{"empty store", st},
		{"nil recorder", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSession(SessionConfig{
				Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
				RunID: "run-1", Recorder: tc.rec, MaxPerPoint: 4,
				Sleep: func(time.Duration) {},
			})
			if got := joinIDs(nextIDs(t, s, "p1", "query", 4)); got != want {
				t.Errorf("variant order = %q, want fixed catalog %q", got, want)
			}
		})
	}
}

// TestWAFVariantOrderAgedOut: a 40-day-old confirmed row is
// ignored (aging §3.3 / Brain v2 §5.2, 30d window) — the
// order is the fixed catalog order, and the audit records
// history_aged_out.
func TestWAFVariantOrderAgedOut(t *testing.T) {
	dir := t.TempDir()
	st := openWAFTestStore(t)
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyConfirmed,
		"waf waf-block -> double-encode (status 200)", time.Now().Add(-40*24*time.Hour))
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", AuditDir: dir, Recorder: st, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	want := "double-encode,comment-spaces,browser-ua,post-method"
	if got := joinIDs(nextIDs(t, s, "p1", "query", 4)); got != want {
		t.Errorf("variant order = %q, want fixed catalog %q (40d-old row must be ignored)", got, want)
	}
	recs := readStrategyJSON(t, dir)
	if len(recs) == 0 {
		t.Fatal("no selection records written")
	}
	if recs[0]["history_source"] != "none" {
		t.Errorf("first record history_source = %v, want none (aged-out row is not history)", recs[0]["history_source"])
	}
	if recs[0]["history_aged_out"] != true {
		t.Errorf("first record history_aged_out = %v, want true (tool has rows, all older than 30d)", recs[0]["history_aged_out"])
	}
}

// TestWAFVariantOrderRecencyVeto: a confirmed row followed by
// a NEWER empty row for the same variant demotes it (Brain v2
// §5.1 rule 1 — recency wins within the exact match; the
// store-level rule is pinned by TestFeedbackRejectedWins, this
// pins it through the WAF order).
func TestWAFVariantOrderRecencyVeto(t *testing.T) {
	st := openWAFTestStore(t)
	now := time.Now()
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyConfirmed,
		"waf waf-block -> double-encode (status 200)", now.Add(-48*time.Hour))
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyEmpty,
		"waf waf-block -> double-encode (status 403)", now)
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", Recorder: st, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	want := "comment-spaces,browser-ua,post-method,double-encode"
	if got := joinIDs(nextIDs(t, s, "p1", "query", 4)); got != want {
		t.Errorf("variant order = %q, want %q (newer empty vetoes older confirmed)", got, want)
	}
}

// TestWAFVariantOrderChallengeRowIgnored: an "empty" row
// caused by a challenge is NOT the variant's failure (§3.3)
// — comment-spaces stays in catalog position instead of
// being demoted last.
func TestWAFVariantOrderChallengeRowIgnored(t *testing.T) {
	st := openWAFTestStore(t)
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"comment-spaces"}, store.StrategyEmpty,
		"waf challenge -> comment-spaces (status 403) point=p0 attempt=1/3 proxy=", time.Now())
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", Recorder: st, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	want := "double-encode,comment-spaces,browser-ua,post-method"
	if got := joinIDs(nextIDs(t, s, "p1", "query", 4)); got != want {
		t.Errorf("variant order = %q, want fixed catalog %q (challenge row must not demote)", got, want)
	}
}

// TestWAFVariantOrderUnknownSkipsHistory: targetType
// "unknown" skips the lookup (§5.6) — the seeded e-commerce
// history must not reorder anything.
func TestWAFVariantOrderUnknownSkipsHistory(t *testing.T) {
	st := openWAFTestStore(t)
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyConfirmed,
		"waf waf-block -> double-encode (status 200)", time.Now())
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"comment-spaces"}, store.StrategyEmpty,
		"waf waf-block -> comment-spaces (status 403)", time.Now())
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "unknown",
		RunID: "run-1", Recorder: st, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	want := "double-encode,comment-spaces,browser-ua,post-method"
	if got := joinIDs(nextIDs(t, s, "p1", "query", 4)); got != want {
		t.Errorf("variant order = %q, want fixed catalog %q (unknown skips history)", got, want)
	}
}

// TestWAFVariantOrderNegativeControl: the headline test's
// control — with the SAME seeded history but the lookup
// removed (the narrow fakeRecorder, which implements only
// RecordWAFBypass), the order MUST be the fixed catalog
// order, i.e. the headline assertions would FAIL. Restore
// the real store (TestWAFVariantOrderFromHistory) and they
// pass — the order comes from the lookup, not from the
// catalog.
func TestWAFVariantOrderNegativeControl(t *testing.T) {
	st := openWAFTestStore(t)
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"double-encode"}, store.StrategyConfirmed,
		"waf waf-block -> double-encode (status 200)", time.Now())
	seedWAFRow(t, st, "sqli-deep", "e-commerce", []string{"comment-spaces"}, store.StrategyEmpty,
		"waf waf-block -> comment-spaces (status 403)", time.Now())
	rec := &fakeRecorder{}
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", Recorder: rec, MaxPerPoint: 4,
		Sleep: func(time.Duration) {},
	})
	ids := nextIDs(t, s, "p1", "query", 4)
	want := "double-encode,comment-spaces,browser-ua,post-method"
	if got := joinIDs(ids); got != want {
		t.Errorf("without lookup, variant order = %q, want fixed catalog %q", got, want)
	}
	if ids[1] != "comment-spaces" {
		t.Error("negative control failed: comment-spaces left catalog position without any history — the headline test would pass without the lookup")
	}
	if ids[3] == "comment-spaces" {
		t.Error("negative control failed: comment-spaces is last without any history — the headline test would pass without the lookup")
	}
}

// TestWAFSharedBudget: an SQLi Session + an XSS Session on
// ONE shared budget — 5 spent means BOTH refuse the next
// attempt ("blocked: budget"). The per-point bound still
// applies per Session (3/point each).
func TestWAFSharedBudget(t *testing.T) {
	budget := NewHuntBudget(5)
	mk := func(tool string) *Session {
		return NewSession(SessionConfig{
			Tool: tool, Target: "hostinger.com", TargetType: "e-commerce",
			RunID: "run-1", Budget: budget,
			Sleep: func(time.Duration) {},
		})
	}
	sqli, xss := mk("sqli-deep"), mk("xss-deep")
	// SQLi spends 3 on p1 (its per-point bound) + 2 on p2.
	for i := 0; i < 3; i++ {
		if _, _, ok := sqli.Next(SignalWAFBlock, "p1", "query"); !ok {
			t.Fatalf("sqli attempt %d on p1 refused, want allowed", i+1)
		}
	}
	for i := 0; i < 2; i++ {
		if _, _, ok := sqli.Next(SignalWAFBlock, "p2", "query"); !ok {
			t.Fatalf("sqli attempt %d on p2 refused, want allowed", i+1)
		}
	}
	if got := budget.Spent(); got != 5 {
		t.Fatalf("budget Spent() = %d, want 5", got)
	}
	// Both sessions refuse now — the shared budget is spent.
	if _, _, ok := sqli.Next(SignalWAFBlock, "p3", "query"); ok {
		t.Error("sqli allowed past the shared budget, want refused (blocked: budget)")
	}
	if _, _, ok := xss.Next(SignalWAFBlock, "q1", "query"); ok {
		t.Error("xss allowed past the shared budget, want refused (blocked: budget)")
	}
	// A fresh session on the same budget also refuses.
	if _, _, ok := mk("sqli-deep").Next(SignalWAFBlock, "p9", "query"); ok {
		t.Error("fresh session on the spent budget allowed, want refused")
	}
}

// TestWAFSharedBudgetRateLimit: the shared budget is spent
// by rate-limit retries too (RetrySame consumes an attempt).
func TestWAFSharedBudgetRateLimit(t *testing.T) {
	budget := NewHuntBudget(2)
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", Budget: budget,
		Sleep: func(time.Duration) {},
	})
	for i := 0; i < 2; i++ {
		v, _, ok := s.Next(SignalRateLimit, "p1", "query")
		if !ok || v.ID != "retry-same" {
			t.Fatalf("rate-limit retry %d -> (%q, %v), want (retry-same, true)", i+1, v.ID, ok)
		}
	}
	if _, _, ok := s.Next(SignalRateLimit, "p1", "query"); ok {
		t.Error("3rd rate-limit retry allowed with a spent shared budget, want refused")
	}
}

// TestWAFReportAttemptIndex: Report's §3.2 fields — attempts
// is the per-point attempt index (not always 1), and the note
// carries point + attempt + proxy. No pool here, so proxy=
// is empty.
func TestWAFReportAttemptIndex(t *testing.T) {
	dir := t.TempDir()
	rec := &fakeRecorder{}
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "saas-app",
		RunID: "run-1", AuditDir: dir, Recorder: rec,
		Sleep: func(time.Duration) {},
	})
	v1, _, ok := s.Next(SignalWAFBlock, "p1", "query")
	if !ok {
		t.Fatal("first Next refused")
	}
	s.Report("p1", v1, SignalWAFBlock, 403)
	v2, _, ok := s.Next(SignalWAFBlock, "p1", "query")
	if !ok {
		t.Fatal("second Next refused")
	}
	s.Report("p1", v2, SignalNotBlocked, 200)
	if len(rec.rows) != 2 {
		t.Fatalf("recorder rows = %d, want 2", len(rec.rows))
	}
	if !strings.Contains(rec.rows[0].note, "point=p1 attempt=1/3 proxy=") {
		t.Errorf("first note = %q, want point=p1 attempt=1/3 proxy=", rec.rows[0].note)
	}
	if !strings.Contains(rec.rows[1].note, "point=p1 attempt=2/3 proxy=") {
		t.Errorf("second note = %q, want point=p1 attempt=2/3 proxy=", rec.rows[1].note)
	}
	// The pending selection records were updated in place:
	// exactly 2 strategy.json entries, outcomes filled.
	recs := readStrategyJSON(t, dir)
	if len(recs) != 2 {
		t.Fatalf("strategy.json records = %d, want 2", len(recs))
	}
	if recs[0]["outcome"] != "empty" || recs[1]["outcome"] != "confirmed" {
		t.Errorf("outcomes = %v/%v, want empty/confirmed", recs[0]["outcome"], recs[1]["outcome"])
	}
	if recs[0]["point_key"] != "p1" || recs[1]["point_key"] != "p1" {
		t.Errorf("point_keys = %v/%v, want p1/p1", recs[0]["point_key"], recs[1]["point_key"])
	}
}

// TestWAFReportProxyHost: with a pool, the note's proxy=
// field carries the redacted current proxy host.
func TestWAFReportProxyHost(t *testing.T) {
	rec := &fakeRecorder{}
	cfg := proxy.Defaults()
	cfg.Proxies = []string{"http://proxy1.example.com:8080", "http://proxy2.example.com:8080"}
	pool := proxy.New(cfg)
	if got := pool.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "e-commerce",
		RunID: "run-1", Recorder: rec, Pool: pool,
		Sleep: func(time.Duration) {},
	})
	v, _, ok := s.Next(SignalWAFBlock, "p1", "query")
	if !ok {
		t.Fatal("Next refused")
	}
	s.Report("p1", v, SignalWAFBlock, 403)
	if len(rec.rows) != 1 {
		t.Fatalf("recorder rows = %d, want 1", len(rec.rows))
	}
	if !strings.Contains(rec.rows[0].note, "proxy=proxy1.example.com") {
		t.Errorf("note = %q, want proxy=proxy1.example.com (redacted host, no port, no credentials)", rec.rows[0].note)
	}
}
