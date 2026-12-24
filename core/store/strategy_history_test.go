package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Strategy history (Brain v2 Phase A, DESIGN.md §6): record a
// strategy tried per (tool, target-type), and look the next run up
// by the §6.3 preference order.
func TestStrategyHistoryLookup(t *testing.T) {
	s, _ := tempStore(t)

	nucleiS96 := []string{"S96", "sev-critical", "sev-high", "S66", "S60"}
	nucleiS97 := []string{"S97", "sev-critical", "sev-high", "S66", "S60"}
	// Hunt 1: nuclei + S96 cves -> empty (0 candidates).
	if err := s.RecordStrategy(StrategyRecord{Tool: "nuclei", TargetType: "e-commerce",
		Variants: nucleiS96, Outcome: StrategyEmpty, Note: "0 candidates"}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
	// Hunt 2: nuclei + S97 misconfig -> confirmed.
	if err := s.RecordStrategy(StrategyRecord{Tool: "nuclei", TargetType: "e-commerce",
		Variants: nucleiS97, Outcome: StrategyConfirmed, Note: "1 candidate confirmed"}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}

	// Lookup for the S97 strategy returns it exactly (rule 1).
	rec, ok, err := s.LookupStrategy("nuclei", "e-commerce", StrategyHash(nucleiS97))
	if err != nil || !ok {
		t.Fatalf("LookupStrategy(S97): %v, ok=%v", err, ok)
	}
	if rec.Outcome != StrategyConfirmed || StrategyHash(rec.Variants) != StrategyHash(nucleiS97) {
		t.Fatalf("lookup returned %+v, want the confirmed S97 row", rec)
	}
	// Lookup for the S96 strategy returns the S96 EMPTY row
	// (Phase C §5.1 rule 1: recency wins within the exact
	// match — the most recent row for the exact strategy is
	// the empty one, so the engine demotes S96; the old
	// Phase A assertion, that rule 2's same-type confirmed
	// S97 row beats the exact empty row, encoded the bug §5.1
	// fixes and is replaced by this one. Rule 2 is covered
	// below by the unrecorded-strategy lookup.)
	rec2, ok, err := s.LookupStrategy("nuclei", "e-commerce", StrategyHash(nucleiS96))
	if err != nil || !ok {
		t.Fatalf("LookupStrategy(S96): %v, ok=%v", err, ok)
	}
	if rec2.Outcome != StrategyEmpty || StrategyHash(rec2.Variants) != StrategyHash(nucleiS96) {
		t.Fatalf("lookup for S96 returned %+v, want the exact S96 empty row (demote)", rec2)
	}
	// Lookup for a strategy with NO exact row returns the
	// same-type confirmed S97 row (rule 2).
	nucleiS98 := []string{"S98", "sev-critical", "sev-high", "S66", "S60"}
	rec2b, ok, err := s.LookupStrategy("nuclei", "e-commerce", StrategyHash(nucleiS98))
	if err != nil || !ok {
		t.Fatalf("LookupStrategy(S98, unrecorded): %v, ok=%v", err, ok)
	}
	if StrategyHash(rec2b.Variants) != StrategyHash(nucleiS97) {
		t.Fatalf("lookup for unrecorded S98 returned %+v, want the same-type confirmed S97 row", rec2b)
	}

	// A tool+type with ONLY a rejected row returns it (rule 3:
	// demote, never delete).
	ffufX := []string{"S94", "S146", "status-all", "S143", "S148", "S54"}
	if err := s.RecordStrategy(StrategyRecord{Tool: "ffuf", TargetType: "api-only",
		Variants: ffufX, Outcome: StrategyRejected, Note: "candidates rejected"}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
	rec3, ok, err := s.LookupStrategy("ffuf", "api-only", StrategyHash(ffufX))
	if err != nil || !ok {
		t.Fatalf("LookupStrategy(ffuf rejected): %v, ok=%v", err, ok)
	}
	if rec3.Outcome != StrategyRejected {
		t.Fatalf("lookup returned %+v, want the rejected row (demote)", rec3)
	}

	// Skipped/error rows are NEVER returned (not the strategy's
	// fault): a tool+type with only those rows looks up empty.
	ffufY := []string{"S92", "S144", "status-200", "S142", "S147", "S53"}
	if err := s.RecordStrategy(StrategyRecord{Tool: "ffuf", TargetType: "static",
		Variants: ffufY, Outcome: StrategySkipped, Note: "port closed"}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
	if err := s.RecordStrategy(StrategyRecord{Tool: "ffuf", TargetType: "static",
		Variants: []string{"S93", "S145", "status-200", "S142", "S147", "S53"},
		Outcome:  StrategyError, Note: "exit 1"}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
	if _, ok, err := s.LookupStrategy("ffuf", "static", StrategyHash(ffufY)); err != nil || ok {
		t.Fatalf("skipped/error rows must never be returned: ok=%v err=%v", ok, err)
	}

	// Cross-target fallback: most recent confirmed for the tool,
	// any type.
	rec4, ok, err := s.LookupConfirmedTool("nuclei")
	if err != nil || !ok {
		t.Fatalf("LookupConfirmedTool(nuclei): %v, ok=%v", err, ok)
	}
	if rec4.TargetType != "e-commerce" || StrategyHash(rec4.Variants) != StrategyHash(nucleiS97) {
		t.Fatalf("cross-type lookup returned %+v, want the nuclei confirmed row", rec4)
	}
	if _, ok, err := s.LookupConfirmedTool("nosuchtool"); err != nil || ok {
		t.Fatalf("LookupConfirmedTool(nosuchtool) should miss: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.LookupStrategy("nosuchtool", "e-commerce", "deadbeefdeadbeef"); err != nil || ok {
		t.Fatalf("LookupStrategy(nosuchtool) should miss: ok=%v err=%v", ok, err)
	}

	// Counts include the strategy rows (5 recorded above).
	c, err := s.Counts()
	if err != nil || c.Strategy != 5 {
		t.Fatalf("counts Strategy = %d (err %v), want 5", c.Strategy, err)
	}
	if out := FormatStatus(mustStatus(t, s)); !strings.Contains(out, "strategy=5") {
		t.Fatalf("status output lacks strategy count:\\n%s", out)
	}

	// Persistence across reopen.
	path := s.Path()
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	rec5, ok, err := s2.LookupStrategy("nuclei", "e-commerce", StrategyHash(nucleiS97))
	if err != nil || !ok || rec5.Outcome != StrategyConfirmed {
		t.Fatalf("history lost after reopen: %v ok=%v %+v", err, ok, rec5)
	}
}

func mustStatus(t *testing.T, s *Store) Status {
	t.Helper()
	st, err := s.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return st
}

// Phase C §5.1/§5.2: the aged lookup + the recency guard.
// A newer rejected row for the exact strategy wins over an
// older confirmed row (rule 1); a confirmed row vetoed by a
// newer rejected row for the same strategy is never promoted
// by rule 2 or the cross-type lookup; rows older than the
// window are ignored.
func TestLookupStrategyAged(t *testing.T) {
	s, _ := tempStore(t)
	variants := []string{"S97", "sev-critical", "sev-high", "S66", "S60"}
	now := time.Now().UTC()
	old := now.Add(-42 * 24 * time.Hour)
	recent := now.Add(-2 * time.Hour)
	newer := now.Add(-1 * time.Hour)
	// Confirmed, then a NEWER rejected row for the same strategy.
	mustRecord(t, s, "nuclei", "e-commerce", variants, StrategyConfirmed, recent)
	mustRecord(t, s, "nuclei", "e-commerce", variants, StrategyRejected, newer)
	// Rule 1: the exact lookup returns the newer rejected row.
	rec, ok, err := s.LookupStrategyAged("nuclei", "e-commerce", StrategyHash(variants), 30*24*time.Hour)
	if err != nil || !ok || rec.Outcome != StrategyRejected {
		t.Fatalf("aged exact lookup: %+v ok=%v err=%v, want the newer rejected row", rec, ok, err)
	}
	// Rule 2 must NOT resurrect the strategy via its older
	// confirmed row: an unrecorded strategy looks up empty
	// (no usable same-type confirmed row).
	other := []string{"S98", "sev-critical", "sev-high", "S66", "S60"}
	if _, ok, err := s.LookupStrategyAged("nuclei", "e-commerce", StrategyHash(other), 30*24*time.Hour); err != nil || ok {
		t.Fatalf("vetoed confirmed row must not promote via rule 2: ok=%v err=%v", ok, err)
	}
	// Cross-type must not resurrect it either.
	if _, ok, err := s.LookupConfirmedToolAged("nuclei", 30*24*time.Hour); err != nil || ok {
		t.Fatalf("vetoed confirmed row must not promote cross-type: ok=%v err=%v", ok, err)
	}
	// Aging: a 42d-old confirmed row (only row for its tool)
	// is ignored by the 30d aged lookup but found un-aged.
	mustRecord(t, s, "ffuf", "api-only",
		[]string{"S94", "S146", "status-all", "S143", "S148", "S54"}, StrategyConfirmed, old)
	ffufHash := StrategyHash([]string{"S94", "S146", "status-all", "S143", "S148", "S54"})
	if _, ok, err := s.LookupStrategyAged("ffuf", "api-only", ffufHash, 30*24*time.Hour); err != nil || ok {
		t.Fatalf("42d-old row must be ignored by the aged lookup: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.LookupStrategy("ffuf", "api-only", ffufHash); err != nil || !ok {
		t.Fatalf("un-aged lookup must find the 42d-old row: ok=%v err=%v", ok, err)
	}
	// HistoryAgedOut: nuclei has rows but its only usable
	// rows are vetoed, not aged — the vetoed confirmed row
	// is recent, so agedOut is false. ffuf has only the old
	// row, so agedOut is true with age ~42d.
	if _, agedOut, err := s.HistoryAgedOut("nuclei", 30*24*time.Hour); err != nil || agedOut {
		t.Fatalf("nuclei HistoryAgedOut: agedOut=%v err=%v, want false (rows are recent)", agedOut, err)
	}
	if age, agedOut, err := s.HistoryAgedOut("ffuf", 30*24*time.Hour); err != nil || !agedOut || age < 41 || age > 43 {
		t.Fatalf("ffuf HistoryAgedOut = (%.1f, %v, %v), want (~42, true, nil)", age, agedOut, err)
	}
	if _, agedOut, err := s.HistoryAgedOut("ffuf", 0); err != nil || agedOut {
		t.Fatalf("maxAge 0 must never age out: agedOut=%v err=%v", agedOut, err)
	}
	if age, agedOut, err := s.HistoryAgedOut("nosuchtool", 30*24*time.Hour); err != nil || agedOut || age != 0 {
		t.Fatalf("no-rows HistoryAgedOut = (%.1f, %v, %v), want (0, false, nil)", age, agedOut, err)
	}
}

func mustRecord(t *testing.T, s *Store, tool, targetType string, variants []string, outcome string, at time.Time) {
	t.Helper()
	if err := s.RecordStrategy(StrategyRecord{
		Tool: tool, TargetType: targetType, Variants: variants,
		Outcome: outcome, RecordedAt: at.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
}

func TestStrategyHash(t *testing.T) {
	a := []string{"S96", "sev-critical", "S66", "S60"}
	b := []string{"S60", "S66", "sev-critical", "S96"} // same set, other order
	if StrategyHash(a) != StrategyHash(b) {
		t.Fatalf("hash must be order-insensitive: %q vs %q", StrategyHash(a), StrategyHash(b))
	}
	if len(StrategyHash(a)) != 16 {
		t.Fatalf("hash %q is not 16 hex chars", StrategyHash(a))
	}
	c := []string{"S97", "sev-critical", "S66", "S60"}
	if StrategyHash(a) == StrategyHash(c) {
		t.Fatalf("different variant sets must hash differently")
	}
}

func TestStrategyHistoryValidation(t *testing.T) {
	s, _ := tempStore(t)
	bad := []StrategyRecord{
		{TargetType: "e-commerce", Variants: []string{"S96"}, Outcome: StrategyConfirmed},
		{Tool: "nuclei", Variants: []string{"S96"}, Outcome: StrategyConfirmed},
		{Tool: "nuclei", TargetType: "e-commerce", Variants: []string{"S96"}, Outcome: "bogus"},
		{Tool: "nuclei", TargetType: "e-commerce", Outcome: StrategyConfirmed},
	}
	for i, r := range bad {
		if err := s.RecordStrategy(r); err == nil {
			t.Errorf("bad record %d passed validation: %+v", i, r)
		}
	}
}

func TestStrategyHistoryRedaction(t *testing.T) {
	s, _ := tempStore(t)
	variants := []string{"S96", "sev-critical", "S66", "S60"}
	if err := s.RecordStrategy(StrategyRecord{Tool: "nuclei", TargetType: "e-commerce",
		Variants: variants, Outcome: StrategyConfirmed,
		Note: "cookie session=SECRETCOOKIEVALUE123 in evidence"}); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := s.LookupStrategy("nuclei", "e-commerce", StrategyHash(variants))
	if err != nil || !ok {
		t.Fatalf("lookup: %v ok=%v", err, ok)
	}
	if strings.Contains(rec.Note, "SECRETCOOKIEVALUE123") {
		t.Fatalf("secret survived in stored note: %q", rec.Note)
	}
}

// The new table exists on a fresh store file (schema applied by Open).
func TestStrategySchemaOnFreshStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shikari.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := s.Counts()
	if err != nil || c.Strategy != 0 {
		t.Fatalf("fresh store Strategy count = %d (err %v), want 0", c.Strategy, err)
	}
	st, err := s.Status()
	if err != nil || st.Counts.Strategy != 0 {
		t.Fatalf("fresh store status Strategy = %+v (err %v)", st.Counts, err)
	}
	if out := FormatStatus(st); !strings.Contains(out, "strategy=0") {
		t.Fatalf("status output lacks strategy count:\\n%s", out)
	}
}
