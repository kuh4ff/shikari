package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// Run-history (plan/69): record problem + fix tried per run, and
// look the next run up by (target-type, failure signature).
func TestSelfSolveRecordLookup(t *testing.T) {
	s, _ := tempStore(t)

	// A previous run: slow-pacing failed, different-entry-point
	// worked on the same WAF signature.
	sig := "waf-new-shape|spa|403|cf-ray,server|attention required"
	if err := s.RecordSelfSolve(SelfSolveRecord{Target: "example.test", TargetType: "spa",
		Mode: "waf-new-shape", Signature: sig, Strategy: "slow-pacing",
		Outcome: SelfSolveFailed, Attempts: 2, Note: "still blocked"}); err != nil {
		t.Fatalf("RecordSelfSolve: %v", err)
	}
	if err := s.RecordSelfSolve(SelfSolveRecord{Target: "example.test", TargetType: "spa",
		Mode: "waf-new-shape", Signature: sig, Strategy: "different-entry-point",
		Outcome: SelfSolveWorked, Attempts: 1, Note: "sitemap entry worked"}); err != nil {
		t.Fatalf("RecordSelfSolve: %v", err)
	}

	// Exact-signature lookup returns the winner, never the failure.
	rec, ok, err := s.LookupSelfSolve("spa", sig, "waf-new-shape")
	if err != nil || !ok {
		t.Fatalf("LookupSelfSolve: %v, ok=%v", err, ok)
	}
	if rec.Strategy != "different-entry-point" || rec.Outcome != SelfSolveWorked {
		t.Fatalf("lookup returned %+v, want the worked different-entry-point row", rec)
	}

	// Same target-type + mode, different signature (new marker):
	// falls back to the type+mode winner.
	rec2, ok, err := s.LookupSelfSolve("spa", "waf-new-shape|spa|403|cf-ray|other marker", "waf-new-shape")
	if err != nil || !ok || rec2.Strategy != "different-entry-point" {
		t.Fatalf("type+mode fallback: %v, ok=%v, %+v", err, ok, rec2)
	}

	// A different target-type finds nothing (no cross-type leak).
	if _, ok, err := s.LookupSelfSolve("api-only", "waf-new-shape|api-only|403||other", "waf-new-shape"); err != nil || ok {
		t.Fatalf("cross-type lookup should miss: ok=%v err=%v", ok, err)
	}

	// Counts include the history rows.
	c, err := s.Counts()
	if err != nil || c.SelfSolve != 2 {
		t.Fatalf("counts SelfSolve = %d (err %v), want 2", c.SelfSolve, err)
	}

	// History lists newest first, per target.
	rows, err := s.SelfSolveHistory("example.test", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("SelfSolveHistory: %v, n=%d", err, len(rows))
	}

	// Persistence across reopen.
	path := s.Path()
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	rec3, ok, err := s2.LookupSelfSolve("spa", sig, "waf-new-shape")
	if err != nil || !ok || rec3.Strategy != "different-entry-point" {
		t.Fatalf("history lost after reopen: %v ok=%v %+v", err, ok, rec3)
	}
}

// An "advised" row is returned only when no "worked" row exists
// for the signature — a recommendation never outranks a proven fix.
func TestSelfSolveAdvisedFallback(t *testing.T) {
	s, _ := tempStore(t)
	sig := "rate-limit-new|api-only|429|retry-after|429"
	if err := s.RecordSelfSolve(SelfSolveRecord{Target: "a.test", TargetType: "api-only",
		Mode: "rate-limit-new", Signature: sig, Strategy: "retry-with-backoff",
		Outcome: SelfSolveAdvised, Note: "advised"}); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := s.LookupSelfSolve("api-only", sig, "rate-limit-new")
	if err != nil || !ok || rec.Strategy != "retry-with-backoff" || rec.Outcome != SelfSolveAdvised {
		t.Fatalf("advised fallback: %v ok=%v %+v", err, ok, rec)
	}
	// Once a worked row exists for the same signature, it wins.
	if err := s.RecordSelfSolve(SelfSolveRecord{Target: "a.test", TargetType: "api-only",
		Mode: "rate-limit-new", Signature: sig, Strategy: "slow-pacing",
		Outcome: SelfSolveWorked, Note: "worked"}); err != nil {
		t.Fatal(err)
	}
	rec, ok, err = s.LookupSelfSolve("api-only", sig, "rate-limit-new")
	if err != nil || !ok || rec.Strategy != "slow-pacing" {
		t.Fatalf("worked must outrank advised: %v ok=%v %+v", err, ok, rec)
	}
}

// Secrets never survive in a stored history note.
func TestSelfSolveRedaction(t *testing.T) {
	s, _ := tempStore(t)
	if err := s.RecordSelfSolve(SelfSolveRecord{Target: "example.test",
		Mode: "waf-new-shape", Signature: "sig", Strategy: "slow-pacing",
		Outcome: SelfSolveFailed, Note: "cookie session=SECRETCOOKIEVALUE123 in evidence"}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.SelfSolveHistory("example.test", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history: %v n=%d", err, len(rows))
	}
	if got := rows[0].Note; strings.Contains(got, "SECRETCOOKIEVALUE123") {
		t.Fatalf("secret survived in stored note: %q", got)
	}
}

// The new table exists on a fresh store file (schema applied by Open).
func TestSelfSolveSchemaOnFreshStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shikari.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := s.Counts()
	if err != nil || c.SelfSolve != 0 {
		t.Fatalf("fresh store SelfSolve count = %d (err %v), want 0", c.SelfSolve, err)
	}
	st, err := s.Status()
	if err != nil || st.Counts.SelfSolve != 0 {
		t.Fatalf("fresh store status SelfSolve = %+v (err %v)", st.Counts, err)
	}
	if out := FormatStatus(st); !strings.Contains(out, "selfsolve=0") {
		t.Fatalf("status output lacks selfsolve count:\n%s", out)
	}
}
