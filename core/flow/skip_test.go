package flow

// skip_test.go — step-skip tests (T2, T8, T12).
//
// Both fixture apps: enforcing (step order checked) and
// broken (no check). T12 asserts the --approve refusal with
// ZERO requests sent, via the fixture's request counter.

import (
	"testing"
	"time"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// --- T2: step-skip on both fixture apps ---

func TestSkipEnforcingDistinguishesSteps(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	// The macro gives each skip test a freshly-logged-in
	// session; without it account B's state would
	// accumulate across the flow's skip tests.
	markMacro(t, dir, "req-test-1")
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	skips := recordsOfKind(readReplay(t, dir, sum.RunID), "skip")
	if len(skips) != 3 {
		t.Fatalf("skip records = %d, want 3 (steps 2..4 of a 4-step flow)", len(skips))
	}
	// The enforcing fixture checks create-before-share and
	// create-before-access, but NOT login-before-create:
	// step 2 (create, without login) genuinely bypasses,
	// steps 3-4 (share/access, without create) are
	// enforced. The engine must distinguish, not blanket.
	want := map[string]string{
		"req-test-2": "skip-bypassed",
		"req-test-3": "skipped-ok",
		"req-test-4": "skipped-ok",
	}
	for _, rec := range skips {
		if rec.Verdict != want[rec.StepRequestID] {
			t.Errorf("skip step %s verdict = %q, want %q", rec.StepRequestID, rec.Verdict, want[rec.StepRequestID])
		}
	}
	if sum.VerdictCounts["skipped-ok"] < 2 {
		t.Errorf("verdict counts %v, want >= 2 skipped-ok", sum.VerdictCounts)
	}
}

func TestSkipBrokenYieldsSkipBypassed(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1")
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	skips := recordsOfKind(readReplay(t, dir, sum.RunID), "skip")
	if len(skips) != 3 {
		t.Fatalf("skip records = %d, want 3", len(skips))
	}
	bypassed := 0
	for _, rec := range skips {
		if rec.Verdict == "skip-bypassed" {
			bypassed++
		}
	}
	if bypassed == 0 {
		t.Errorf("no skip-bypassed verdict in %v (broken fixture must bypass at least one step)", verdicts(skips))
	}
	if sum.DistinctCandidates == 0 {
		t.Errorf("DistinctCandidates = 0, want > 0 on the broken fixture")
	}
}

// --- T8 (negative control): enforce the check, the
// candidate disappears. The enforcing run above IS the
// control for the broken run: same traffic, same engine,
// skip-bypassed present in one and absent in the other.

func TestSkipVerdictUnit(t *testing.T) {
	base := &authz.ArmResult{Arm: "baseline", Status: 200, Body: `{"id":"42","shared":true,"ts":"2026-12-01T10:00:00Z","csrf":"x"}`}
	same := &authz.ArmResult{Arm: "skip", Status: 200, Body: `{"id":"42","shared":true,"ts":"2026-12-01T10:01:00Z","csrf":"y"}`}
	if got := SkipVerdict(base, same, true); got != "skip-bypassed" {
		t.Errorf("SkipVerdict same+effect = %q, want skip-bypassed", got)
	}
	// Same status + similar body but NO observable effect:
	// needs-review, never skip-bypassed (PQ-1).
	if got := SkipVerdict(base, same, false); got != "needs-review" {
		t.Errorf("SkipVerdict same+no-effect = %q, want needs-review", got)
	}
	denied := &authz.ArmResult{Arm: "skip", Status: 403, Body: `{"error":"complete create first"}`}
	if got := SkipVerdict(base, denied, false); got != "skipped-ok" {
		t.Errorf("SkipVerdict 403 = %q, want skipped-ok", got)
	}
	empty := &authz.ArmResult{Arm: "skip", Status: 200, Body: `{"data":[]}`}
	if got := SkipVerdict(base, empty, false); got != "skipped-ok" {
		t.Errorf("SkipVerdict 200-empty-list = %q, want skipped-ok (empty body is enforced, R2 §4.5)", got)
	}
	if got := SkipVerdict(nil, same, true); got != "inconclusive" {
		t.Errorf("SkipVerdict nil baseline = %q, want inconclusive", got)
	}
	if got := SkipVerdict(base, &authz.ArmResult{Arm: "skip", Error: "boom"}, true); got != "inconclusive" {
		t.Errorf("SkipVerdict send error = %q, want inconclusive", got)
	}
}

func TestSkipNoObservableEffectIsNeedsReview(t *testing.T) {
	// A step with no postcondition value can never be
	// skip-bypassed (PQ-1): EffectPresent is false and
	// HasObservableEffect is false.
	step := Step{RequestID: "req-x", Method: "GET", Path: "/api/ping"}
	if HasObservableEffect(step) {
		t.Errorf("HasObservableEffect = true for a step with no postconditions")
	}
	if EffectPresent(step, nil, `{"ok":true}`) {
		t.Errorf("EffectPresent = true with no postcondition values")
	}
}

// --- T12: --approve refusal, zero requests sent ---

func TestSkipWithoutApproveSendsNothing(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	sum, err := runEngine(t, dir, false)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	// The fixture's request counter is the proof: zero
	// requests reached the target for deviation tests.
	// (Learning reads requests.jsonl from disk; it sends
	// nothing.)
	for _, p := range []string{"/api/login", "/api/objects", "/api/objects/42/share", "/api/objects/42"} {
		if n := fx.hitCount(p); n != 0 {
			t.Errorf("fixture %s hit %d time(s) without --approve, want 0", p, n)
		}
	}
	if sum.Refused == 0 {
		t.Errorf("Refused = 0, want > 0 (state-changing deviation tests refused without --approve)")
	}
	if sum.DeviationTestsRun != 0 {
		t.Errorf("DeviationTestsRun = %d, want 0 without --approve", sum.DeviationTestsRun)
	}
}

func TestSkipGetOnlyFlowProceedsWithoutApprove(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// A GET-only flow: skip tests are read-only replays,
	// which need no --approve (DESIGN §5.5).
	dir := writeRunDir(t, []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "GET", fx.url(), "/api/objects/42", nil, false, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "GET", fx.url(), "/api/objects/42", nil, false, true),
	})
	sum, err := runEngine(t, dir, false)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	// The GET skip test ran (no refusal), the fixture was
	// hit, and nothing was refused.
	if sum.Refused != 0 {
		t.Errorf("Refused = %d, want 0 for a GET-only flow", sum.Refused)
	}
	if fx.hitCount("/api/objects/42") == 0 {
		t.Errorf("fixture never hit: GET-step replays should proceed without --approve")
	}
}
