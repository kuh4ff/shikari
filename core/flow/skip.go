package flow

// skip.go — step-skip tests (DESIGN §5.3, PQ-1).
//
// For each flow of length >= 2, for each step k >= 1:
// replay step k WITHOUT steps 1..k-1 having run in this
// session. The baseline is the in-flow replay (steps 1..k
// in account A's session); the skip replay is step k alone
// in a FRESH session (account B's session, which never
// performed the flow, or a session built by the refresh
// macro). Verdicts (PQ-1, ADOPTED):
//   skipped-ok    — server enforced the precondition
//   skip-bypassed — step k succeeded without its
//                   preconditions (candidate)
//   inconclusive  — error unrelated to the precondition
//   stale-session — the session died (refresh rule in
//                   send.go: macro once, retry once)
//   error         — refused (needs --approve) or send error
//
// "Step k succeeded" (PQ-1): same status AND
// authz.Similarity >= 0.95 AND the step's expected effect
// present AND a non-empty body (via authz.IsEmptyBody).
// The expected effect is the step's postcondition as
// recorded in flows.json (created ID / issued token /
// success marker observable in the response); where no
// postcondition is observable from the recorded data, the
// verdict is needs-review, never skip-bypassed. The verdict
// math reuses authz.VerdictFor (baseline = in-flow replay,
// b = skip replay, otherObjectPresent = effect present);
// "bypassed" maps to skip-bypassed, "enforced" maps to
// skipped-ok. No second threshold is invented.

import (
	"shikari/core/authz"
)

// SkipVerdict maps the R2 verdict for a skip pair onto the
// R3 skip vocabulary (PQ-1). A nil baseline or skip result
// (send error) is inconclusive, never a bypass.
func SkipVerdict(baseline, skipped *authz.ArmResult, effectPresent bool) string {
	if baseline == nil || skipped == nil {
		return "inconclusive"
	}
	if baseline.Error != "" || skipped.Error != "" {
		return "inconclusive"
	}
	switch authz.VerdictFor(baseline, skipped, effectPresent) {
	case "bypassed":
		return "skip-bypassed"
	case "enforced":
		return "skipped-ok"
	case "stale-session":
		return "stale-session"
	case "needs-review":
		return "needs-review"
	default:
		return "inconclusive"
	}
}

// EffectPresent reports whether the step's expected effect
// is observable in a response body: any postcondition value
// the step introduces (flows.json), or — for the step after
// it — any precondition value the NEXT step consumes from
// this step. No observable postcondition means the effect
// cannot be confirmed from the recorded data (PQ-1: the
// verdict is then needs-review, never skip-bypassed).
func EffectPresent(step Step, next *Step, body string) bool {
	var values []string
	for _, post := range step.Postconditions {
		if post.Value != "" {
			values = append(values, post.Value)
		}
	}
	if next != nil {
		for _, pre := range next.Preconditions {
			if pre.SourceStep == step.RequestID {
				// The next step's precondition names the
				// value this step produced; the value
				// itself is the postcondition value above
				// (same id), so nothing extra to add.
				_ = pre
			}
		}
	}
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		if bodyContainsValue(body, v) {
			return true
		}
	}
	return false
}

// HasObservableEffect reports whether a step has any
// postcondition value that could be observed in a response
// at all (PQ-1: without one, skip-bypassed is unreachable).
func HasObservableEffect(step Step) bool {
	for _, post := range step.Postconditions {
		if post.Value != "" {
			return true
		}
	}
	return false
}

// runSkipTests runs the step-skip tests for one flow. The
// baseline prefix replays steps 0..k in account A's session
// (the recorded session); the skip replay is step k alone
// in a fresh session. A test whose sends include a
// state-changing request needs --approve (DESIGN §5.5);
// without it the test is refused with zero requests sent.
func (r *runner) runSkipTests(flow Flow) {
	if len(flow.Steps) < 2 {
		return
	}
	if r.sessionA == nil {
		// No baseline session: skip tests cannot be
		// decided. Record one inconclusive row per flow
		// (not per step) so the gap is visible, not
		// silent.
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "skip",
			Verdict: "inconclusive",
			Notes:   []string{"no account-A session — skip tests need a baseline session (sessions: 0)"},
		})
		return
	}
	fresh := r.freshSession()
	for k := 1; k < len(flow.Steps); k++ {
		if !r.budgetLeft() {
			r.skipped++
			continue
		}
		step := flow.Steps[k]
		req := r.byID[step.RequestID]
		if req == nil {
			continue
		}
		// Approve gate: any state-changing send in the
		// prefix or the step itself needs --approve.
		needs := needsApprove(req)
		if !needs {
			for i := 0; i <= k; i++ {
				if pre := r.byID[flow.Steps[i].RequestID]; pre != nil && needsApprove(pre) {
					needs = true
					break
				}
			}
		}
		if needs && !r.e.Approved {
			r.refuse(flow.FlowID, "skip", step.RequestID, k)
			continue
		}
		// A fresh session per skip test when the macro can
		// supply one (a fresh login per test); account B's
		// session is reused across the flow's tests when
		// there is no macro, and the record says so.
		if r.macro != nil && r.e.Approved {
			if f := r.freshSession(); f != nil {
				fresh = f
			}
		}
		if fresh == nil {
			r.records = append(r.records, &TestRecord{
				FlowID: flow.FlowID, Kind: "skip", StepRequestID: step.RequestID, StepIndex: k,
				Verdict: "inconclusive",
				Notes:   []string{"no fresh session — skip tests need account B or a refresh macro"},
			})
			r.testsRun++
			continue
		}
		// Baseline: replay the prefix 0..k in A's session.
		var baseline *authz.ArmResult
		sessionA := r.sessionA
		for i := 0; i <= k; i++ {
			pre := r.byID[flow.Steps[i].RequestID]
			if pre == nil {
				continue
			}
			res, _ := r.sendStep(pre, &sessionA, "baseline")
			if i == k {
				baseline = res
			} else {
				r.sender.SleepThink()
			}
		}
		// Skip: step k alone in the fresh session.
		skipRes, _ := r.sendStep(req, &fresh, "skip")
		var next *Step
		if k+1 < len(flow.Steps) {
			next = &flow.Steps[k+1]
		}
		effect := EffectPresent(step, next, skipRes.Body)
		verdict := SkipVerdict(baseline, skipRes, effect)
		notes := []string{}
		if !HasObservableEffect(step) {
			notes = append(notes, "no observable postcondition for this step — skip-bypassed unreachable, needs-review at best")
		}
		if r.macro == nil && r.sessionB != nil && k > 1 {
			notes = append(notes, "fresh session is account B reused across this flow's skip tests — its state accumulates")
		}
		if r.fr != nil {
			if r.fr.macroNote != "" {
				notes = append(notes, r.fr.macroNote)
			}
			if r.fr.refreshes > 0 {
				notes = append(notes, "refresh macro ran once, step retried once")
			}
		}
		sim := 0.0
		if baseline != nil && skipRes != nil {
			_, sim = authz.CompareBodies(baseline.Body, skipRes.Body)
		}
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "skip", StepRequestID: step.RequestID, StepIndex: k,
			Baseline: baseline, Mutant: skipRes, Similarity: sim,
			Verdict: verdict, Notes: notes,
		})
		r.testsRun++
	}
}
