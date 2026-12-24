package flow

// order.go — out-of-order + replay tests (DESIGN §5.3,
// PQ-9).
//
// Bounded reorderings only: reverse + ONE left-rotate by 1
// (first step moves to last). A 6-step flow yields at most
// 2 reorderings, never 720. Reorderings run in a FRESH
// session (refresh-macro login or account B's session), so
// each ordering is tested against clean state — never the
// original session, whose state already advanced.
// Replay-a-completed-step replays a one-time step a second
// time in the same session (double-submit / double-redeem
// at the flow level — distinct from R5's same-instant
// concurrency test).

import (
	"shikari/core/authz"
)

// Reordering is one bounded reordering of a flow's steps.
type Reordering struct {
	Kind  string // "reverse" | "rotate-left-1"
	Steps []Step
}

// Reorderings returns the bounded reordering set for a
// flow: reverse + left-rotate-by-1, deduped (a 2-step flow's
// reverse IS its rotation — one reordering, not two).
// Flows shorter than 2 steps have no reorderings.
func Reorderings(steps []Step) []Reordering {
	if len(steps) < 2 {
		return nil
	}
	rev := make([]Step, len(steps))
	for i, st := range steps {
		rev[len(steps)-1-i] = st
	}
	rot := append(append([]Step{}, steps[1:]...), steps[0])
	out := []Reordering{{Kind: "reverse", Steps: rev}}
	same := len(rot) == len(rev)
	if same {
		for i := range rot {
			if rot[i].RequestID != rev[i].RequestID {
				same = false
				break
			}
		}
	}
	if !same {
		out = append(out, Reordering{Kind: "rotate-left-1", Steps: rot})
	}
	return out
}

// OrderVerdict judges one reordered run: every step 2xx
// means the server accepted the out-of-order sequence
// (candidate "order-accepted"); any 4xx/5xx step means the
// order was enforced ("order-enforced"). A stale result is
// "stale-session"; a send error is "inconclusive".
// Staleness here follows R2's VerdictFor rule, not R1's raw
// predicate: a plain 403 on a reordered run is enforcement
// (the fresh session never performed the flow), not a dead
// session — only a 401 or a redirect-to-login stales the
// verdict. R1's IsStaleSession flags any 403 as stale, so
// reading res.Stale directly would call every enforced
// reordering stale-session.
func OrderVerdict(results []*authz.ArmResult) string {
	if len(results) == 0 {
		return "inconclusive"
	}
	for _, res := range results {
		if res == nil || res.Error != "" {
			return "inconclusive"
		}
		if res.Status == 401 || res.LoginRedirect {
			return "stale-session"
		}
	}
	for _, res := range results {
		if res.Status < 200 || res.Status >= 300 {
			return "order-enforced"
		}
	}
	return "order-accepted"
}

// ReplayVerdict judges a second completion of a one-time
// step: same status AND normalised similarity >= 0.95 AND
// a non-empty body means the step completed twice
// ("replay-succeeded" candidate); a 4xx/differing second
// completion is "enforced"; anything else is
// "needs-review". Reuses authz.CompareBodies — no second
// differ.
func ReplayVerdict(first, second *authz.ArmResult) string {
	if first == nil || second == nil {
		return "inconclusive"
	}
	if first.Error != "" || second.Error != "" {
		return "inconclusive"
	}
	// Same stale rule as OrderVerdict (R2's VerdictFor):
	// only a 401 or a redirect-to-login stales the verdict.
	// A 403/404/409 second completion is enforcement (the
	// explicit branches below) — R1's raw predicate would
	// flag the 403 as stale and hide the enforcement.
	if second.Status == 401 || second.LoginRedirect {
		return "stale-session"
	}
	if second.Status == 401 || second.Status == 403 || second.Status == 404 || second.Status == 409 {
		return "enforced"
	}
	if second.Status != first.Status {
		return "enforced"
	}
	cmp, _ := authz.CompareBodies(first.Body, second.Body)
	if cmp == "same" && !authz.IsEmptyBody(second.Body) {
		return "replay-succeeded"
	}
	if cmp == "differs" {
		return "enforced"
	}
	return "needs-review"
}

// runOrderTests runs the bounded reorderings for one flow,
// each in a fresh session, plus the replay-a-completed-step
// test (the flow's last step, replayed a second time in
// account A's session after the full flow).
func (r *runner) runOrderTests(flow Flow) {
	if len(flow.Steps) < 2 {
		return
	}
	if r.sessionA == nil {
		return
	}
	// Reorderings in a fresh session (PQ-9).
	for _, re := range Reorderings(flow.Steps) {
		if !r.budgetLeft() {
			r.skipped++
			continue
		}
		needs := false
		for _, st := range re.Steps {
			if req := r.byID[st.RequestID]; req != nil && needsApprove(req) {
				needs = true
				break
			}
		}
		if needs && !r.e.Approved {
			r.refuse(flow.FlowID, "order", re.Steps[0].RequestID, 0)
			continue
		}
		fresh := r.freshSession()
		if fresh == nil {
			r.records = append(r.records, &TestRecord{
				FlowID: flow.FlowID, Kind: "order", StepRequestID: re.Steps[0].RequestID,
				Verdict: "inconclusive",
				Notes:   []string{"no fresh session — reorderings need account B or a refresh macro"},
			})
			r.testsRun++
			continue
		}
		var results []*authz.ArmResult
		for i, st := range re.Steps {
			req := r.byID[st.RequestID]
			if req == nil {
				continue
			}
			if i > 0 {
				r.sender.SleepThink()
			}
			res, _ := r.sendStep(req, &fresh, "order-"+re.Kind)
			results = append(results, res)
		}
		verdict := OrderVerdict(results)
		notes := []string{"reordering: " + re.Kind}
		if r.fr != nil && r.fr.macroNote != "" {
			notes = append(notes, r.fr.macroNote)
		}
		var last *authz.ArmResult
		if len(results) > 0 {
			last = results[len(results)-1]
		}
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "order", StepRequestID: re.Steps[len(re.Steps)-1].RequestID,
			Mutant: last, Verdict: verdict, Notes: notes,
		})
		r.testsRun++
	}
	// Replay-a-completed-step: full flow in A's session,
	// then the last STATE-CHANGING step once more (a
	// one-time step — double-submit / double-redeem at the
	// flow level; the last step itself is often an idempotent
	// GET, which proves nothing on replay).
	if !r.budgetLeft() {
		r.skipped++
		return
	}
	lastChanging := -1
	for i, st := range flow.Steps {
		if st.StateChanging {
			lastChanging = i
		}
	}
	if lastChanging < 0 {
		return
	}
	last := flow.Steps[lastChanging]
	lastReq := r.byID[last.RequestID]
	if lastReq == nil {
		return
	}
	needs := needsApprove(lastReq)
	if !needs {
		for _, st := range flow.Steps {
			if req := r.byID[st.RequestID]; req != nil && needsApprove(req) {
				needs = true
				break
			}
		}
	}
	if needs && !r.e.Approved {
		r.refuse(flow.FlowID, "replay", last.RequestID, lastChanging)
		return
	}
	sessionA := r.sessionA
	var first *authz.ArmResult
	for i, st := range flow.Steps {
		req := r.byID[st.RequestID]
		if req == nil {
			continue
		}
		if i > 0 {
			r.sender.SleepThink()
		}
		res, _ := r.sendStep(req, &sessionA, "replay-baseline")
		if i == lastChanging {
			first = res
		}
	}
	r.sender.SleepThink()
	second, _ := r.sendStep(lastReq, &sessionA, "replay-second")
	verdict := ReplayVerdict(first, second)
	notes := []string{}
	if r.fr != nil && r.fr.macroNote != "" {
		notes = append(notes, r.fr.macroNote)
	}
	sim := 0.0
	if first != nil && second != nil {
		_, sim = authz.CompareBodies(first.Body, second.Body)
	}
	r.records = append(r.records, &TestRecord{
		FlowID: flow.FlowID, Kind: "replay", StepRequestID: last.RequestID, StepIndex: lastChanging,
		Baseline: first, Mutant: second, Similarity: sim,
		Verdict: verdict, Notes: notes,
	})
	r.testsRun++
}
