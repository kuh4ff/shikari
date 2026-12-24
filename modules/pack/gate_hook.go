// Batch 7 confirmation-gate hook for the pack deep runners
// (cred-lane DESIGN.md §4.3; PLAN.md Batch 7). Every Read/write
// operation site in modules/pack consults the gate through
// consultGate before it sends: the gate pauses the run, the user
// decides, and the runner acts on the decision.
//
//   - consultGate returns the decision. A nil gate (zero
//     RunOptions, library callers, old tests) allows at once:
//     the operation runs ungated, exactly as before Batch 7.
//     Production hunt/validate always attach a gate, so a nil
//     gate never silently allows in a real run.
//   - DecisionAllowOnce / DecisionAllowAlways: run the operation.
//   - DecisionDeny: skip this operation with the skip reason
//     GateDeniedReason ("denied at confirmation gate"). Deny is
//     not an error and does not fail the run.
//   - DecisionDenyStop: deny this operation and stop the runner
//     (the caller returns its results so far with the stop skip
//     reason). The run-level stop is the caller's job; the
//     runner stops sending.
package pack

import (
	"shikari/core"
	"shikari/core/gate"
)

// GateDeniedReason is the skip reason for a gate-denied
// operation (DESIGN.md §4.3). It aliases gate.DeniedReason so
// runners and the root command report the same string.
const GateDeniedReason = gate.DeniedReason

// GateStoppedReason is the skip reason when a Deny+stop
// decision ends a runner.
const GateStoppedReason = "denied at confirmation gate (stop) — run stopped"

// consultGate consults the run's confirmation gate for one
// Read/write operation card. It returns the decision; callers
// check Allowed() to run, DecisionDeny to skip, and
// DecisionDenyStop to stop the runner.
func consultGate(opts core.RunOptions, card gate.Card) gate.Decision {
	if opts.Cancelled() {
		// Lane C: never open a human gate card from a
		// watchdog-cancelled runner - the hunt already moved
		// on, and blocking here is exactly the orphan shape.
		return gate.DecisionDeny
	}
	if opts.Gate == nil {
		return gate.DecisionAllowOnce
	}
	d, _ := opts.Gate.Consult(card)
	return d
}

// deepCancelSkip is the named degraded skip a deep runner
// records when the watchdog context cancels it between
// points (deepwave: lane C bound only the client, so the
// remaining 10 runners kept iterating every point x payload
// after cancel -- sends failed fast, but gate consults,
// baseline accounting and OAST waits kept the orphan alive
// and its late skips/stats landed after the hunt moved on).
// Partial candidates already collected are kept by the
// caller; remaining points are named not-probed, never a
// clean empty.
func deepCancelSkip(runner string) string {
	return runner + ": cancelled by watchdog (timeout/stall) - degraded: partial results kept, remaining points not probed, no late side effects"
}
