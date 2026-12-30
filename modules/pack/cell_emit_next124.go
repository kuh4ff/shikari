package pack

// Cell emission for deep runners (NEXT124, advanced-approach
// design 9). Each wired runner owns a cellTrack: it begins a
// cell per point, records the benign control, marks each
// confirmation method that COMPLETED, and notes a candidate
// signal when one fires. The tracker finalizes the previous
// cell when the next point begins (or on finish / early
// return), so the runners' existing continue/return shapes
// cannot silently drop a cell:
//
//   - candidate signal set        -> candidate
//   - explicit not-tested reason  -> not-tested (approve gate,
//     static baseline, ...)
//   - control never answered      -> degraded (baseline failed;
//     degraded-empty is never proven-clean)
//   - zero probes sent            -> not-tested (cap/cancel
//     reached the point before probing)
//   - probes sent, no method done -> degraded (transport died
//     mid-method; partial evidence is not clean)
//   - otherwise                   -> proven-clean, signal
//     naming the completed methods and probe count
//
// Method completion markers are placed AFTER each method
// section in the runner: a transport-failure continue inside
// a boolean section skips the marker, so an incomplete method
// never appears in a proven-clean signal. Remaining points on
// cap/cancel are emitted not-tested with the reason named --
// budget starvation is counted, never hidden.

import (
	"strings"

	"shikari/core"
)

// cellRef is one owned point's identity for remaining-points
// accounting.
type cellRef struct {
	endpoint, param, kind string
}

type cellTrack struct {
	opts   core.RunOptions
	runner string
	class  string
	sent   *int // runner's probe counter; cell probes = delta

	pending       *core.CellRecord
	sentAtBegin   int
	methodsDone   []string
	candidateSig  string
	candidateMeth string
	notTestedWhy  string
	degradedWhy   string
}

func newCellTrack(opts core.RunOptions, runner, class string, sent *int) *cellTrack {
	return &cellTrack{opts: opts, runner: runner, class: class, sent: sent}
}

// begin finalizes the previous point's cell and opens this one.
func (t *cellTrack) begin(endpoint, param, kind string) {
	t.finish()
	t.pending = &core.CellRecord{
		Endpoint: endpoint, Param: param, ParamKind: kind,
		Class: t.class, Runner: t.runner,
	}
	t.sentAtBegin = *t.sent
	t.methodsDone = nil
	t.candidateSig, t.candidateMeth = "", ""
	t.notTestedWhy, t.degradedWhy = "", ""
}

// control records the benign baseline answering with status.
func (t *cellTrack) control(status int) {
	if t.pending != nil {
		t.pending.ControlOK = true
		t.pending.ControlStatus = status
	}
}

// methodDone marks a confirmation method section completed
// for this point (all its probes attempted).
func (t *cellTrack) methodDone(name string) {
	for _, m := range t.methodsDone {
		if m == name {
			return
		}
	}
	t.methodsDone = append(t.methodsDone, name)
}

// candidate records a fired signal and the method that fired.
func (t *cellTrack) candidate(method, signal string) {
	if t.candidateSig == "" {
		t.candidateSig, t.candidateMeth = signal, method
	}
	t.methodDone(method)
}

// notTested names why this point will not be probed.
func (t *cellTrack) notTested(reason string) { t.notTestedWhy = reason }

// degraded names why this point's evidence is unusable even
// though probing was attempted (e.g. static baseline).
func (t *cellTrack) degraded(reason string) { t.degradedWhy = reason }

// finish closes the pending cell, if any, with its one honest
// verdict. Safe to call repeatedly and before every return.
func (t *cellTrack) finish() {
	if t.pending == nil {
		return
	}
	rec := *t.pending
	t.pending = nil
	rec.Probes = *t.sent - t.sentAtBegin
	if rec.Probes < 0 {
		rec.Probes = 0
	}
	methods := strings.Join(t.methodsDone, "+")
	switch {
	case t.candidateSig != "":
		rec.Verdict = core.CellCandidate
		rec.Method = methods
		if rec.Method == "" {
			rec.Method = t.candidateMeth
		}
		rec.Signal = t.candidateSig
	case t.notTestedWhy != "":
		rec.Verdict = core.CellNotTested
		rec.Method = methods
		if rec.Method == "" {
			rec.Method = "none-attempted"
		}
		rec.Reason = t.notTestedWhy
	case t.degradedWhy != "":
		rec.Verdict = core.CellDegraded
		rec.Method = methods
		if rec.Method == "" {
			rec.Method = "none-completed"
		}
		rec.Reason = t.degradedWhy
	case !rec.ControlOK:
		rec.Verdict = core.CellDegraded
		rec.Method = methods
		if rec.Method == "" {
			rec.Method = "none-completed"
		}
		rec.Reason = "baseline/control did not answer; negative unproven (degraded-empty is not proven-clean)"
	case rec.Probes == 0:
		rec.Verdict = core.CellNotTested
		rec.Method = "none-attempted"
		rec.Reason = "budget-cap/cancel reached this point before any probe was sent"
	case methods == "":
		rec.Verdict = core.CellDegraded
		rec.Method = "none-completed"
		rec.Reason = "probes sent but no confirmation method completed (transport failure mid-method); partial evidence is not proven-clean"
	default:
		rec.Verdict = core.CellProvenClean
		rec.Method = methods
		rec.Signal = "methods " + methods + " completed against answering benign control; no signal fired"
	}
	t.opts.EmitCell(rec)
}

// remaining emits not-tested cells for owned points the runner
// never reached (cap/cancel/gate-stop), reason named. Call
// after finish() for the in-progress point.
func (t *cellTrack) remaining(refs []cellRef, reason string) {
	for _, r := range refs {
		t.opts.EmitCell(core.CellRecord{
			Endpoint: r.endpoint, Param: r.param, ParamKind: r.kind,
			Class: t.class, Method: "none-attempted", Runner: t.runner,
			Verdict: core.CellNotTested, Reason: reason,
		})
	}
}
