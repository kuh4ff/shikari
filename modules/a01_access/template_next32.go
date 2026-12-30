package a01_access

// template_next32.go — NEXT32 method-aware template write arm.
//
// Before NEXT32 a POST template row (/api/chats/{id}/share) was
// deduped against the GET expansion of the same path and stayed
// named-skipped; had it expanded, probeOneKind would have sent a
// GET anyway — the recorded method was ignored end to end. Now:
// expansion dedups method+URL (template_next27.go), expanded
// state-changing rows are kind "template-write", and this arm
// probes them with their OWN method only behind the explicit
// approve gate (--approve idor-write, DeepReplayOpts.ApproveWrite).
// Without approve: named gated-not-run, ran 0 — the core client
// approval gate is a second lock (approved=false refuses every
// non-GET/HEAD send). DELETE stays refused by design even when
// approved, same as the write method-swap arm: destroying an own
// object is never needed to prove write authorization.
//
// Approved probe discipline mirrors the GET arm: owner baseline
// (own harvested object only), cross session same method+URL,
// guest control same method, semantic verdict (status alone
// never leaks; NEXT33 empty-body baselines classify by
// cross/guest differential as named uncertain), then signal-2 repeat +
// benign controls in reconfirmLeak before any candidate.

import (
	"fmt"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

// methodOf normalises an inventory row's method; empty means GET
// (the inventory default for rows extracted without a verb).
func methodOf(ep discovery.Endpoint) string {
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	if m == "" {
		return "GET"
	}
	return m
}

// isStateChangingMethod reports whether the verb may mutate
// state. GET/HEAD are the only read-only verbs the hunt sends
// ungated; everything else needs the approve gate.
func isStateChangingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "":
		return false
	}
	return true
}

// sendMethodAs sends the candidate's own method as a session
// with a benign empty JSON body — no invented fields, no
// destructive payload. approved must be true or the core
// client refuses the send; callers pass it only behind
// DeepReplayOpts.ApproveWrite.
func sendMethodAs(c *core.Client, cand IDORCandidate, s core.Session, pairID, pairRole string, approved bool) (*core.Result, error) {
	client := c.WithPairContext(pairID, pairRole, s.Role, "")
	return client.DoRaw(methodOf(cand.Endpoint), cand.Endpoint.URL,
		s.AuthHeaders(cand.Endpoint.URL), []byte("{}"), "application/json", approved)
}

func sendMethodGuest(c *core.Client, cand IDORCandidate, pairID string, approved bool) (*core.Result, error) {
	client := c.WithPairContext(pairID, "control-anon", "no-session", "")
	return client.DoRaw(methodOf(cand.Endpoint), cand.Endpoint.URL,
		nil, []byte("{}"), "application/json", approved)
}

// probeMethodWrite runs the cross-account check for one pair on
// a state-changing candidate (expanded template-write row, or a
// concrete POST/PUT/PATCH object row) using its recorded
// method. Only called behind ApproveWrite; DELETE never reaches
// here (refused by design in the caller).
//
// NEXT34: owner re-read snapshots bracket the writes
// against the inventoried GET object row, so a 204/empty
// cross acceptance can be proven or denied by effect delta
// (judgeEffect) instead of staying forever uncertain.
// NEXT35: with a read-back row the cross write is bracketed
// FIRST between two denied-guest churn controls and the
// owner write runs last, so an idempotent flip is no longer
// consumed by the owner baseline (effect_next34.go).
// Snapshots are read-only GETs as the owner; the only extra
// writes are the second guest control and judgeEffect's
// signal-2 repeat, behind this same approve gate.
func probeMethodWrite(c *core.Client, cand IDORCandidate, opts DeepReplayOpts, a, b core.Session, readback readbackIndex) (PairResult, string, []MatrixCellRecord) {
	method := methodOf(cand.Endpoint)
	pairID := pairIDFor(method+" "+cand.Endpoint.URL, a.Role, b.Role)
	pr := PairResult{A: a.Role, B: b.Role, Control: "no-baseline", PairID: pairID, Verdict: "uncertain"}
	// NEXT37: object row, else inventoried collection
	// list row (own-row extract, listreadback_next37.go).
	// A list target brackets cross-first only when the
	// pre snapshot actually holds the own row; absent
	// row keeps owner-first and judgeEffect names the
	// list read-back unavailable, never whole-list delta.
	tgt := readback.forWriteTarget(cand.Endpoint.URL)
	readbackURL := tgt.url
	if readbackURL != "" && (!tgt.list || snapEffectTarget(c, tgt, a, pairID).ok) {
		// NEXT35 cross-first bracket (effect_next34.go):
		// owner-first consumed idempotent flips before the
		// cross write could show a delta. Guest-control,
		// cross, guest-control, owner acceptance last —
		// all behind this same approve gate, own harvested
		// object only. No read-back row keeps owner-first
		// below (effect proof impossible there anyway).
		return probeMethodWriteCrossFirst(c, cand, opts, a, b, tgt, pairID)
	}
	pre := snapEffectTarget(c, tgt, a, pairID)
	base, err := sendMethodAs(c, cand, a, pairID, "baseline-a", true)
	emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", base)
	if err != nil || !isSuccessStatus(base.Status) || core.IsBlocked(base) {
		if err == nil {
			pr.ABase = base.Status
		}
		pr.Note = fmt.Sprintf("%s owner baseline HTTP %d not a success - write surface not proven accepted for owner, named uncertain (no-baseline), status alone never leaks", method, pr.ABase)
		return pr, "", nil
	}
	pr.ABase = base.Status
	postOwner := snapEffectTarget(c, tgt, a, pairID)
	other, err := sendMethodAs(c, cand, b, pairID, "swapped-b", true)
	emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
	if err != nil {
		pr.Note = method + " cross probe errored"
		return pr, base.Body, nil
	}
	pr.BCross = other.Status
	postCross := snapEffectTarget(c, tgt, a, pairID)
	guestStatus, guestBody := 0, ""
	if guest, gerr := sendMethodGuest(c, cand, pairID, true); gerr == nil {
		emitSwapObservation(opts, cand, "anon", "baseline", guest)
		if !core.IsBlocked(guest) {
			guestStatus, guestBody = guest.Status, guest.Body
		}
	}
	pr.GuestStatus = guestStatus
	postGuest := snapEffectTarget(c, tgt, a, pairID)
	if isEmptySuccess(base) {
		// NEXT33: 204/empty-body write surface (share-create
		// class). Cross + guest already probed above behind
		// the approve gate; classify by differential. Status
		// alone never leaks. NEXT34: judgeEffect then tries
		// the effect re-read proof (two-signal delta + guest
		// clean control) or names the exact wajah it cannot.
		classifyEmptyBaseline(&pr, method+" template-write", base, other, guestStatus, guestBody, a.Markers)
		cells := judgeEffect(c, &pr, effectProbe{
			label: method + " template-write", endpointURL: cand.Endpoint.URL,
			readbackURL: readbackURL, readback: tgt, owner: a, cross: b, pairID: pairID,
			pre: pre, postOwner: postOwner, postCross: postCross, postGuest: postGuest,
			guestStatus: guestStatus,
			repeatCross: func() (*core.Result, error) {
				return sendMethodAs(c, cand, b, pairID, "swapped-b", true)
			},
		})
		return pr, base.Body, cells
	}
	sem := authz.SemanticVerdict(authz.SemanticInput{
		BaselineStatus: base.Status, BaselineBody: base.Body,
		CrossStatus: other.Status, CrossBody: other.Body,
		GuestStatus: guestStatus, GuestBody: guestBody,
		SeededMarkers: a.Markers, ObjectKnown: true,
	})
	pr.Verdict, pr.Similarity, pr.MarkerHit = sem.Verdict, sem.Similarity, sem.MarkerHit
	switch sem.Verdict {
	case "leak":
		pr.Control, pr.Leak = "passed", true
		pr.Note = method + " template-write: " + sem.Reason + "; guest control passes; own harvested object only, literal {id} never probed"
	case "enforced":
		pr.Control, pr.Note = "b-refused", method+" template-write: "+sem.Reason
	default:
		if sem.Public {
			pr.Control = "public-endpoint"
		} else {
			pr.Control = "uncertain"
		}
		pr.Note = method + " template-write: " + sem.Reason
	}
	return pr, base.Body, nil
}

// probeMethodWriteCrossFirst is the NEXT35 sequence for
// write rows with an inventoried read-back row. The owner
// write runs last: if it fails, the pair is named uncertain
// (no-baseline) and the already-probed cross/guest attempts
// are named in the note, never dressed as a leak. A
// non-empty owner body still feeds the semantic verdict
// with the captured cross/guest bodies.
func probeMethodWriteCrossFirst(c *core.Client, cand IDORCandidate, opts DeepReplayOpts, a, b core.Session, tgt readbackTarget, pairID string) (PairResult, string, []MatrixCellRecord) {
	method := methodOf(cand.Endpoint)
	pr := PairResult{A: a.Role, B: b.Role, Control: "no-baseline", PairID: pairID, Verdict: "uncertain"}
	pre := snapEffectTarget(c, tgt, a, pairID)
	guestPreCode, guestPreBody := 0, ""
	if guest, gerr := sendMethodGuest(c, cand, pairID, true); gerr == nil && !core.IsBlocked(guest) {
		guestPreCode, guestPreBody = guest.Status, guest.Body
	}
	postGuestPre := snapEffectTarget(c, tgt, a, pairID)
	other, err := sendMethodAs(c, cand, b, pairID, "swapped-b", true)
	emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
	if err != nil {
		pr.Note = method + " cross probe errored (cross-first bracket)"
		return pr, "", nil
	}
	pr.BCross = other.Status
	postCross := snapEffectTarget(c, tgt, a, pairID)
	guestStatus, guestBody := 0, ""
	if guest, gerr := sendMethodGuest(c, cand, pairID, true); gerr == nil {
		emitSwapObservation(opts, cand, "anon", "baseline", guest)
		if !core.IsBlocked(guest) {
			guestStatus, guestBody = guest.Status, guest.Body
		}
	}
	if guestStatus == 0 {
		guestStatus, guestBody = guestPreCode, guestPreBody
	}
	pr.GuestStatus = guestStatus
	postGuest := snapEffectTarget(c, tgt, a, pairID)
	base, err := sendMethodAs(c, cand, a, pairID, "baseline-a", true)
	emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", base)
	if err != nil || !isSuccessStatus(base.Status) || core.IsBlocked(base) {
		if err == nil {
			pr.ABase = base.Status
		}
		pr.Note = fmt.Sprintf("%s owner baseline HTTP %d not a success - write surface not proven accepted for owner, named uncertain (no-baseline); cross HTTP %d and guest HTTP %d were probed first behind the approve gate (cross-first bracket), status alone never leaks", method, pr.ABase, pr.BCross, guestStatus)
		return pr, "", nil
	}
	pr.ABase = base.Status
	postOwner := snapEffectTarget(c, tgt, a, pairID)
	if isEmptySuccess(base) {
		classifyEmptyBaseline(&pr, method+" template-write", base, other, guestStatus, guestBody, a.Markers)
		cells := judgeEffect(c, &pr, effectProbe{
			label: method + " template-write", endpointURL: cand.Endpoint.URL,
			readbackURL: tgt.url, readback: tgt, owner: a, cross: b, pairID: pairID,
			crossFirst: true, pre: pre, postGuestPre: postGuestPre,
			postOwner: postOwner, postCross: postCross, postGuest: postGuest,
			guestStatus: guestStatus, guestPreCode: guestPreCode,
			repeatCross: func() (*core.Result, error) {
				return sendMethodAs(c, cand, b, pairID, "swapped-b", true)
			},
		})
		return pr, base.Body, cells
	}
	sem := authz.SemanticVerdict(authz.SemanticInput{
		BaselineStatus: base.Status, BaselineBody: base.Body,
		CrossStatus: other.Status, CrossBody: other.Body,
		GuestStatus: guestStatus, GuestBody: guestBody,
		SeededMarkers: a.Markers, ObjectKnown: true,
	})
	pr.Verdict, pr.Similarity, pr.MarkerHit = sem.Verdict, sem.Similarity, sem.MarkerHit
	switch sem.Verdict {
	case "leak":
		pr.Control, pr.Leak = "passed", true
		pr.Note = method + " template-write: " + sem.Reason + "; guest control passes; own harvested object only, literal {id} never probed"
	case "enforced":
		pr.Control, pr.Note = "b-refused", method+" template-write: "+sem.Reason
	default:
		if sem.Public {
			pr.Control = "public-endpoint"
		} else {
			pr.Control = "uncertain"
		}
		pr.Note = method + " template-write: " + sem.Reason
	}
	return pr, base.Body, nil
}
