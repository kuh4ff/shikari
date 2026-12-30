package a01_access

// bodyid_next36.go — NEXT36 idempotent body-id flip root fix.
//
// NEXT35 named gap: the body-id arm kept owner-first (its id
// search needs the owner baseline), so a set-to-true flip
// (shared:false->true) was consumed by the owner baseline
// POST and the cross POST could never show an effect delta
// — uncertain by construction, exactly the template-write
// bug NEXT35 fixed cross-first.
//
// Fix: when a harvested own id has an inventoried GET
// read-back row AND the owner can actually read that object
// (pre snapshot ok — reverse pairs where the read-back is
// not owner-readable keep the classic owner-first search),
// bracket the cross POST FIRST between two denied-guest
// churn controls and run the owner baseline last, mirroring
// probeMethodWriteCrossFirst. Owner-last failure stays named
// uncertain (no-baseline), candidate kabhi nahi; an owner
// body baseline still feeds the semantic verdict with the
// captured cross/guest bodies; an empty owner baseline goes
// through classifyEmptyBaseline + judgeEffect crossFirst, so
// signal-2 can be repeat-accepted + flipped fields stable.
// All writes stay behind the same ApproveBodyID gate the arm
// already runs behind (bina approve write ran 0), own
// harvested id only, field names only in proof.

import (
	"fmt"

	"shikari/core"
	"shikari/core/authz"
)

// probeBodyIDCrossFirst runs the NEXT36 sequence for one
// harvested own id whose read-back row is owner-readable.
// pre is the already-taken owner snapshot.
func probeBodyIDCrossFirst(c *core.Client, cand IDORCandidate, opts DeepReplayOpts, a, b core.Session, id string, tgt readbackTarget, pairID string, pre effectSnap) (PairResult, string, []MatrixCellRecord) {
	pr := PairResult{A: a.Role, B: b.Role, Control: "no-baseline", PairID: pairID, Verdict: "uncertain", ObjectID: id}
	guestPreCode, guestPreBody := 0, ""
	if guest, gerr := postBodyIDGuest(c, cand, id, pairID); gerr == nil && !core.IsBlocked(guest) {
		guestPreCode, guestPreBody = guest.Status, guest.Body
	}
	postGuestPre := snapEffectTarget(c, tgt, a, pairID)
	other, err := postBodyID(c, cand, id, b, pairID, "swapped-b")
	emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
	if err != nil {
		pr.Note = "body-id " + cand.Param + ": B probe errored (cross-first bracket)"
		return pr, "", nil
	}
	pr.BCross = other.Status
	postCross := snapEffectTarget(c, tgt, a, pairID)
	guestStatus, guestBody := 0, ""
	if guest, gerr := postBodyIDGuest(c, cand, id, pairID); gerr == nil {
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
	base, err := postBodyID(c, cand, id, a, pairID, "baseline-a")
	emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", base)
	if err != nil || !isSuccessStatus(base.Status) || core.IsBlocked(base) {
		if err == nil {
			pr.ABase = base.Status
		}
		pr.Note = fmt.Sprintf("body-id %s: owner baseline HTTP %d not a success - write surface not proven accepted for owner, named uncertain (no-baseline); cross HTTP %d and guest HTTP %d were probed first behind the approve gate (cross-first bracket), status alone never leaks",
			cand.Param, pr.ABase, pr.BCross, guestStatus)
		return pr, "", nil
	}
	pr.ABase = base.Status
	postOwner := snapEffectTarget(c, tgt, a, pairID)
	if isEmptySuccess(base) {
		classifyEmptyBaseline(&pr, "body-id "+cand.Param, base, other, guestStatus, guestBody, a.Markers)
		cells := judgeEffect(c, &pr, effectProbe{
			label: "body-id " + cand.Param, endpointURL: cand.Endpoint.URL,
			readbackURL: tgt.url, readback: tgt, owner: a, cross: b, pairID: pairID,
			crossFirst: true, pre: pre, postGuestPre: postGuestPre,
			postOwner: postOwner, postCross: postCross, postGuest: postGuest,
			guestStatus: guestStatus, guestPreCode: guestPreCode,
			repeatCross: func() (*core.Result, error) {
				return postBodyID(c, cand, id, b, pairID, "swapped-b")
			},
		})
		return pr, "", cells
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
		pr.Note = "body-id " + cand.Param + ": " + sem.Reason
	case "enforced":
		pr.Control, pr.Note = "b-refused", "body-id "+cand.Param+": "+sem.Reason
	default:
		pr.Control, pr.Note = "uncertain", "body-id "+cand.Param+": "+sem.Reason
	}
	return pr, base.Body, nil
}
