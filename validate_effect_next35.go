package main

// validate_effect_next35.go — NEXT35 validate reconfirm for
// effect-confirmed IDOR candidates, fail-closed.
//
// NEXT34 named gap: an effect candidate (204 write proven by
// owner effect re-read) could never reconfirm in validate —
// replayReproduces ran DeepReplay with no approve opts, so
// the write arm was gated off and the candidate landed
// rejected "replay no longer reproduces", a false verdict
// about a two-signal hunt proof. Root fix:
//   - validate --approve idor-write / idor-body now plumbs
//     into the replay (same approve names as hunt), so a
//     non-idempotent effect candidate can truly reconfirm.
//   - Without that approve, an effect candidate is
//     needs-review named, write ran 0 — never rejected as
//     not-reproduced, never confirmed on status.
//   - With approve but no fresh delta (the hunt probe may
//     already have flipped the state idempotently), also
//     needs-review named with that wajah — the hunt's
//     two-signal effect proof stands for manual review,
//     validate does not fake a second delta.

import (
	"strings"

	"shikari/core"
	a01 "shikari/modules/a01_access"
)

// isEffectCandidate reports whether a candidate is the
// NEXT34/35 effect re-read class (title/proof markers minted
// in modules/a01_access).
func isEffectCandidate(cd core.Candidate) bool {
	return cd.Module == "a01_access" &&
		(strings.Contains(cd.Title, "effect re-read confirmed") ||
			strings.Contains(cd.Proof, "effect re-read two-signal"))
}

// idorApproveOpts reads the hunt approve names for the
// stateful IDOR arms from validate args (flag or saved
// consent, same as hunt).
func idorApproveOpts(args []string) a01.DeepReplayOpts {
	return a01.DeepReplayOpts{
		ApproveWrite:  approveWithConsent(args, ".", "idor-write"),
		ApproveBodyID: approveWithConsent(args, ".", "idor-body"),
	}
}

// effectNeedsReviewReason is the fail-closed validate
// verdict for an effect candidate that cannot fresh-delta
// reconfirm. Always carries the needs-review: prefix the
// validate partition keys on.
func effectNeedsReviewReason(approved bool, replayReason string) string {
	if !approved {
		return "needs-review: effect re-read candidate reconfirm needs --approve idor-write (or idor-body for the body-id arm); write arm gated, write ran 0 - hunt two-signal effect proof stands, not rejected as not-reproduced, not confirmed; re-run validate with the approve or confirm manually"
	}
	return "needs-review: effect re-read candidate did not fresh-delta reconfirm under approve (" + replayReason + ") - the hunt probe may already have flipped the state idempotently, so no second delta exists to measure; hunt two-signal effect proof stands for manual review, not rejected, not fake-confirmed"
}
