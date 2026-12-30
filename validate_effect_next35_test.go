package main

// NEXT35 validate effect-candidate fail-closed proofs.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext35EffectCandidateDetectionAndReasons(t *testing.T) {
	effect := core.Candidate{Module: "a01_access",
		Title: "Cross-account replay: session B write changes session A's object state, effect re-read confirmed (candidate)",
		Proof: "effect re-read two-signal confirmed"}
	if !isEffectCandidate(effect) {
		t.Fatal("effect candidate not detected")
	}
	plain := core.Candidate{Module: "a01_access",
		Title: "Cross-account replay: session B receives session A's object (candidate)"}
	if isEffectCandidate(plain) {
		t.Fatal("plain replay candidate misread as effect")
	}
	noApprove := effectNeedsReviewReason(false, "")
	if !strings.HasPrefix(noApprove, "needs-review:") ||
		!strings.Contains(noApprove, "--approve idor-write") ||
		!strings.Contains(noApprove, "write ran 0") ||
		!validateNeedsReviewReason(noApprove) {
		t.Fatalf("no-approve reason must partition needs-review: %q", noApprove)
	}
	approved := effectNeedsReviewReason(true, "replay no longer reproduces")
	if !strings.HasPrefix(approved, "needs-review:") ||
		!strings.Contains(approved, "idempotently") ||
		!validateNeedsReviewReason(approved) {
		t.Fatalf("approved no-delta reason must partition needs-review: %q", approved)
	}
}

func TestNext35IdorApproveOptsParsing(t *testing.T) {
	opts := idorApproveOpts([]string{"--approve", "idor-write,idor-body"})
	if !opts.ApproveWrite || !opts.ApproveBodyID {
		t.Fatalf("comma approve list not honoured: %+v", opts)
	}
	opts = idorApproveOpts(nil)
	if opts.ApproveWrite || opts.ApproveBodyID {
		t.Fatalf("bina approve opts must be false (write ran 0): %+v", opts)
	}
}
