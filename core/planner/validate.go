// validate.go — multi-stage validators (DESIGN.md §9.3,
// XBOW pattern): a candidate must pass TWO independent
// confirmations before it reaches the user.
//
// The validator invokes the same detect.Confirm mechanism
// R4 built (core/detect/confirm.go:106) across engines, and
// it re-runs the confirmation from the recorded evidence
// (signals + evidence refs). It does NOT trust the engine's
// verdict field: a candidate whose verdict field was flipped
// to "confirmed" by hand but whose evidence carries fewer
// than two independent signals is rejected by the validator.
//
// One signal → NOT promoted; two independent signals →
// promoted. An OAST callback without a configured
// collaborator is refused outright by Confirm itself.
package planner

import (
	"fmt"
	"strings"

	"shikari/core/detect"
)

// Candidate is one engine candidate as presented to the
// validator: the hypothesis it tests, the engine's own
// verdict field (NOT trusted), and the recorded evidence.
// EvidenceRefs is one ref per signal, in the same order.
type Candidate struct {
	HypothesisID  string          `json:"hypothesis_id"`
	EngineVerdict string          `json:"engine_verdict"` // the engine's verdict field — advisory only, never trusted
	Signals       []detect.Signal `json:"signals"`
	EvidenceRefs  []string        `json:"evidence_refs"`
}

// Validation is the validator's verdict on one candidate.
// Promoted is true only when the re-run confirmation
// verdict is "confirmed".
type Validation struct {
	Candidate    Candidate           `json:"candidate"`
	Confirmation detect.Confirmation `json:"confirmation"`
	Promoted     bool                `json:"promoted"`
}

// Validate re-runs the two-signal confirmation from the
// recorded evidence. The engine's verdict field is ignored
// entirely: a hand-flipped "confirmed" with one signal is
// rejected, and a "needs-review" with two independent
// signals is promoted.
func Validate(cfg detect.ConfirmConfig, c Candidate) Validation {
	conf := detect.Confirm(cfg, c.Signals, c.EvidenceRefs)
	return Validation{
		Candidate:    c,
		Confirmation: conf,
		Promoted:     conf.Verdict == "confirmed",
	}
}

// CloseFromValidation closes the hypothesis a candidate
// tested, from the validation result. A refused candidate
// FALSIFIES the hypothesis: it is recorded as falsified
// with its falsification condition named (plus the
// validator's reason), and it no longer appears as open.
// A promoted candidate confirms it, with both signals
// named. This is the only path from a rejected signal to a
// closed hypothesis — the validator never flips a status
// silently.
func CloseFromValidation(h *Hypothesis, v Validation) error {
	if v.Promoted {
		names := make([]string, len(v.Confirmation.Signals))
		for i, s := range v.Confirmation.Signals {
			names[i] = string(s)
		}
		return CloseHypothesis(h, StatusConfirmed,
			fmt.Sprintf("confirmed by two independent signals: %s", strings.Join(names, " + ")))
	}
	return CloseHypothesis(h, StatusFalsified,
		fmt.Sprintf("falsified: %s; falsification condition was: %s", v.Confirmation.Reason, h.Falsification))
}
