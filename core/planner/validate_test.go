package planner

import (
	"strings"
	"testing"

	"shikari/core/detect"
)

var confirmCfg = detect.ConfirmConfig{BOLAAvailable: true, OASTConfigured: true}

func TestValidateOneSignalNotPromoted(t *testing.T) {
	v := Validate(confirmCfg, Candidate{
		HypothesisID:  "hyp-1",
		EngineVerdict: "needs-review",
		Signals:       []detect.Signal{detect.SignalBOLA},
		EvidenceRefs:  []string{"authz-candidates.md#f-1"},
	})
	if v.Promoted {
		t.Fatalf("one signal promoted the candidate: %+v", v.Confirmation)
	}
	if v.Confirmation.Verdict != "refused" {
		t.Fatalf("one-signal verdict = %q, want refused", v.Confirmation.Verdict)
	}
}

func TestValidateSecondIndependentSignalPromotes(t *testing.T) {
	v := Validate(confirmCfg, Candidate{
		HypothesisID:  "hyp-1",
		EngineVerdict: "needs-review",
		Signals:       []detect.Signal{detect.SignalBOLA, detect.SignalSecondAccountReRead},
		EvidenceRefs:  []string{"authz-candidates.md#f-1", "authz-candidates.md#f-1-b"},
	})
	if !v.Promoted {
		t.Fatalf("two independent signals did not promote: %+v", v.Confirmation)
	}
	if v.Confirmation.Verdict != "confirmed" {
		t.Fatalf("two-signal verdict = %q, want confirmed", v.Confirmation.Verdict)
	}
	if len(v.Confirmation.Signals) != 2 {
		t.Fatalf("confirmation names %d signal(s), want both", len(v.Confirmation.Signals))
	}
}

func TestValidateRejectsHandFlippedVerdict(t *testing.T) {
	// The engine's verdict field was flipped to "confirmed"
	// by hand, but the evidence carries only one signal.
	// The validator re-runs the confirmation from the
	// evidence and must reject it.
	v := Validate(confirmCfg, Candidate{
		HypothesisID:  "hyp-1",
		EngineVerdict: "confirmed",
		Signals:       []detect.Signal{detect.SignalReflection},
		EvidenceRefs:  []string{"diff-candidates.md#d-1"},
	})
	if v.Promoted {
		t.Fatalf("hand-flipped verdict promoted a one-signal candidate: %+v", v.Confirmation)
	}
	if v.Confirmation.Verdict != "refused" {
		t.Fatalf("hand-flipped verdict = %q, want refused", v.Confirmation.Verdict)
	}
}

func TestValidateOASTWithoutCollaboratorRefused(t *testing.T) {
	// An OAST callback without a configured collaborator is
	// refused outright by Confirm — the validator inherits
	// that, even with a second signal present.
	noOAST := detect.ConfirmConfig{BOLAAvailable: true, OASTConfigured: false}
	v := Validate(noOAST, Candidate{
		HypothesisID: "hyp-1",
		Signals:      []detect.Signal{detect.SignalOASTCallback, detect.SignalReflection},
		EvidenceRefs: []string{"oast#t1", "diff-candidates.md#d-1"},
	})
	if v.Promoted {
		t.Fatalf("OAST callback without a collaborator promoted: %+v", v.Confirmation)
	}
}

func TestCloseFromValidationRefusedFalsifies(t *testing.T) {
	// One hypothesis closed by a rejected signal: the
	// candidate carried one signal, the validator refused
	// it, and the hypothesis is recorded as falsified with
	// its falsification condition named — and no longer
	// appears as open.
	h := Hypothesis{
		ID: "hyp-1", Endpoint: "GET /api/user/123", Class: ClassAuthz,
		Falsification: "account B receives 401/403 on the same object",
		Status:        StatusOpen,
	}
	v := Validate(confirmCfg, Candidate{
		HypothesisID: "hyp-1",
		Signals:      []detect.Signal{detect.SignalBOLA},
		EvidenceRefs: []string{"authz-candidates.md#f-1"},
	})
	if v.Promoted {
		t.Fatal("one-signal candidate must not be promoted")
	}
	if err := CloseFromValidation(&h, v); err != nil {
		t.Fatalf("CloseFromValidation: %v", err)
	}
	if h.Status != StatusFalsified {
		t.Fatalf("hypothesis status = %q, want falsified", h.Status)
	}
	if !strings.Contains(h.CloseReason, h.Falsification) {
		t.Fatalf("close reason does not name the falsification condition: %q", h.CloseReason)
	}
	if len(OpenHypotheses([]Hypothesis{h})) != 0 {
		t.Fatal("falsified hypothesis still appears as open")
	}
}

func TestCloseFromValidationPromotedConfirms(t *testing.T) {
	h := Hypothesis{
		ID: "hyp-1", Endpoint: "GET /api/user/123", Class: ClassAuthz,
		Falsification: "account B receives 401/403 on the same object",
		Status:        StatusOpen,
	}
	v := Validate(confirmCfg, Candidate{
		HypothesisID: "hyp-1",
		Signals:      []detect.Signal{detect.SignalBOLA, detect.SignalSecondAccountReRead},
		EvidenceRefs: []string{"authz-candidates.md#f-1", "authz-candidates.md#f-1-b"},
	})
	if err := CloseFromValidation(&h, v); err != nil {
		t.Fatalf("CloseFromValidation: %v", err)
	}
	if h.Status != StatusConfirmed {
		t.Fatalf("hypothesis status = %q, want confirmed", h.Status)
	}
	if !strings.Contains(h.CloseReason, "bola") || !strings.Contains(h.CloseReason, "second-account-re-read") {
		t.Fatalf("close reason does not name both signals: %q", h.CloseReason)
	}
}
