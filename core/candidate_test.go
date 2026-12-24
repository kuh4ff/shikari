package core

import (
	"reflect"
	"strings"
	"testing"
)

// Plan/81: a row that labels itself "(candidate)" — or an
// h16_payload row whose proof says verbatim reflection is not
// exploitation — is a candidate, never a finding, whatever file
// or store holds it.
func TestIsLabelledCandidate(t *testing.T) {
	h16 := Candidate{
		ID: "EV-H16-001", Module: "h16_payload",
		Title: "Reflected input: parameter value appears verbatim in the response (candidate)",
		URL:   "https://kuashal.tech/contact?text=%5BPAYLOAD%5D",
		Proof: "reflected at body offset 29080. Reflection is not exploitation: confirm the sink/context with a live DOM check before reporting.",
	}
	if !IsLabelledCandidate(h16) {
		t.Fatal("the H16 reflected-input row must be labelled a candidate")
	}
	plain := Candidate{ID: "EV-H01-001", Module: "a01_access", Title: "Cross-account replay", Proof: "replay proof"}
	if IsLabelledCandidate(plain) {
		t.Fatal("a genuine confirmed finding must not be labelled a candidate")
	}
	titleOnly := Candidate{ID: "EV-X-001", Title: "Something (candidate)", Proof: "x"}
	if !IsLabelledCandidate(titleOnly) {
		t.Fatal("'(candidate)' in the title alone must label the row")
	}
	proofOnly := Candidate{ID: "EV-X-002", Title: "Something", Proof: "still a (candidate) row"}
	if !IsLabelledCandidate(proofOnly) {
		t.Fatal("'(candidate)' in the proof alone must label the row")
	}
}

func TestSplitConfirmed(t *testing.T) {
	rows := []Candidate{
		{ID: "EV-H16-001", Module: "h16_payload", Title: "Reflected input (candidate)", Proof: "Reflection is not exploitation."},
		{ID: "EV-H01-001", Module: "a01_access", Title: "Cross-account replay", Proof: "replay proof"},
	}
	confirmed, demoted := SplitConfirmed(rows)
	if len(confirmed) != 1 || confirmed[0].ID != "EV-H01-001" {
		t.Fatalf("confirmed mismatch: %+v", confirmed)
	}
	if len(demoted) != 1 || demoted[0].ID != "EV-H16-001" {
		t.Fatalf("demoted mismatch: %+v", demoted)
	}
}

// Plan/82c: validate strips the "(candidate)" label on confirm —
// a confirmed finding must not be demoted by the plan/81 safety
// net (twin: 10 confirmed rows carried the label, TUI showed 29
// instead of 39).
func TestStripCandidateLabel(t *testing.T) {
	c := Candidate{ID: "EV-A01-R001", Module: "a01_access", Title: "Cross-account replay: session B receives session A's object (candidate)", Proof: "replay reproduced the leak (candidate) with identical body"}
	stripped := StripCandidateLabel(c)
	if strings.Contains(stripped.Title, "(candidate)") || strings.Contains(stripped.Proof, "(candidate)") {
		t.Fatalf("label must be stripped, got title=%q proof=%q", stripped.Title, stripped.Proof)
	}
	if IsLabelledCandidate(stripped) {
		t.Fatalf("stripped finding must not be labelled: %+v", stripped)
	}
	if stripped.Title != "Cross-account replay: session B receives session A's object" {
		t.Fatalf("title not cleaned, got %q", stripped.Title)
	}
	plain := Candidate{ID: "X", Title: "Plain title", Proof: "plain proof"}
	// C3: Candidate now carries StrategyVariants []string, so a
	// struct == comparison no longer compiles; DeepEqual is the
	// semantics-preserving comparison (nil slice == nil slice).
	if got := StripCandidateLabel(plain); !reflect.DeepEqual(got, plain) {
		t.Fatalf("unlabelled candidate must be unchanged, got %+v", got)
	}
}
