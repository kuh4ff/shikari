package typejuggling

import "testing"

func TestBatch14JugglingDiffNeedsBaseline(t *testing.T) {
	if jugglingDiff("success", []string{"success", "failure", "failure"}) {
		t.Fatal("baseline success must not fire")
	}
	if !jugglingDiff("failure", []string{"success", "failure", "failure"}) {
		t.Fatal("baseline failure + variant diff must fire")
	}
	if authOutcome(401, "welcome back") != "failure" {
		t.Fatal("401 must classify failure even with welcome text")
	}
}
