package main

import "testing"

// Lane B: WAF-blocked / 429 re-probe is a measurement failure
// (needs-review), consistent with transport unreachable.
func TestValidateNeedsReviewBlocked429(t *testing.T) {
	for _, r := range []string{
		"not confirmed on re-probe (status 403, blocked=true)",
		"not confirmed on re-probe (status 429, blocked=false)",
		"error status 429 on re-probe",
	} {
		if !validateNeedsReviewReason(r) {
			t.Fatalf("want needs-review: %q", r)
		}
	}
	if validateNeedsReviewReason("not confirmed on re-probe (status 404, blocked=false)") {
		t.Fatal("404 must stay rejected")
	}
}
