// Census-deep tests (2026-11-27): H03 OTPwn candidate rules.
// These are pure unit tests over modelled states — no HAR file, no
// network, no OTP code anywhere. Run with:
//
//	go test ./burp/ -run 'TestCheckOTPAnomalies' -v -count=1
package burp

import (
	"strings"
	"testing"
)

func TestCheckOTPAnomaliesVerifiedWithoutSent(t *testing.T) {
	// A verify that succeeds with no earlier send for the same
	// endpoint is the H03 brain's first example anomaly.
	states := []OTPState{
		{Endpoint: "https://example.com/api/otp/verify", State: "requested", Status: 200},
		{Endpoint: "https://example.com/api/otp/verify", State: "verified", Status: 200},
	}
	got := CheckOTPAnomalies(states)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].Module != "burp-otp" || !strings.HasPrefix(got[0].ID, "EV-H03-") {
		t.Fatalf("candidate identity wrong: %+v", got[0])
	}
	if !strings.Contains(got[0].Title, "(candidate)") {
		t.Fatalf("candidate title must keep the (candidate) suffix for validate to strip: %q", got[0].Title)
	}
}

func TestCheckOTPAnomaliesNormalFlowIsClean(t *testing.T) {
	// send -> verified, and a short failed run followed by a lockout:
	// no rule fires.
	states := []OTPState{
		{Endpoint: "https://example.com/api/otp/send", State: "sent", Status: 200},
		{Endpoint: "https://example.com/api/otp/verify", State: "failed", Status: 400},
		{Endpoint: "https://example.com/api/otp/verify", State: "failed", Status: 400},
		{Endpoint: "https://example.com/api/otp/verify", State: "locked", Status: 429},
		{Endpoint: "https://example.com/api/otp/send", State: "sent", Status: 200},
		{Endpoint: "https://example.com/api/otp/verify", State: "verified", Status: 200},
	}
	if got := CheckOTPAnomalies(states); len(got) != 0 {
		t.Fatalf("normal flow must yield 0 candidates, got %+v", got)
	}
}

func TestCheckOTPAnomaliesNoLockout(t *testing.T) {
	// 6 consecutive failures, no lockout after them: Rule 2 fires.
	// A different endpoint with a lockout after its failures stays clean.
	var states []OTPState
	for i := 0; i < 6; i++ {
		states = append(states, OTPState{Endpoint: "https://example.com/api/otp/verify", State: "failed", Status: 400})
	}
	for i := 0; i < 6; i++ {
		states = append(states, OTPState{Endpoint: "https://example.com/api/otp/verify2", State: "failed", Status: 400})
	}
	states = append(states, OTPState{Endpoint: "https://example.com/api/otp/verify2", State: "locked", Status: 429})
	got := CheckOTPAnomalies(states)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 candidate (the unlocked endpoint), got %d: %+v", len(got), got)
	}
	if got[0].URL != "https://example.com/api/otp/verify" {
		t.Fatalf("candidate must name the unlocked endpoint, got %q", got[0].URL)
	}
	if !strings.Contains(got[0].Proof, "6 consecutive") {
		t.Fatalf("proof must state the observed failure count: %q", got[0].Proof)
	}
}

func TestCheckOTPAnomaliesFourFailuresIsClean(t *testing.T) {
	// 4 consecutive failures is below the otpLockoutFailures floor
	// (5): no candidate. The floor is conservative on purpose.
	var states []OTPState
	for i := 0; i < 4; i++ {
		states = append(states, OTPState{Endpoint: "https://example.com/api/otp/verify", State: "failed", Status: 400})
	}
	if got := CheckOTPAnomalies(states); len(got) != 0 {
		t.Fatalf("4 failures must yield 0 candidates, got %+v", got)
	}
}
