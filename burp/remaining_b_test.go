package burp

import "testing"

func TestRemainingBOTPCWEAndLocked(t *testing.T) {
	states := []OTPState{
		{Endpoint: "https://x.example/otp/send", State: "sent", Status: 200},
		{Endpoint: "https://x.example/otp/verify", State: "locked", Status: 429},
		{Endpoint: "https://x.example/otp/verify", State: "verified", Status: 200},
	}
	got := CheckOTPAnomalies(states)
	found := false
	for _, cd := range got {
		if cd.CWE == "CWE-307" {
			found = true
		}
		if cd.CWE == "CWE-384" {
			t.Fatalf("CWE-384 must be gone: %+v", cd)
		}
	}
	if !found {
		t.Fatalf("want verified-after-locked CWE-307, got %+v", got)
	}
	// verified without sent = CWE-287
	got = CheckOTPAnomalies([]OTPState{{Endpoint: "https://x.example/mfa/verify", State: "verified", Status: 200}})
	if len(got) != 1 || got[0].CWE != "CWE-287" {
		t.Fatalf("want CWE-287, got %+v", got)
	}
}
