package burp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBatch14OTPFlowRedactionAndStates(t *testing.T) {
	har := `{"log":{"entries":[
		{"startedDateTime":"2026-12-16T10:00:02Z","request":{"method":"POST","url":"https://x.test/api/otp/verify?code=123456"},"response":{"status":200,"content":{"text":"{\"success\":false}"}}},
		{"startedDateTime":"2026-12-16T10:00:01Z","request":{"method":"POST","url":"https://x.test/api/otp/send"},"response":{"status":500}},
		{"startedDateTime":"2026-12-16T10:00:03Z","request":{"method":"GET","url":"https://x.test/otpsettings"},"response":{"status":200}}
	]}}`
	p := filepath.Join(t.TempDir(), "t.har")
	if err := os.WriteFile(p, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ExtractOTPFlow(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 OTP states (otpsettings excluded), got %+v", got)
	}
	// Sorted by time: send(500)=requested first, verify 200+failure body=failed.
	if got[0].State != "requested" || got[1].State != "failed" {
		t.Fatalf("states wrong: %+v", got)
	}
	if strings.Contains(got[1].Endpoint, "123456") || strings.Contains(got[1].Endpoint, "?") {
		t.Fatalf("OTP code leaked into endpoint: %q", got[1].Endpoint)
	}
}

func TestBatch14OTPAnomaliesConsumedAndResend(t *testing.T) {
	// One send, two verifies: second verify has no unconsumed send.
	states := []OTPState{
		{Endpoint: "https://x.test/api/otp/send", State: "sent", Status: 200},
		{Endpoint: "https://x.test/api/otp/verify", State: "verified", Status: 200},
		{Endpoint: "https://x.test/api/otp/verify", State: "verified", Status: 200},
	}
	if got := CheckOTPAnomalies(states); len(got) != 1 {
		t.Fatalf("want 1 verified-without-sent candidate, got %+v", got)
	}
	// 6 failures then a resend: still no lockout.
	var states2 []OTPState
	for i := 0; i < 6; i++ {
		states2 = append(states2, OTPState{Endpoint: "https://x.test/api/otp/verify", State: "failed", Status: 400})
	}
	states2 = append(states2, OTPState{Endpoint: "https://x.test/api/otp/send", State: "sent", Status: 200})
	if got := CheckOTPAnomalies(states2); len(got) != 1 {
		t.Fatalf("want 1 no-lockout candidate despite resend, got %+v", got)
	}
}
