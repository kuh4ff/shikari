package burp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtractOTPFlow(t *testing.T) {
	har := `{"log":{"entries":[
		{"request":{"url":"https://kuashal.tech/api/otp/send"},"response":{"status":200}},
		{"request":{"url":"https://kuashal.tech/api/otp/verify"},"response":{"status":401}},
		{"request":{"url":"https://kuashal.tech/api/otp/verify"},"response":{"status":429}},
		{"request":{"url":"https://kuashal.tech/api/deals"},"response":{"status":200}}
	]}}`
	dir := t.TempDir()
	p := filepath.Join(dir, "test.har")
	if err := os.WriteFile(p, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ExtractOTPFlow(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 OTP states, got %+v", got)
	}
	if got[0].State != "sent" || got[1].State != "failed" || got[2].State != "locked" {
		t.Fatalf("unexpected states: %+v", got)
	}
}
