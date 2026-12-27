package authz

// NEXT32-human: live sentinel fingerprint and the stored
// capture hash must share one hash domain, or every captured
// arm reads as identity-died at the end bracket
// (HUMAN16228-C section 3, deal/123).

import (
	"testing"

	"shikari/core/sessions"
)

func TestIdentityFingerprintMatchesStoredCaptureHashNext32Human(t *testing.T) {
	body := `{"user":"twin-a","role":"buyer","seeded":true}`
	stored := sessions.ExtractIdentityHash(body)
	if stored == "" {
		t.Fatal("capture extractor must hash the twin me body")
	}
	if got := IdentityFingerprint(body); got != stored {
		t.Fatalf("live fingerprint %q != stored capture hash %q - captured arms would falsely die", got, stored)
	}
	other := IdentityFingerprint(`{"user":"twin-b","role":"buyer","seeded":true}`)
	if other == "" || other == stored {
		t.Fatalf("different principal must fingerprint differently, got %q", other)
	}
	// Same principal, volatile field churn: same fingerprint.
	churn := IdentityFingerprint(`{"user":"twin-a","role":"buyer","seeded":true,"csrf":"abc123","timestamp":999}`)
	if churn != stored {
		t.Fatalf("same principal with volatile churn must keep fingerprint, got %q want %q", churn, stored)
	}
	// No identity field: whole-body fallback still stable and
	// distinct per body; empty stays empty.
	a := IdentityFingerprint(`{"plan":"pro","seats":3}`)
	b := IdentityFingerprint(`{"plan":"free","seats":1}`)
	if a == "" || b == "" || a == b {
		t.Fatalf("fallback fingerprint must differentiate bodies: %q %q", a, b)
	}
	if IdentityFingerprint("") != "" || IdentityFingerprint("{}") != "" {
		t.Fatal("empty identity body must fingerprint empty")
	}
	// Start (stored) vs end (live) bracket: no died arms.
	start := map[string]string{"test-a": stored, "test-b": other}
	end := map[string]string{"test-a": IdentityFingerprint(body), "test-b": other}
	if died := SentinelDiedArms(start, end); len(died) != 0 {
		t.Fatalf("captured pair must not die at end bracket, died=%v", died)
	}
}
