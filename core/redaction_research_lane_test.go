package core

import (
	"strings"
	"testing"
)

// Research lane R1/R8: secret-bearing query parameters must be masked
// by Redact; before this, token= in a URL reached reports verbatim.
func TestRedactSecretParams(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"https://example.com/cb?token=SECRETVALUE123&next=/home", "SECRETVALUE123"},
		{"https://example.com/?access_token=abc123xyz&x=1", "abc123xyz"},
		{"password=hunter2secret&user=a", "hunter2secret"},
		{"https://example.com/?client_secret=shhhvalue&ok=1", "shhhvalue"},
		{"session=deadbeefcafe; Path=/", "deadbeefcafe"},
	}
	for _, c := range cases {
		out := Redact(c.in)
		if strings.Contains(out, c.secret) {
			t.Fatalf("Redact(%q) = %q, secret still present", c.in, out)
		}
		if !strings.Contains(out, "=[REDACTED]") {
			t.Fatalf("Redact(%q) = %q, want =[REDACTED] marker", c.in, out)
		}
		if LooksLikeSecret(out) {
			t.Fatalf("LooksLikeSecret(Redact(%q)) = true, want false (%q)", c.in, out)
		}
		if !LooksLikeSecret(c.in) {
			t.Fatalf("LooksLikeSecret(%q) = false, want true", c.in)
		}
	}
	// Non-secret params survive untouched.
	if got := Redact("https://example.com/api/orders/1?page=2&sort=asc"); got != "https://example.com/api/orders/1?page=2&sort=asc" {
		t.Fatalf("clean URL changed: %q", got)
	}
	// One redacted pair must not hide a second raw secret.
	mixed := "token=[REDACTED]&secret=stillrawvalue"
	if !LooksLikeSecret(mixed) {
		t.Fatal("mixed redacted+raw string not flagged")
	}
	// Already-redacted placeholders are not secrets (intercept
	// rules placeholder case, deepwave suite 24 Dec).
	for _, ph := range []string{"session=[REDACTED:session]", "token=[REDACTED]", "auth=[TOKEN-REDACTED]"} {
		if LooksLikeSecret(ph) {
			t.Fatalf("placeholder %q flagged as secret", ph)
		}
	}
	// Cookie separator survives redaction.
	if got := Redact("session=deadbeefcafe; theme=dark"); got != "session=[REDACTED]; theme=dark" {
		t.Fatalf("cookie redact = %q", got)
	}
	// Existing shapes still masked.
	if strings.Contains(Redact("Authorization: Bearer abcdefgh12345678"), "abcdefgh12345678") {
		t.Fatal("bearer token no longer masked")
	}
}
