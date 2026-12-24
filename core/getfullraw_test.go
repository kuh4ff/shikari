package core

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestGetFullRawReturnsUnredactedBody proves the parent decision
// (wire-all Phase 2, Batch 3 redaction fix): GetFullRaw returns the
// raw body while GetFull redacts it, over the identical
// scope-checked, rate-limited, header-carrying path. The fixture is
// the exact .git/config shape from the FIX2 diagnosis: a token in
// an email-shaped URL, 102 bytes served, 67 bytes after redaction
// (102 - 51 + 16). The token is crypto-random per run.
func TestGetFullRawReturnsUnredactedBody(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, 36)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	tok := make([]byte, 36)
	for i, b := range buf {
		tok[i] = alphabet[int(b)%len(alphabet)]
	}
	token := "ghp_" + string(tok)
	served := "[remote \"origin\"]\n\turl = https://" + token + "@github.com/example/repo.git\n"
	if len(served) != 102 {
		t.Fatalf("fixture is %d bytes, want 102", len(served))
	}
	var sawHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("X-Bug-Bounty")
		_, _ = w.Write([]byte(served))
	}))
	defer srv.Close()

	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "kuashal", AllowedMethods: []string{"GET", "HEAD", "POST"}})

	raw, err := c.GetFullRaw(srv.URL + "/.git/config")
	if err != nil {
		t.Fatalf("GetFullRaw: %v", err)
	}
	if raw.Body != served {
		t.Errorf("GetFullRaw body = %d bytes, want the raw %d-byte body", len(raw.Body), len(served))
	}
	if !strings.Contains(raw.Body, token) {
		t.Errorf("GetFullRaw body does not contain the token")
	}
	if sawHeader != "HackerOne-kuashal" {
		t.Errorf("GetFullRaw X-Bug-Bounty = %q, want HackerOne-kuashal", sawHeader)
	}

	red, err := c.GetFull(srv.URL + "/.git/config")
	if err != nil {
		t.Fatalf("GetFull: %v", err)
	}
	if len(red.Body) != 67 {
		t.Errorf("GetFull body = %d bytes, want 67 (redacted)", len(red.Body))
	}
	if strings.Contains(red.Body, token) {
		t.Errorf("GetFull body still contains the token (redaction failed)")
	}
	if !strings.Contains(red.Body, "[EMAIL-REDACTED]") {
		t.Errorf("GetFull body = %q, want it to contain [EMAIL-REDACTED]", red.Body)
	}
}

func TestGetFullRawScopeGuardStillApplies(t *testing.T) {
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "kuashal", AllowedMethods: []string{"GET", "HEAD", "POST"}})
	if _, err := c.GetFullRaw("http://example.com/.git/config"); err == nil {
		t.Errorf("GetFullRaw to an out-of-scope host succeeded, want a scope-guard error")
	}
}
