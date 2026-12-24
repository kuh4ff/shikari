// Batch 8 re-confirmation tests (wire-all Phase 2).
//
// Every test builds the candidate proof the same way the hunt
// runner does (signal hash over the canonical signal string),
// then re-runs the tool against a fake binary serving the same
// output (confirm), changed output (reject), or no output at
// all (reject). Missing-binary tests use neutraliseToolsEnv.
//
// Canned outputs (b8ShareTableCanned, b8SmbmapCanned,
// b8SnmpwalkCanned, b8SnmpcheckCanned, b8SwaksNoTLS,
// b8SwaksRelay, b8ResponderCanned) and the fake helpers live in
// svc_enum_test.go, same package.
package external

import (
	"fmt"
	"strings"
	"testing"

	"shikari/core"
)

// b8TestProof builds a candidate proof in the exact shape the
// hunt runners emit: tool=/host= tokens, extra tokens, then
// signal-sha256 over the canonical signal string.
func b8TestProof(tool, host, extra, signal string) string {
	return fmt.Sprintf("tool=%s host=%s %s signal-sha256:%s | test proof", tool, host, extra, b8ProofHash(signal))
}

func TestB8ProofToken(t *testing.T) {
	proof := "tool=smbmap host=example.com share=C$ signal-sha256:abc123 | listed share C$ on example.com"
	if got := b8ProofToken(proof, "tool"); got != "smbmap" {
		t.Fatalf("tool token wrong: %q", got)
	}
	if got := b8ProofToken(proof, "share"); got != "C$" {
		t.Fatalf("share token wrong: %q", got)
	}
	if got := b8ProofToken(proof, "missing"); got != "" {
		t.Fatalf("absent token must be empty, got %q", got)
	}
	if got := b8ProofSignalHash(proof); got != "abc123" {
		t.Fatalf("signal hash wrong: %q", got)
	}
	if got := b8ProofSignalHash("no hash here"); got != "" {
		t.Fatalf("absent signal hash must be empty, got %q", got)
	}
	// Colon form (swaks relay-to-sha256:) is a different token
	// shape from key= — the relay reconfirm depends on it.
	relayProof := "tool=swaks host=example.com verdict=relay relay-to-sha256:deadbeef signal-sha256:abc123 | relay proof"
	if got := b8ProofColonToken(relayProof, "relay-to-sha256"); got != "deadbeef" {
		t.Fatalf("relay-to-sha256 token wrong: %q", got)
	}
	if got := b8ProofToken(relayProof, "relay-to-sha256"); got != "" {
		t.Fatalf("key= reader must not match a colon token, got %q", got)
	}
}

// --- SMB ---

// --- SNMP ---

// --- SMTP user ---

// --- swaks ---

func TestB8ReconfirmSwaksNoStartTLS(t *testing.T) {
	b8SkipLinuxFake(t)
	b8FakeToolsDir(t, b8SwaksNoTLS, "swaks")
	cd := core.Candidate{
		Module: "tools_swaks",
		Proof:  b8TestProof("swaks", "example.com", "port=25 verdict=no-starttls", "starttls=absent host=example.com"),
	}
	ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, "")
	if !ok {
		t.Fatalf("still-no-STARTTLS must confirm: %s", reason)
	}
	// STARTTLS now offered: the finding is gone.
	b8FakeToolsDir(t, b8SwaksRelay, "swaks")
	if ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, ""); ok {
		t.Fatalf("newly-offered STARTTLS must reject, got confirm: %s", reason)
	} else if !strings.Contains(reason, "now offers STARTTLS") {
		t.Fatalf("STARTTLS-fixed reason wrong: %s", reason)
	}
}

func TestB8ReconfirmSwaksRelay(t *testing.T) {
	b8SkipLinuxFake(t)
	b8FakeToolsDir(t, b8SwaksRelay, "swaks")
	to := "hunter@example.com"
	signal := "relay=accepted host=example.com to-sha256=" + b8ProofHash(to)
	proof := fmt.Sprintf("tool=swaks host=example.com port=25 verdict=relay relay-to-sha256:%s signal-sha256:%s | relay proof", b8ProofHash(to), b8ProofHash(signal))
	cd := core.Candidate{Module: "tools_swaks", Proof: proof}
	ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, to)
	if !ok {
		t.Fatalf("still-open relay must confirm: %s", reason)
	}
	if !strings.Contains(reason, "still gets 250") {
		t.Fatalf("confirm reason wrong: %s", reason)
	}
	// No recipient supplied: reject with the flag to pass.
	if ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, ""); ok {
		t.Fatalf("missing --swaks-to must reject, got confirm: %s", reason)
	} else if !strings.Contains(reason, "--swaks-to") {
		t.Fatalf("missing-recipient reason must name --swaks-to: %s", reason)
	}
	// A different recipient: reject (sha256 differs).
	if ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, "other@example.com"); ok {
		t.Fatalf("mismatched --swaks-to must reject, got confirm: %s", reason)
	} else if !strings.Contains(reason, "does not match") {
		t.Fatalf("mismatched-recipient reason wrong: %s", reason)
	}
	// Relay closed (RCPT now 550).
	b8FakeToolsDir(t, "=== Trying 192.0.2.10:25...\n<-  220 mail.example.com ESMTP\n->  RCPT TO:<hunter@example.com>\n<-  550 relay denied\n", "swaks")
	if ok, reason := ReconfirmSwaks(b8Scope("example.com"), cd, to); ok {
		t.Fatalf("closed relay must reject, got confirm: %s", reason)
	} else if !strings.Contains(reason, "relay is closed") {
		t.Fatalf("closed-relay reason wrong: %s", reason)
	}
}

// --- responder ---
