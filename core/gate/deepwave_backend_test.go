package gate

import "testing"

// Deepwave backend audit: Read-class cards returned
// AllowOnce before the ScopeOK check, so the gate itself
// allowed an out-of-scope Read. Hostless offline Reads keep
// the taxonomy allow.
func TestDeepwaveReadOutOfScopeDenied(t *testing.T) {
	g := New(Options{NonInteractive: true})
	// whatweb fingerprint is opclass Read.
	card := NewCard("whatweb", "fingerprint", "GET", "https://evil.example.com/", "", "", "", "", false)
	if card.Class().String() != "read" {
		t.Fatalf("fixture class = %v, want read", card.Class())
	}
	if d, _ := g.Consult(card); d.Allowed() {
		t.Fatalf("OOS read allowed by gate: %v", d)
	}
	var nilGate *Gate
	if d, _ := nilGate.Consult(card); d.Allowed() {
		t.Fatalf("OOS read allowed by nil gate: %v", d)
	}
	if d, _ := nilGate.Check(card, true); d.Allowed() {
		t.Fatalf("OOS read allowed by nil gate Check: %v", d)
	}
	// In-scope read still allows; hostless offline read too.
	ok := NewCard("whatweb", "fingerprint", "GET", "https://example.com/", "", "", "", "", true)
	if d, _ := g.Consult(ok); !d.Allowed() {
		t.Fatalf("in-scope read denied: %v", d)
	}
	offline := NewCard("whatweb", "fingerprint", "GET", "", "", "", "", "", false)
	if d, _ := g.Consult(offline); !d.Allowed() {
		t.Fatalf("hostless offline read denied: %v", d)
	}
}

// Approve-off negative proof: exploit-class card, no
// --approve, no auto-approve, non-interactive => deny
// (ran 0). Auto-approve ON still denies OOS.
func TestDeepwaveApproveOffExploitDenied(t *testing.T) {
	card := CapabilityCard("exploit", "sqlmap", "os-shell", "GET", "https://example.com/", "", "", "", "", true)
	g := New(Options{NonInteractive: true, Approve: "payloads"})
	if d, _ := g.Consult(card); d.Allowed() {
		t.Fatalf("exploit card allowed on payloads approval only: %v", d)
	}
	if d, _ := g.Check(card, false); d.Allowed() {
		t.Fatalf("exploit card allowed with capabilityApproved=false: %v", d)
	}
	ga := New(Options{NonInteractive: true, AutoApprove: true})
	oos := CapabilityCard("exploit", "sqlmap", "os-shell", "GET", "https://evil.example.com/", "", "", "", "", false)
	if d, _ := ga.Consult(oos); d.Allowed() {
		t.Fatalf("auto-approve allowed OOS exploit: %v", d)
	}
}
