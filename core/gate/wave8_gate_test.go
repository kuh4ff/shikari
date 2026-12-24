package gate

import "testing"

// Wave8: explicit --approve <capability> confirms that
// capability's cards, including non-interactive; anything else
// still fail-closed denies / prompts.
func TestWave8CapabilityPreApproval(t *testing.T) {
	card := NewCard("ssrf", "probe", "GET", "http://127.0.0.1/fetch", "url", "magic:ssrf", "http://example.com/", "asks the target to fetch a marker URL", true)
	card.Approve = "payloads"

	// Non-interactive + matching approve: allowed, audited counts.
	g := New(Options{RunID: "w8", NonInteractive: true, Approve: "payloads"})
	if d, err := g.Consult(card); err != nil || !d.Allowed() {
		t.Fatalf("capability-approved non-interactive consult = %v, %v; want allow", d, err)
	}
	if g.Counts()["ssrf"].Allowed != 1 {
		t.Fatalf("counts = %+v, want ssrf allowed 1", g.Counts())
	}

	// Non-interactive without approve: denied.
	g2 := New(Options{RunID: "w8", NonInteractive: true})
	if d, _ := g2.Consult(card); d.Allowed() {
		t.Fatal("non-interactive without --approve payloads must deny")
	}

	// Different capability approved: denied (no blanket yes).
	g3 := New(Options{RunID: "w8", NonInteractive: true, Approve: "graphql"})
	if d, _ := g3.Consult(card); d.Allowed() {
		t.Fatal("approve graphql must not confirm a payloads card")
	}

	// Card with no capability + approve payloads: denied.
	bare := NewCard("ssrf", "probe", "GET", "http://127.0.0.1/fetch", "url", "magic:ssrf", "x", "fetch", true)
	g4 := New(Options{RunID: "w8", NonInteractive: true, Approve: "payloads"})
	if d, _ := g4.Consult(bare); d.Allowed() {
		t.Fatal("capability-less card must not be pre-approved")
	}

	// Interactive prompter deny still wins when approve does not match.
	g5 := New(Options{RunID: "w8", Prompter: FixedPrompter(DecisionDeny)})
	if d, _ := g5.Consult(card); d.Allowed() {
		t.Fatal("interactive deny without matching approve must deny")
	}
}
