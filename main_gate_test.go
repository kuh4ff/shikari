package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/gate"
)

// Batch 7 (cred-lane) root tests: gate construction, the
// --non-interactive fail-closed path, proof-token parsing for
// validate re-confirmation cards, and the audit-log location.

func TestNewConfirmationGateNonInteractiveFlag(t *testing.T) {
	dir := t.TempDir()
	oldWd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	// --non-interactive denies even though stdin here is not a
	// TTY either way; the flag is the asserted input.
	g := newConfirmationGate([]string{"--non-interactive"}, "payloads", core.ParseRunOptions(nil))
	if g == nil {
		t.Fatal("newConfirmationGate must return a gate")
	}
	// The test owns this gate: close it so the audit file
	// handle is released before TempDir cleanup -- on Windows
	// an open allow-audit.jsonl blocks the removal. t.Cleanup
	// runs LIFO, so this runs before the TempDir removal
	// registered earlier (b9-winfix-family4b).
	t.Cleanup(func() { _ = g.Close() })
	card := gate.NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<svg/onload=x>", "this will store a payload on the target", true)
	if d, _ := g.Consult(card); d != gate.DecisionDeny {
		t.Fatalf("non-interactive gate consult = %v, want deny", d)
	}
	// The audit file exists under runs/<run-id>/.
	matches, _ := filepath.Glob(filepath.Join(dir, "runs", "*", "allow-audit.jsonl"))
	if len(matches) != 1 {
		t.Fatalf("audit files = %v, want exactly one runs/<run-id>/allow-audit.jsonl", matches)
	}
	raw, _ := os.ReadFile(matches[0])
	if !strings.Contains(string(raw), `"non_interactive":true`) {
		t.Fatalf("audit must record non_interactive=true:\n%s", raw)
	}
	if !strings.Contains(string(raw), `gate denied: non-interactive`) && !strings.Contains(string(raw), `"decision":"deny"`) {
		t.Fatalf("audit must record the deny:\n%s", raw)
	}
}

func TestProofToken(t *testing.T) {
	proof := "magic:xss sha256:abcdef1234 param=text kind=post-form scenario=stored"
	if got := proofToken(proof, "sha256:"); got != "abcdef1234" {
		t.Fatalf("sha256 token = %q, want abcdef1234", got)
	}
	if got := proofToken(proof, "param="); got != "text" {
		t.Fatalf("param token = %q, want text", got)
	}
	if got := proofToken(proof, "scenario="); got != "stored" {
		t.Fatalf("scenario token = %q, want stored", got)
	}
	if got := proofToken(proof, "missing="); got != "" {
		t.Fatalf("missing token = %q, want empty", got)
	}
	// A substring must not match a longer key: "param=" must
	// not match "xparam=".
	if got := proofToken("magic:xss xparam=nope param=yes", "param="); got != "yes" {
		t.Fatalf("param token with lookalike field = %q, want yes", got)
	}
}

func TestGateSummaryEmptyWhenNeverConsulted(t *testing.T) {
	g := gate.New(gate.Options{RunID: "x"})
	if lines := g.SummaryLines(); len(lines) != 0 {
		t.Fatalf("fresh gate summary = %v, want none", lines)
	}
	printGateSummary(g)   // must not panic on an empty gate
	printGateSummary(nil) // nor on a nil gate
}
