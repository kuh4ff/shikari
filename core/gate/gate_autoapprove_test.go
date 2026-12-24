package gate

// Auto-approve gate tests (Lane A, 22 Dec 2026): default OFF
// blocks exactly as before; ON allows in-scope Read/write
// without prompting and audits source=auto-approve; scope-out
// and Banned stay blocked even when ON.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rwCard is an in-scope Read/write card with no capability
// name (the plain-NewCard shape that only the blanket branch
// can open).
func rwCard(scopeOK bool) Card {
	return NewCard("sqlmap", "os-shell", "GET", "https://example.test/x", "id", "sqlmap-exploit", "id", "", scopeOK)
}

func TestGateAutoApproveDefaultOffBlocks(t *testing.T) {
	g := New(Options{RunID: "t", NonInteractive: true})
	d, err := g.Consult(rwCard(true))
	if err != nil || d.Allowed() {
		t.Fatalf("default off, non-interactive: want deny, got %v %v", d, err)
	}
	if g.AutoApproveOn() {
		t.Fatal("AutoApproveOn must be false by default")
	}
	if total, _ := g.AutoApproved(); total != 0 {
		t.Fatalf("auto-approved count must be 0 when off, got %d", total)
	}
}

func TestGateAutoApproveOnAllowsInScopeAndAudits(t *testing.T) {
	dir := t.TempDir()
	audit, err := NewAuditLogger(dir, "run1")
	if err != nil {
		t.Fatal(err)
	}
	g := New(Options{RunID: "run1", NonInteractive: true, Audit: audit, AutoApprove: true})
	d, err := g.Consult(rwCard(true))
	if err != nil || !d.Allowed() {
		t.Fatalf("auto on, in-scope: want allow, got %v %v", d, err)
	}
	// Check with capabilityApproved=false: auto answers the
	// capability layer too.
	d, err = g.Check(rwCard(true), false)
	if err != nil || !d.Allowed() {
		t.Fatalf("auto on, Check(false): want allow, got %v %v", d, err)
	}
	if total, gates := g.AutoApproved(); total != 2 || len(gates) != 1 || gates[0] != "sqlmap/os-shell" {
		t.Fatalf("AutoApproved = %d %v, want 2 [sqlmap/os-shell]", total, gates)
	}
	joined := strings.Join(g.SummaryLines(), "\n")
	if !strings.Contains(joined, "auto-approved gates: 2 operation(s)") {
		t.Fatalf("summary must carry the auto-approved section:\n%s", joined)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "runs", "run1", "allow-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"source":"auto-approve"`) {
		t.Fatalf("audit must record source=auto-approve:\n%s", data)
	}
	if !strings.Contains(string(data), `"auto_approve":true`) {
		t.Fatalf("audit capability must record auto_approve=true:\n%s", data)
	}
}

func TestGateAutoApproveScopeOutStillBlocked(t *testing.T) {
	g := New(Options{RunID: "t", NonInteractive: true, AutoApprove: true})
	d, err := g.Consult(rwCard(false))
	if err != nil || d.Allowed() {
		t.Fatalf("auto on, scope-out: want deny, got %v %v", d, err)
	}
	d, err = g.Check(rwCard(false), false)
	if err != nil || d.Allowed() {
		t.Fatalf("auto on, scope-out Check: want deny, got %v %v", d, err)
	}
	if total, _ := g.AutoApproved(); total != 0 {
		t.Fatalf("scope-out must never count as auto-approved, got %d", total)
	}
}

func TestGateAutoApproveBannedStillRefused(t *testing.T) {
	g := New(Options{RunID: "t", NonInteractive: true, AutoApprove: true})
	// destructive:delete is opclass Banned: no gate, and no
	// auto-approve, can allow it.
	card := NewCard("destructive", "delete", "POST", "https://example.test/x", "", "", "", "", true)
	if card.Class().String() != "banned" {
		t.Fatalf("destructive/delete must classify banned, got %v", card.Class())
	}
	d, err := g.Consult(card)
	if err != ErrBanned || d.Allowed() {
		t.Fatalf("auto on, banned: want ErrBanned deny, got %v %v", d, err)
	}
	if total, _ := g.AutoApproved(); total != 0 {
		t.Fatalf("banned must never count as auto-approved, got %d", total)
	}
}
