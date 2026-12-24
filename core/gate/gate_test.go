package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testGate(t *testing.T, prompter Prompter, nonInteractive bool) *Gate {
	t.Helper()
	return New(Options{
		RunID: "test-run", NonInteractive: nonInteractive,
		By: "cli", Prompter: prompter, Approve: "payloads", Aggressive: true,
	})
}

func storedCard() Card {
	return NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<svg/onload=MARKER>", "this will store a payload on the target", true)
}

func TestCardTruncatesPayloadPreview(t *testing.T) {
	long := strings.Repeat("A", 500)
	c := NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", long, "stores a payload", true)
	if len(c.PayloadPreview) != MaxPayloadPreview {
		t.Fatalf("preview len = %d, want %d", len(c.PayloadPreview), MaxPayloadPreview)
	}
	if len(c.PayloadSHA256) != 64 {
		t.Fatalf("sha256 len = %d, want 64", len(c.PayloadSHA256))
	}
	if c.PayloadSHA256 != SHA256Hex(long) {
		t.Fatalf("sha256 mismatch")
	}
	// The full payload value appears nowhere on the card.
	for _, line := range c.Lines() {
		if strings.Contains(line, long) {
			t.Fatalf("card line leaks full payload: %q", line)
		}
	}
}

func TestCardUnknownOperationFailsClosed(t *testing.T) {
	c := NewCard("nosuchtool", "nosuchop", "POST", "https://example.com/x", "q", "magic", "v", "", true)
	if c.Class().String() != "read/write" {
		t.Fatalf("unknown op class = %s, want read/write (fail closed)", c.Class())
	}
}

func TestConsultAllowOnceThenPausesAgain(t *testing.T) {
	calls := 0
	g := testGate(t, func(Card) (Decision, error) {
		calls++
		return DecisionAllowOnce, nil
	}, false)
	if d, _ := g.Consult(storedCard()); d != DecisionAllowOnce {
		t.Fatalf("first consult = %v, want once", d)
	}
	// Allow once covers this operation only: the next
	// Read/write op prompts again.
	if d, _ := g.Consult(storedCard()); d != DecisionAllowOnce {
		t.Fatalf("second consult = %v, want once", d)
	}
	if calls != 2 {
		t.Fatalf("prompter calls = %d, want 2 (pause again at next op)", calls)
	}
}

func TestConsultAllowAlwaysCoversClassNotToolOrEffect(t *testing.T) {
	calls := 0
	g := testGate(t, func(Card) (Decision, error) {
		calls++
		return DecisionAllowAlways, nil
	}, false)
	if d, _ := g.Consult(storedCard()); d != DecisionAllowAlways {
		t.Fatalf("first = %v, want always", d)
	}
	// Same tool + same effect, different URL/param/host path:
	// covered by the always (same host here).
	other := NewCard("xss", "stored-probe", "POST", "https://example.com/note", "body",
		"magic:xss", "<svg/onload=OTHER>", "this will store a payload on the target", true)
	if d, _ := g.Consult(other); d != DecisionAllowAlways {
		t.Fatalf("same class = %v, want always (cached)", d)
	}
	if calls != 1 {
		t.Fatalf("prompter calls = %d, want 1 (cached always asked once)", calls)
	}
	// Same tool, DIFFERENT effect: must prompt again.
	blind := NewCard("xss", "blind-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<img src=\"x\">", "registers an out-of-band callback token", true)
	if d, _ := g.Consult(blind); d != DecisionAllowAlways {
		t.Fatalf("different effect = %v, want always (fresh decision)", d)
	}
	if calls != 2 {
		t.Fatalf("prompter calls = %d, want 2 (different effect prompts again)", calls)
	}
	// DIFFERENT tool, same effect name: must prompt again.
	dalfox := NewCard("dalfox", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<svg/onload=Z>", "stores a payload on the target", true)
	if d, _ := g.Consult(dalfox); d != DecisionAllowAlways {
		t.Fatalf("different tool = %v, want always (fresh decision)", d)
	}
	if calls != 3 {
		t.Fatalf("prompter calls = %d, want 3 (different tool prompts again)", calls)
	}
	// Different host, same tool + effect: must prompt again.
	otherHost := NewCard("xss", "stored-probe", "POST", "https://other.example/comment", "text",
		"magic:xss", "<svg/onload=W>", "this will store a payload on the target", true)
	if d, _ := g.Consult(otherHost); d != DecisionAllowAlways {
		t.Fatalf("different host = %v, want always (fresh decision)", d)
	}
	if calls != 4 {
		t.Fatalf("prompter calls = %d, want 4 (different host prompts again)", calls)
	}
}

func TestConsultDenyIsNotAnError(t *testing.T) {
	g := testGate(t, FixedPrompter(DecisionDeny), false)
	d, err := g.Consult(storedCard())
	if err != nil {
		t.Fatalf("deny returned error %v (deny is not an error)", err)
	}
	if d != DecisionDeny || d.Allowed() {
		t.Fatalf("deny decision = %v, want deny", d)
	}
	if g.Stopped() {
		t.Fatalf("deny must not stop the run")
	}
}

func TestConsultDenyStopMarksStopped(t *testing.T) {
	g := testGate(t, FixedPrompter(DecisionDenyStop), false)
	d, err := g.Consult(storedCard())
	if err != nil || d != DecisionDenyStop || d.Allowed() {
		t.Fatalf("deny-stop = %v, err %v", d, err)
	}
	if !g.Stopped() {
		t.Fatalf("deny-stop must mark the gate stopped")
	}
}

func TestConsultNonInteractiveDeniesByDefault(t *testing.T) {
	// Even with a prompter that would allow, non-interactive
	// denies: a gate never auto-allows.
	g := testGate(t, FixedPrompter(DecisionAllowAlways), true)
	d, err := g.Consult(storedCard())
	if err != nil || d != DecisionDeny {
		t.Fatalf("non-interactive = %v, err %v, want deny", d, err)
	}
}

func TestConsultNilPrompterDenies(t *testing.T) {
	g := testGate(t, nil, false)
	d, err := g.Consult(storedCard())
	if err != nil || d != DecisionDeny {
		t.Fatalf("nil prompter = %v, err %v, want deny (fail closed)", d, err)
	}
}

func TestConsultReadRunsFree(t *testing.T) {
	calls := 0
	g := testGate(t, func(Card) (Decision, error) {
		calls++
		return DecisionDeny, nil
	}, false)
	detect := NewCard("sqlmap", "detect", "GET", "https://example.com/?id=1", "id", "magic:sqli", "' OR 1=1", "", true)
	d, err := g.Consult(detect)
	if err != nil || !d.Allowed() {
		t.Fatalf("read op = %v, err %v, want allow without prompting", d, err)
	}
	if calls != 0 {
		t.Fatalf("read op prompted %d time(s), want 0", calls)
	}
}

func TestConsultBannedIsRefused(t *testing.T) {
	g := testGate(t, FixedPrompter(DecisionAllowAlways), false)
	del := NewCard("destructive", "delete", "POST", "https://example.com/x", "id", "", "", "", true)
	d, err := g.Consult(del)
	if err != ErrBanned {
		t.Fatalf("banned err = %v, want ErrBanned", err)
	}
	if d.Allowed() {
		t.Fatalf("banned decision = %v, want deny", d)
	}
}

func TestAllowTableEmptyAtStartOfEveryRun(t *testing.T) {
	g1 := testGate(t, FixedPrompter(DecisionAllowAlways), false)
	if _, _ = g1.Consult(storedCard()); g1.AllowSummary() == "allowed this run: none" {
		t.Fatalf("first run should record the always")
	}
	// A new Gate (a new run) starts empty even with the same
	// prompter: the allow table never persists.
	g2 := testGate(t, func(Card) (Decision, error) {
		t.Fatalf("new run must prompt again (allow table is per-run)")
		return DecisionDeny, nil
	}, false)
	if g2.AllowSummary() != "allowed this run: none" {
		t.Fatalf("new run summary = %q, want empty", g2.AllowSummary())
	}
}

func TestAllowSummaryListsAlways(t *testing.T) {
	g := testGate(t, FixedPrompter(DecisionAllowAlways), false)
	if _, _ = g.Consult(storedCard()); !strings.Contains(g.AllowSummary(), "xss/stored-probe") {
		t.Fatalf("summary = %q, want xss/stored-probe", g.AllowSummary())
	}
}

func TestCheckCompositionEitherDenyingBlocks(t *testing.T) {
	// Capability denied + gate would allow: blocked.
	g := testGate(t, FixedPrompter(DecisionAllowAlways), false)
	if d, _ := g.Check(storedCard(), false); d.Allowed() {
		t.Fatalf("capability-denied check = %v, want deny", d)
	}
	// Capability approved + gate denies: blocked.
	g2 := testGate(t, FixedPrompter(DecisionDeny), false)
	if d, _ := g2.Check(storedCard(), true); d.Allowed() {
		t.Fatalf("gate-denied check = %v, want deny", d)
	}
	// Both allow: allowed.
	g3 := testGate(t, FixedPrompter(DecisionAllowOnce), false)
	if d, _ := g3.Check(storedCard(), true); !d.Allowed() {
		t.Fatalf("both-allow check = %v, want allow", d)
	}
}

// TestNilGateFailsClosed (P0 2026-12-22): a missing gate must
// never silently allow a Read/write operation. Capability alone
// does not open it either.
func TestNilGateFailsClosed(t *testing.T) {
	var g *Gate
	if d, err := g.Consult(storedCard()); err != nil || d.Allowed() {
		t.Fatalf("nil gate = %v, err %v, want deny (fail closed)", d, err)
	}
	if d, _ := g.Check(storedCard(), false); d.Allowed() {
		t.Fatalf("nil gate + capability denied must still block")
	}
	if d, _ := g.Check(storedCard(), true); d.Allowed() {
		t.Fatalf("nil gate + capability approved must still block Read/write")
	}
}

// TestGateApproveCommaSetAndScopeEnforced (P0 2026-12-22):
// --approve a,b matches either capability; an out-of-scope
// Read/write card denies even with a matching capability.
func TestGateApproveCommaSetAndScopeEnforced(t *testing.T) {
	g := New(Options{RunID: "run-p0", By: "cli", NonInteractive: true, Approve: "graphql,payloads"})
	c := PayloadCard("xss", "stored-probe", "POST", "https://example.com/c", "q", "magic:xss", "v", "", true)
	if d, err := g.Consult(c); err != nil || !d.Allowed() {
		t.Fatalf("comma approve set: %v %v, want allow", d, err)
	}
	c.ScopeOK = false
	if d, err := g.Consult(c); err != nil || d.Allowed() {
		t.Fatalf("out-of-scope card: %v %v, want deny", d, err)
	}
}

func TestAuditLogContainsHashesOnly(t *testing.T) {
	dir := t.TempDir()
	audit, err := NewAuditLogger(dir, "run-1")
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	defer audit.Close()
	secretPayload := "SECRET-PAYLOAD-VALUE-7f3a9-do-not-leak"
	secretToken := "tok_live_9f8e7d6c5b4a"
	g := New(Options{
		RunID: "run-1", By: "cli", Prompter: FixedPrompter(DecisionAllowOnce),
		Audit: audit, Approve: "payloads", Aggressive: true,
	})
	card := NewCard("sqlmap", "dump", "GET", "https://example.com/users?id=1", "id",
		"magic:sqli", secretPayload, "reads real table data out of the target", true)
	if _, err := g.Consult(card); err != nil {
		t.Fatalf("consult: %v", err)
	}
	// A second decision with a token-shaped payload value.
	card2 := NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", secretToken, "this will store a payload on the target", true)
	if _, err := g.Consult(card2); err != nil {
		t.Fatalf("consult2: %v", err)
	}
	_ = audit.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "runs", "run-1", "allow-audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(string(raw), secretPayload) || strings.Contains(string(raw), secretToken) {
		t.Fatalf("audit log leaks a payload/token value:\n%s", raw)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d, want 2 (one per decision)", len(lines))
	}
	for _, line := range lines {
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line is not JSON: %v\n%s", err, line)
		}
		if e.RunID != "run-1" || e.Gate.By != "cli" || e.Capability.Approve != "payloads" || !e.Capability.Aggressive {
			t.Fatalf("audit entry missing layers: %+v", e)
		}
		if len(e.PayloadSHA256) != 64 {
			t.Fatalf("audit payload_sha256 len = %d, want 64", len(e.PayloadSHA256))
		}
		if !e.ScopeOK {
			t.Fatalf("audit scope_ok false, want true")
		}
	}
	// The first entry's hash must be the payload's sha256.
	var first AuditEntry
	_ = json.Unmarshal([]byte(lines[0]), &first)
	if first.PayloadSHA256 != SHA256Hex(secretPayload) {
		t.Fatalf("audit sha256 = %s, want %s", first.PayloadSHA256, SHA256Hex(secretPayload))
	}
	if first.Tool != "sqlmap" || first.EffectType != "dump" || first.Gate.Decision != "once" {
		t.Fatalf("first entry = %+v", first)
	}
}

func TestAuditNonInteractiveDeniedLogged(t *testing.T) {
	dir := t.TempDir()
	audit, err := NewAuditLogger(dir, "run-ni")
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	g := New(Options{
		RunID: "run-ni", NonInteractive: true, By: "cli",
		Prompter: FixedPrompter(DecisionAllowAlways), Audit: audit,
	})
	if d, _ := g.Consult(storedCard()); d != DecisionDeny {
		t.Fatalf("non-interactive = %v, want deny", d)
	}
	_ = audit.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "runs", "run-ni", "allow-audit.jsonl"))
	var e AuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &e); err != nil {
		t.Fatalf("audit parse: %v", err)
	}
	if e.Gate.Decision != "deny" || !e.Gate.NonInteractive {
		t.Fatalf("audit entry = %+v, want deny + non_interactive", e)
	}
}

func TestSummaryLinesCountPerTool(t *testing.T) {
	g := testGate(t, FixedPrompter(DecisionAllowOnce), false)
	_, _ = g.Consult(storedCard())
	_, _ = g.Consult(storedCard())
	g2card := NewCard("sqlmap", "dump", "GET", "https://example.com/users?id=1", "id", "magic:sqli", "x", "reads real table data", true)
	// Deny the dump with a second gate sharing nothing: use a
	// denying prompter gate and merge by hand is overkill — assert
	// the allow side here and the deny side on its own gate.
	lines := g.SummaryLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "xss") || !strings.Contains(lines[0], "allowed 2") {
		t.Fatalf("summary lines = %v, want one xss line with allowed 2", lines)
	}
	gd := testGate(t, FixedPrompter(DecisionDeny), false)
	_, _ = gd.Consult(g2card)
	dlines := gd.SummaryLines()
	if len(dlines) != 1 || !strings.Contains(dlines[0], "sqlmap") || !strings.Contains(dlines[0], "denied 1") {
		t.Fatalf("deny summary lines = %v, want one sqlmap line with denied 1", dlines)
	}
}
