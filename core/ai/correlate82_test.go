package ai

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRenderDecisionsRuleBoard (plan/82 #6): RenderDecisions
// always ends with the per-rule board — every rule R1–R12 with a
// triggered/not-triggered state.
func TestRenderDecisionsRuleBoard(t *testing.T) {
	decisions := Correlate(testState())
	text := RenderDecisions("example.test", decisions, nil, "deterministic rule engine only")
	for _, want := range []string{
		"rule board (R1–R12",
		"✓ R1-wordpress — triggered",
		"✓ R2-exposed-git — triggered",
		"✓ R9-api-surface — triggered",
		"○ R11-no-endpoints — not triggered",
		"○ R12-takeover-candidates — not triggered",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderDecisions must contain %q:\n%s", want, text)
		}
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "✓ ") || strings.HasPrefix(line, "○ ") {
			n++
		}
	}
	if n != 12 {
		t.Fatalf("board must have 12 lines, got %d:\n%s", n, text)
	}
}

// TestRenderDecisionsBoardNoSignal: even with no signal the board
// renders (all twelve not triggered) — silence is a state.
func TestRenderDecisionsBoardNoSignal(t *testing.T) {
	text := RenderDecisions("empty.test", nil, nil, "deterministic rule engine only")
	if !strings.Contains(text, "no signal") {
		t.Fatalf("empty state must still say no signal:\n%s", text)
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "○ ") {
			n++
		}
	}
	if n != 12 {
		t.Fatalf("no-signal board must have 12 not-triggered lines, got %d:\n%s", n, text)
	}
}

// TestLoadTargetStateInventoryBridge (plan/82 #7): a dir with
// only inventory.json + discovery/*.json (a discover run, no
// flow artifacts) still correlates — R2 (.git), R3 (S3-looking
// host), R8 (scanned non-web port), R9 (API) and R10 (GraphQL)
// fire from the inventory.
func TestLoadTargetStateInventoryBridge(t *testing.T) {
	dir := t.TempDir()
	inv := `{"target":"example.test","endpoints":[
		{"subdomain":"example.test","method":"GET","path":"/api/v1/users","url":"https://example.test/api/v1/users"},
		{"subdomain":"example.test","method":"GET","path":"/.git/HEAD","url":"https://example.test/.git/HEAD"},
		{"subdomain":"api.example.test","method":"GET","path":"/graphql","url":"https://api.example.test/graphql"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	subs := `{"target":"example.test","subdomains":[
		{"name":"example.test","live":true,"status":200},
		{"name":"api.example.test","live":true,"status":200},
		{"name":"old.example.test","live":false,"status":0},
		{"name":"s3-backup.example.test","live":false,"status":0}]}`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "subdomains.json"), []byte(subs), 0o644); err != nil {
		t.Fatal(err)
	}
	ports := `{"target":"example.test","ports":[
		{"host":"example.test","port":3306,"service":"mysql"}],
		"scanned":true,"note":""}`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "ports.json"), []byte(ports), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := LoadTargetState(dir)
	if err != nil {
		t.Fatalf("LoadTargetState: %v", err)
	}
	if st.Target != "example.test" {
		t.Fatalf("target = %q, want example.test", st.Target)
	}
	if len(st.Endpoints) != 3 {
		t.Fatalf("endpoints = %d, want 3", len(st.Endpoints))
	}
	byID := map[string]bool{}
	for _, d := range Correlate(st) {
		byID[d.RuleID] = true
	}
	for _, want := range []string{"R2-exposed-git", "R3-s3-looking-host", "R8-nonweb-ports", "R9-api-surface", "R10-graphql"} {
		if !byID[want] {
			t.Fatalf("bridge state must fire %s, got decisions %v", want, Correlate(st))
		}
	}
	// R8 must NOT fire when the port scan never ran (scanned=false
	// leaves Source empty — assumed, not evidence).
	portsUnscanned := `{"target":"example.test","ports":[
		{"host":"example.test","port":3306,"service":"mysql"}],
		"scanned":false,"note":"no scanner"}`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "ports.json"), []byte(portsUnscanned), 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := LoadTargetState(dir)
	if err != nil {
		t.Fatalf("LoadTargetState: %v", err)
	}
	for _, d := range Correlate(st2) {
		if d.RuleID == "R8-nonweb-ports" {
			t.Fatalf("R8 must not fire on an unscanned port row")
		}
	}
}
