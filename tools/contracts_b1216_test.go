package tools

import (
	"strings"
	"testing"
)

// Batch12-16 manual/external truth: label lies, approve gates,
// secret redaction, auto-run removal, OSINT consent, notify exfil.
func TestB1216ManualTruth(t *testing.T) {
	manual := []string{"socat", "ncat"} // delete-catalog: baaki manual naam catalog se hi gaye
	for _, name := range manual {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract ok=%v err=%v", name, ok, err)
		}
		if c.FeedsHunt || c.Trigger != "never-auto" || c.ManualJust == "" {
			t.Errorf("%s feeds=%v trigger=%q just=%q want manual never-auto", name, c.FeedsHunt, c.Trigger, c.ManualJust)
		}
		if !strings.Contains(c.ManualNote, "manual never-auto") {
			t.Errorf("%s manual note missing batch12-16 truth: %q", name, c.ManualNote)
		}
		if c.ApproveGate == "none" || c.ApproveGate == "" {
			t.Errorf("%s approve gate %q want gated", name, c.ApproveGate)
		}
		if c.Label() == "CONNECTED" {
			t.Errorf("%s label CONNECTED lie", name)
		}
	}
	gates := map[string]string{
		"socat": "network", "ncat": "network",
		"hashcat": "crack", "john": "crack", "pdtm": "install", "adb": "device",
		"bandit": "none", "trivy": "none", "syft": "none", "hydra": "brute",
	}
	for name, want := range gates {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract ok=%v err=%v", name, ok, err)
		}
		if c.ApproveGate != want {
			t.Errorf("%s gate=%q want %q", name, c.ApproveGate, want)
		}
	}
	// Crack lane feeds approve-gated with redacted parser.
	for _, name := range []string{"john", "hashcat"} {
		c, ok, err := ContractByName(name)
		if err != nil || !ok || !c.FeedsHunt || c.ParserKind != "crack-found-lines" || c.Trigger != "signal" {
			t.Errorf("%s crack contract feeds=%v kind=%q trigger=%q err=%v", name, c.FeedsHunt, c.ParserKind, c.Trigger, err)
		}
		recs := ParseToolOutput(c, "PASSWORD FOUND!!!!: pw == hunter2secret\nnot found: pw == nope\n")
		if len(recs) != 1 {
			t.Fatalf("%s crack recs=%d want 1", name, len(recs))
		}
		blob := recs[0].Value + recs[0].Fields["proof"] + recs[0].Fields["class"]
		if strings.Contains(blob, "hunter2secret") {
			t.Errorf("%s crack parser leaked plaintext", name)
		}
		if !strings.HasPrefix(recs[0].Value, "cracked:sha256:") {
			t.Errorf("%s crack value %q want hash-only", name, recs[0].Value)
		}
	}
	// Auto-run removal: OSINT frameworks have no pipeline invocation.
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	for _, name := range []string{"syft"} {
		if _, ok := p.PipelineFor(name); ok {
			t.Errorf("%s still has pipeline invocation (auto-run surface)", name)
		}
		if _, ok := p.Excluded(name); !ok {
			t.Errorf("%s missing exclusion record", name)
		}
	}
	// unew canonical dedup argv must not suppress new lines.
	unew, ok := p.PipelineFor("unew")
	if !ok || len(unew.Invocations) == 0 {
		t.Fatalf("unew pipeline missing")
	}
	for _, tok := range unew.Invocations[0].Argv {
		if tok == "-q" {
			t.Errorf("unew argv still has -q suppressing new lines")
		}
	}
	// Catalog safe_note lies gone.
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	for _, name := range []string{"socat", "ncat"} {
		tool := cat.ByName(name)
		if tool == nil {
			t.Fatalf("%s missing catalog", name)
		}
		if strings.HasPrefix(tool.SafeNote, "Read-only reconnaissance") || strings.HasPrefix(tool.SafeNote, "Evidence capture only") || strings.Contains(tool.SafeNote, "sends no traffic itself") {
			t.Errorf("%s safe_note still generic lie: %q", name, tool.SafeNote)
		}
	}
	if !strings.Contains(cat.ByName("hashcat").SafeNote, "staged copy actually cracked") {
		t.Errorf("hashcat cap-bypass note missing")
	}
	// Census still valid.
	all, err := Contracts()
	if err != nil {
		t.Fatalf("Contracts: %v", err)
	}
	cen, err := ValidateContracts(all)
	if err != nil {
		t.Fatalf("ValidateContracts: %v", err)
	}
	if cen.Total != 152 || cen.Unlabelled != 0 {
		t.Errorf("census total=%d unlabelled=%d", cen.Total, cen.Unlabelled)
	}
	t.Logf("census feeds=%d manual=%d just=%v", cen.FeedsHunt, cen.Manual, cen.ByJustification)
}
