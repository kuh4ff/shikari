package tools

import (
	"strings"
	"testing"
)

// TestFlowJSONCoversCatalog (plan/64): every one of the 253 catalog
// tools has exactly one logic-map entry, every entry's class is one
// of the five honest classes, every downstream reference names a
// real catalog tool or a shikari:<step> internal, and the class
// counts add up to the total. The generator enforces this too —
// this test is the in-repo proof that the shipped flow.json does.
func TestFlowJSONCoversCatalog(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatalf("DefaultCatalog: %v", err)
	}
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	if flow.Total != len(cat.Tools) {
		t.Fatalf("flow total %d != catalog %d", flow.Total, len(cat.Tools))
	}
	if len(flow.Tools) != len(cat.Tools) {
		t.Fatalf("flow entries %d != catalog %d", len(flow.Tools), len(cat.Tools))
	}
	names := map[string]bool{}
	for _, tool := range cat.Tools {
		names[tool.Name] = true
	}
	seen := map[string]bool{}
	sum := 0
	for _, e := range flow.Tools {
		if !names[e.Name] {
			t.Errorf("flow entry %q not in catalog", e.Name)
		}
		if seen[e.Name] {
			t.Errorf("duplicate flow entry %q", e.Name)
		}
		seen[e.Name] = true
		if !ValidFlowClasses[e.Class] {
			t.Errorf("tool %q: invalid class %q", e.Name, e.Class)
		}
		if strings.TrimSpace(e.Inputs) == "" || strings.TrimSpace(e.Outputs) == "" {
			t.Errorf("tool %q: empty inputs/outputs", e.Name)
		}
		if strings.TrimSpace(e.Purpose) == "" {
			t.Errorf("tool %q: empty purpose", e.Name)
		}
		// batch12-16: manual never-auto tools are honest sinks --
		// empty bug_classes/downstream is the truth (no fake edge
		// into netexec/hashcat/report). Feeding tools must name both.
		if len(e.BugClasses) == 0 || len(e.Downstream) == 0 {
			c, ok, err := ContractByName(e.Name)
			if err != nil || !ok || c.FeedsHunt || c.Trigger != "never-auto" {
				t.Errorf("tool %q: empty bug_classes/downstream but contract feeds=%v trigger=%q", e.Name, c.FeedsHunt, c.Trigger)
			}
		}
		for _, d := range e.Downstream {
			if strings.HasPrefix(d, "shikari:") {
				continue
			}
			if !names[d] {
				t.Errorf("tool %q: downstream %q not in catalog", e.Name, d)
			}
		}
	}
	for _, tool := range cat.Tools {
		if !seen[tool.Name] {
			t.Errorf("catalog tool %q has no flow entry", tool.Name)
		}
	}
	for _, n := range flow.ByClass {
		sum += n
	}
	if sum != flow.Total {
		t.Errorf("by_class sums to %d, total %d", sum, flow.Total)
	}
	// Delete-catalog wave: the only wireless tool (aircrack-ng)
	// was deleted, wireless class is honestly empty now.
	if got := flow.ByClass[FlowWireless]; got != 0 {
		t.Errorf("wireless count %d, want 0 (aircrack-ng deleted)", got)
	}
	if got := len(flow.FlowByClass(FlowWebPipeline)); got >= flow.Total {
		t.Errorf("web-pipeline %d == total %d: the honest split is lost", got, flow.Total)
	}
}
