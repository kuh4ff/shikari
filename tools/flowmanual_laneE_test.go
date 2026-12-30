package tools

import (
	"strings"
	"testing"
)

// Lane E gate test: every manual flow is classed, named, has a
// next action, and its operator-evidence import path is
// fixture-proven. Distinct counts: 125 manual flows / 98 tools (lane I1 13 + lane K1 3 live-pass flips; gpg left manual set).
func TestManualFlowAuditLaneE(t *testing.T) {
	reg := SeedFlowRegistry()
	a := AuditManualFlows(reg)
	t.Logf("manual total=%d tools=%d byClass=%v byReason=%v superseded named=%d unnamed=%d candidates=%d",
		a.Total, a.Tools, a.ByClass, a.ByReasonHead,
		a.SupersededNamed, a.SupersededUnnamed, a.ConvertibleCandids)
	if a.Total != 37 || a.Tools != 25 {
		t.Fatalf("manual census %d flows / %d tools, want 37/25 (NEXT116 massdns conversion)", a.Total, a.Tools)
	}
	sum := 0
	for class, n := range a.ByClass {
		if strings.HasPrefix(class, "unnamed") {
			t.Fatalf("unnamed manual class %q x%d", class, n)
		}
		sum += n
	}
	if sum != a.Total {
		t.Fatalf("class sum %d != manual total %d", sum, a.Total)
	}
	want := map[string]int{ // delete-catalog census (audit log verified)
		ManualClassTerminal:   10,
		ManualClassGUI:        5,
		ManualClassDiagnostic: 6,
		ManualClassOffline:    11,
		ManualClassSuperseded: 4,
		ManualClassMissingBin: 1,
	}
	for class, n := range want {
		if a.ByClass[class] != n {
			t.Fatalf("class %s=%d want %d (all %v)", class, a.ByClass[class], n, a.ByClass)
		}
	}
	if a.SupersededNamed != 4 || a.SupersededUnnamed != 0 {
		t.Fatalf("superseded alternates named=%d unnamed=%d, want 4/0",
			a.SupersededNamed, a.SupersededUnnamed)
	}
	if a.ConvertibleCandids != 17 {
		t.Fatalf("convertible candidates=%d want 17 (diagnostic6+offline11)", a.ConvertibleCandids)
	}
	if len(a.Flows) != 37 {
		t.Fatalf("manual flow list %d want 37 distinct", len(a.Flows))
	}
	seen := map[string]bool{}
	for _, line := range a.Flows {
		id := strings.SplitN(line, "|", 2)[0]
		if seen[id] {
			t.Fatalf("duplicate manual flow %s", id)
		}
		seen[id] = true
		if !strings.Contains(line, "|") || strings.HasSuffix(line, "|") {
			t.Fatalf("manual flow without next action: %s", line)
		}
	}
}

// Import fixture proof for all 125 manual flows: evidence
// imports as Context, empty is degraded-empty, secret lines are
// hash-only, and ParseFlowOutput still refuses auto-parse.
func TestManualImportFixtureEveryFlowLaneE(t *testing.T) {
	reg := SeedFlowRegistry()
	proven := 0
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.Gate != FlowGateManual {
				// Import entry must refuse non-manual flows.
				res := ImportManualFlowOutput(set.Tool, f, "note\n")
				if res.Status != FlowParseManualGap || len(res.Records) != 0 {
					t.Fatalf("%s non-manual import must gap: %+v", f.ID, res)
				}
				continue
			}
			raw := "operator evidence for " + f.ID + ": staged artifact reviewed\n" +
				"api_key = fixture-manual-secret-999\n"
			res := ImportManualFlowOutput(set.Tool, f, raw)
			if res.Status != FlowParseManualImported || len(res.Records) == 0 {
				t.Fatalf("%s import -> %+v", f.ID, res)
			}
			for _, r := range res.Records {
				if r.Kind != KindContext || r.Source != set.Tool {
					t.Fatalf("%s record kind/source wrong: %+v", f.ID, r)
				}
				if strings.Contains(r.Value, "fixture-manual-secret-999") {
					t.Fatalf("%s secret leaked in import record %+v", f.ID, r)
				}
				if r.Fields["manual_class"] == "" || r.Fields["manual_reason"] != f.ManualReason {
					t.Fatalf("%s record missing class/reason stamp: %+v", f.ID, r)
				}
			}
			empty := ImportManualFlowOutput(set.Tool, f, "  \n")
			if empty.Status != FlowParseDegradedEmpty || len(empty.Records) != 0 {
				t.Fatalf("%s empty import must be degraded-empty: %+v", f.ID, empty)
			}
			auto := ParseFlowOutput(set.Tool, f, raw)
			if auto.Status != FlowParseManualGap || len(auto.Records) != 0 {
				t.Fatalf("%s auto-parse must stay manual-gap: %+v", f.ID, auto)
			}
			proven++
		}
	}
	if proven != 37 {
		t.Fatalf("manual import fixture-proven %d want 37 distinct", proven)
	}
	t.Logf("manual import fixture-proven=%d (distinct class, not auto coverage)", proven)
}
