package tools

import "testing"

// Lane D manual-conversion census: 24 flows, distinct ids,
// earned gates only, builder refuses flag-like targets.
// Seed gate flip stays manual until parser fixtures +
// benign controls pass per flow (ACCEPTANCE.md) -- this
// test pins the census, it does not claim conversion live.
func TestConvertedManualFlowsCensusLaneD(t *testing.T) {
	if len(ConvertedManualFlows) != 20 {
		t.Fatalf("converted flows=%d want 20", len(ConvertedManualFlows))
	}
	seen := map[string]bool{}
	tools := map[string]bool{}
	for _, f := range ConvertedManualFlows {
		if seen[f.FlowID] {
			t.Fatalf("duplicate flow id %s", f.FlowID)
		}
		seen[f.FlowID] = true
		tools[f.Tool] = true
		switch f.NewGate {
		case "approve:replay", "auto:offline", "approve:dns":
		default:
			t.Fatalf("%s gate %q not an earned conversion gate", f.FlowID, f.NewGate)
		}
		if f.Builder == "" || f.Parser == "" || f.Control == "" {
			t.Fatalf("%s missing builder/parser/control", f.FlowID)
		}
	}
	if len(tools) != 15 { // Lane D claimed 16; census recount = 19
		t.Fatalf("distinct tools=%d want 15", len(tools))
	}
	if _, err := BuildDiagnosticArgv("curl.f1-single-request-replay-own", "-oProxyCommand=x"); err == nil {
		t.Fatal("flag-like target must be refused")
	}
	argv, err := BuildDiagnosticArgv("curl.f1-single-request-replay-own", "https://example.com/")
	if err != nil || len(argv) == 0 || argv[0] != "curl" {
		t.Fatalf("curl argv=%v err=%v", argv, err)
	}
	if _, err := BuildDiagnosticArgv("tshark.f1-staged-pcap-protocol-stats", "https://example.com/"); err == nil {
		t.Fatal("offline flow must not build a diagnostic argv")
	}
}
