package tools

import (
	"strings"
	"testing"
)

// Seed consistency after the integration fix: no flow may carry
// a manual.taskCard builder with a non-manual gate, the gate
// split is exact, and registry validation rejects the class.
func TestFlowSeedManualBuilderConsistency(t *testing.T) {
	reg := SeedFlowRegistry()
	if bad := FlowSeedInconsistencies(reg); len(bad) != 0 {
		t.Fatalf("manual.taskCard non-manual-gate flows remain: %v", bad)
	}
	auto, approve, manual, total := 0, 0, 0, 0
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			total++
			switch {
			case f.Gate == FlowGateAuto:
				auto++
			case f.Gate == FlowGateManual:
				manual++
				if f.ManualReason == "" {
					t.Fatalf("manual flow %s has no named reason", f.ID)
				}
			case strings.HasPrefix(f.Gate, "approve:"):
				approve++
			default:
				t.Fatalf("flow %s gate %q invalid", f.ID, f.Gate)
			}
		}
	}
	t.Logf("gate split auto=%d approve=%d manual=%d total=%d", auto, approve, manual, total)
	if auto != 274 || approve != 131 || manual != 38 || total != 443 {
		t.Fatalf("gate split %d/%d/%d total %d, want 274/131/38/443 (delete-catalog: 92 tools, 143 flows)", auto, approve, manual, total)
	}
	// The 18 integration-fixed flows are manual task cards now.
	for _, id := range []string{
		"fping.f2-in-scope-ip-list", "mitmproxy.f2-scripted-replay-of-captured",
		"p0f.f1-passive-os-fingerprint-from",
		"socat.f2-tls-connect-diagnostic-single", "tcpdump.f1-staged-pcap-filter-extract",
		"tcpdump.f2-live-capture-own-interface", "traceroute.f1-path-diagnostic-to-in",
		"tshark.f1-staged-pcap-protocol-stats", "tshark.f2-extract-http-dns-objects",
		"wget.f1-single-file-fetch-diagnostic",
	} {
		_, f := flowByID(t, reg, id)
		if f.Gate != FlowGateManual || f.Phase != "manual" || f.ManualReason == "" {
			t.Fatalf("%s must be manual task card with named reason: %+v", id, f)
		}
		if _, err := BuildFlowArgv(strings.Split(id, ".")[0], f, fullFlowArgvInput()); err == nil {
			t.Fatalf("%s must never build argv", id)
		}
		if res := ParseFlowOutput(strings.Split(id, ".")[0], f, "evidence\n"); res.Status != FlowParseManualGap {
			t.Fatalf("%s parse must be manual-gap, got %+v", id, res)
		}
	}
	// Registry validation rejects the inconsistency class.
	bad := &FlowRegistry{Sets: []ToolFlowSet{{Tool: "wget", Flows: []ToolFlow{{
		ID: "wget.f1-x", Title: "x", Phase: "discover", Gate: FlowGateAuto,
		ArgvBuilder: "manual.taskCard", Parser: "parseManualImport", Consumer: "evidence",
	}}}}}
	if err := ValidateFlowRegistry(bad, nil); err == nil ||
		!strings.Contains(err.Error(), "manual.taskCard builder requires manual gate") {
		t.Fatalf("validation must reject manual builder + auto gate, err=%v", err)
	}
	// Argv coverage after fix: manual gap is exactly the manual
	// gate count, built count unchanged by the seed fix.
	cov := CountFlowArgvCoverage(reg, fullFlowArgvInput())
	t.Logf("argv coverage built=%d verified=%d unverified=%d gaps=%v",
		cov.Built, cov.BuiltVerified, cov.BuiltUnverified, cov.Gaps)
	if cov.Gaps["manual"] != manual {
		t.Fatalf("manual argv gap=%d, want manual gate %d", cov.Gaps["manual"], manual)
	}
	if cov.Built+cov.Gaps["manual"]+cov.Gaps["no-builder"]+cov.Gaps["missing-input"]+cov.Gaps["approve-required"] != cov.Total {
		t.Fatalf("coverage does not sum: %+v", cov)
	}
	// Parser audit after fix: bound = non-manual, gap = manual.
	audit := AuditFlowParsers(reg)
	t.Logf("parser audit bound=%d manualGapNamed=%d unbound=%d byGate=%v",
		audit.ParserBound, audit.ManualGapNamed, audit.UnboundNonManual, audit.ByGateClass)
	if audit.ParserBound != auto+approve || audit.ManualGapNamed != manual || audit.UnboundNonManual != 0 {
		t.Fatalf("parser audit inconsistent: %+v", audit)
	}
}

// Dangerous actual argv denies; legacy rate/parallelism does not
// (the aggregate lease enforces rate, named in journal reason).
func TestDangerousFlowArgvCheck(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "sqlmap.detect-benign")
	approvals := map[string]bool{"payloads": true, "exploit": true}
	if err := DangerousFlowArgvCheck(tool, f,
		[]string{"sqlmap", "-u", "https://lab.example.test/?id=1", "--batch"}, approvals); err != nil {
		t.Fatalf("lawful detection argv must pass: %v", err)
	}
	// Dangerous shapes deny under payloads-only approval
	// (exploit-class flow, no exploit token).
	for _, argv := range [][]string{
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--os-shell"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--dump"},
		{"bash", "-c", "sqlmap"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", ";", "id"},
	} {
		if err := DangerousFlowArgvCheck(tool, f, argv, map[string]bool{"payloads": true}); err == nil {
			t.Fatalf("dangerous argv %v must deny", argv)
		}
	}
	// Dump with exploit approval is a gate decision, not a
	// dangerous-shape denial.
	if err := DangerousFlowArgvCheck(tool, f,
		[]string{"sqlmap", "-u", "https://lab.example.test/?id=1", "--dump"},
		map[string]bool{"payloads": true, "exploit": true}); err != nil {
		t.Fatalf("dump with approve:exploit must pass shape check: %v", err)
	}
	// No payload approval: approve flow denies.
	if err := DangerousFlowArgvCheck(tool, f,
		[]string{"sqlmap", "-u", "https://lab.example.test/?id=1"}, nil); err == nil {
		t.Fatal("approve flow without approval must deny")
	}
	// Manual flow never executes.
	mtool, mf := flowByID(t, reg, "burpsuite.manual-proxy")
	if err := DangerousFlowArgvCheck(mtool, mf, []string{"burpsuite"}, approvals); err == nil {
		t.Fatal("manual flow must deny")
	}
	// Legacy parallelism above budget passes the shape check;
	// rate smoothing is the lease's job.
	htool, hf := flowByID(t, reg, "httpx.live-fingerprint")
	if err := DangerousFlowArgvCheck(htool, hf,
		[]string{"httpx", "-t", "50", "-rl", "5"}, nil); err != nil {
		t.Fatalf("legacy parallelism must not deny at shape check: %v", err)
	}
}
