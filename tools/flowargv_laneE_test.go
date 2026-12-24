package tools

import (
	"strings"
	"testing"
)

// Lane E argv gate test: phase-fallback builds only unambiguous
// pipeline templates. Distinct counts under full synthetic
// input + all approvals: built 319 (core 64 + pipeline 255;
// verified 261, unverified 58), gaps manual 141 / no-builder
// 133 / missing-input 1. Sum = 594, every gap named. Lane F1:
// +15 built from the six no-pipeline builders (censys/shodan/
// cvemap/cewl/exploitdb/openssl seed flows). Lane I1: 13
// convert34 live-pass flips build via laneE2.converted
// (+11 built/verified; jq x2 missing-input, query-id not in
// allowlist under synthetic input), manual 128. Lane K1:
// +2 convert21 flips (httpie) build via laneE2.converted;
// gpg.f2 named missing-input (recipient fingerprint not in
// synthetic input), manual 125.
func TestFlowArgvPhaseFallbackLaneE(t *testing.T) {
	reg := SeedFlowRegistry()
	cov := CountFlowArgvCoverage(reg, fullFlowArgvInput())
	t.Logf("argv total=%d built=%d core=%d pipeline=%d verified=%d unverified=%d gaps=%v",
		cov.Total, cov.Built, cov.BuiltCore, cov.BuiltPipeline,
		cov.BuiltVerified, cov.BuiltUnverified, cov.Gaps)
	// Multiflow lane: nmap.scripted-service builds via the
	// allowlisted script set (+1 built/core/verified,
	// missing-input 4 -> 3).
	// Combine: delete-catalog total 443/built 346, gaps lane
	// +17 verified builders (dig/whois/dnsrecon/exiftool/
	// hashid/apktool, VM --help 22 Dec 2026, sab keep-tools).
	// Next6 (23 Dec): wfuzz/testssl/whatweb/sslscan --help flips
	// move 14 built flows unverified -> verified (284/79 ->
	// 298/65); built/gaps unchanged. Observed on laptop suite
	// next7 24 Dec 00:09 IST, pin updated to that truth.
	// Lane FLOW-ARGV (24-25 Dec): graphql-cop -o (2 flows) +
	// unew positional (1 flow) lab-verified flips move 3 built
	// flows unverified -> verified (298/65 -> 301/62); webanalyze
	// -apps {apps_file} builds under full synthetic input.
	if cov.Total != 443 || cov.Built != 363 || cov.BuiltCore != 65 ||
		cov.BuiltPipeline != 298 || cov.BuiltVerified != 301 ||
		cov.BuiltUnverified != 62 {
		t.Fatalf("argv coverage drift: %+v gaps=%v", cov, cov.Gaps)
	}
	if cov.Gaps["manual"] != 38 || cov.Gaps["no-builder"] != 38 ||
		cov.Gaps["missing-input"] != 3 || cov.Gaps["approve-required"] != 1 {
		t.Fatalf("argv gaps drift: %v (no-builder flows %v)",
			cov.Gaps, cov.GapFlows["no-builder"])
	}
	sum := cov.Built
	for _, n := range cov.Gaps {
		sum += n
	}
	if sum != 443 {
		t.Fatalf("built+gaps=%d want 443", sum)
	}

	// Fallback builds are labelled and argv-valid.
	fallbackBuilt := 0
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			res, err := BuildFlowArgv(set.Tool, f, fullFlowArgvInput())
			if err != nil {
				continue
			}
			if strings.Contains(res.Source, "phase-fallback") {
				fallbackBuilt++
				if err := ValidateFlowArgv(set.Tool, f, res.Argv, res.Budget,
					fullFlowArgvInput().Approvals, fullFlowArgvInput().ScopeHosts); err != nil {
					t.Fatalf("%s fallback argv invalid: %v (%v)", f.ID, err, res.Argv)
				}
			}
		}
	}
	if fallbackBuilt != 33 {
		t.Fatalf("phase-fallback built=%d want 33 distinct", fallbackBuilt)
	}

	// Ambiguous variant sets stay named gaps, never a guessed pick.
	for _, id := range []string{
		"gf.f1-pattern-class-routing-over", "gf.f2-custom-pattern-target-specific",
		"unfurl.f1-extract-domains-paths-keys", "unfurl.f2-param-key-frequency-inventory",
		"jsluice.f3-custom-patterns", "jsluice.f4-query-mode",
	} {
		tool, f := flowByID(t, reg, id)
		_, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		g, ok := err.(*FlowArgvGap)
		if !ok || g.Kind != "no-builder" || !strings.Contains(g.Detail, "ambiguous") {
			t.Fatalf("%s must stay ambiguous no-builder gap, got %v", id, err)
		}
	}
	// Variant-token match picks the named variant only.
	tool, f := flowByID(t, reg, "jsluice.f2-secrets-mode")
	res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil || !strings.Contains(strings.Join(res.Argv, " "), "secrets") {
		t.Fatalf("jsluice secrets variant must build secrets argv: %v %+v", err, res)
	}
}
