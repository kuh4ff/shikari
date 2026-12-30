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
	// ALLRUN Lane A (25 Dec): 38 former no-builder flows build
	// 33 distinct argv (verified +3: john/gf/unfurl-keys) and 5
	// named missing-input gaps; no-builder 38 -> 0.
	// ALLRUN successor (25 Dec): Lane L upstream-shape flips +
	// Lane2 gosec/grype/schemathesis verified flips move built
	// flows unverified -> verified (304/92 -> 390/6); built and
	// gaps unchanged. Pin is measured truth, not a target.
	// Next-lease (25 Dec): jwt_tool f1 built-unverified ->
	// secret-input gap, f2 unverified -> verified (390/6 ->
	// 391/4, nikto 4 named); built 396 -> 395 pipeline 330.
	// Hunt-next7 merge (26 Dec): interactsh-client 3 flows
	// bina operator OAST missing-input named (target OAST
	// stamp band) — built 395->392, core 65->62, verified
	// 391->388, missing-input 8->11.
	// NEXT39 (27 Dec): openssl.f3 offline-jhooth band --
	// CSR offline label par live s_client argv build hota
	// tha, ab named no-builder gap hai. Built 392->391,
	// pipeline 330->329, verified 388->387, no-builder
	// 0->1. Lease-uncovered 45 waisa hi (offline-built
	// lease me tha hi nahi).
	if cov.Total != 443 || cov.Built != 392 || cov.BuiltCore != 62 ||
		cov.BuiltPipeline != 330 || cov.BuiltVerified != 387 ||
		cov.BuiltUnverified != 5 {
		t.Fatalf("argv coverage drift: %+v gaps=%v", cov, cov.Gaps)
	}
	if cov.Gaps["manual"] != 37 || cov.Gaps["no-builder"] != 1 ||
		cov.Gaps["missing-input"] != 11 || cov.Gaps["approve-required"] != 1 ||
		cov.Gaps["secret-input"] != 1 {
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
	// Next-lease: 33 -> 31 (jwt f1 secret-input gap, jwt f2
	// exact validate-phase invocation; xn/titus f1 variant-
	// token fallback builds still count as fallback).
	if fallbackBuilt != 31 {
		t.Fatalf("phase-fallback built=%d want 31 distinct", fallbackBuilt)
	}

	// ALLRUN Lane A: the former ambiguous variant sets now build
	// a named argv (unfurl json/keys, jsluice patterns/query, gf
	// custom pattern) or a named missing-input gap (gf class not
	// supplied) -- never a guessed variant, never no-builder.
	for _, id := range []string{
		"gf.f2-custom-pattern-target-specific",
		"unfurl.f1-extract-domains-paths-keys", "unfurl.f2-param-key-frequency-inventory",
		"jsluice.f3-custom-patterns", "jsluice.f4-query-mode",
	} {
		tool, f := flowByID(t, reg, id)
		if _, err := BuildFlowArgv(tool, f, fullFlowArgvInput()); err != nil {
			t.Fatalf("%s must build via allrun-laneA, got %v", id, err)
		}
	}
	{
		tool, f := flowByID(t, reg, "gf.f1-pattern-class-routing-over")
		_, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		g, ok := err.(*FlowArgvGap)
		if !ok || g.Kind != "missing-input" || !strings.Contains(g.Detail, "pattern class") {
			t.Fatalf("gf f1 without class must gap missing-input naming the class, got %v", err)
		}
	}
	// Variant-token match picks the named variant only.
	tool, f := flowByID(t, reg, "jsluice.f2-secrets-mode")
	res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil || !strings.Contains(strings.Join(res.Argv, " "), "secrets") {
		t.Fatalf("jsluice secrets variant must build secrets argv: %v %+v", err, res)
	}
}
