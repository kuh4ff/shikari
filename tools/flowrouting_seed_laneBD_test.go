package tools

import (
	"strings"
	"testing"
)

// Lane B/D expansion: 363 new rows (346 canonical B/D variants +
// 17 Lane B delta variants for A-owned discovery tools) over 185
// distinct tools. Registry total: 253 distinct tools / 594
// distinct flows (593 design variants + pre-existing
// gitleaks.stdin-bundle core variant).
func TestLaneBDSeedExpansionCounts(t *testing.T) {
	if len(laneBDSeedRows) != 219 {
		t.Fatalf("lane B/D seed rows = %d, want 219", len(laneBDSeedRows))
	}
	if names := LaneBDSeedToolNames(); len(names) != 85 {
		t.Fatalf("LaneBDSeedToolNames = %d distinct, want 85", len(names))
	}
	reg := SeedFlowRegistry()
	seededTools, seededFlows, total := FlowCoverage(reg, 152)
	if seededTools != 152 || seededFlows != 443 || total != 152 {
		t.Fatalf("coverage = %d tools %d flows of %d, want 152/443/152", seededTools, seededFlows, total)
	}
	if err := ValidateFlowRegistry(reg, seedCatalogNames(t)); err != nil {
		t.Fatalf("expanded seed invalid against catalog: %v", err)
	}
	// Every catalog tool seeded exactly once, at least one flow,
	// flow ids globally unique.
	catalog := seedCatalogNames(t)
	seenTools := map[string]bool{}
	ids := map[string]bool{}
	for _, set := range reg.Sets {
		if seenTools[set.Tool] {
			t.Fatalf("duplicate tool set %q", set.Tool)
		}
		seenTools[set.Tool] = true
		if len(set.Flows) == 0 {
			t.Fatalf("tool %q declares zero flows", set.Tool)
		}
		for _, f := range set.Flows {
			if ids[f.ID] {
				t.Fatalf("duplicate flow id %q", f.ID)
			}
			ids[f.ID] = true
		}
	}
	for name := range catalog {
		if !seenTools[name] {
			t.Fatalf("catalog tool %q not seeded", name)
		}
	}
	// Delta variants keep fb<n> provenance and do not collide
	// with the A-side f<n> flows of the same tool.
	for _, id := range []string{
		"arjun.fb1-ranked-get-flow", "x8.fb1-target-derived-wordlist-flow",
		"wfuzz.fb1-param-value-fuzz-flow", "jsleak.fb1-pattern-pinned-flow",
		"sourcemapper.fb1-map-recovery-flow",
	} {
		if !ids[id] {
			t.Fatalf("delta flow %q missing", id)
		}
	}
}

func TestLaneBDSeedGateDiscipline(t *testing.T) {
	reg := SeedFlowRegistry()
	byID := map[string]ToolFlow{}
	byTool := map[string][]ToolFlow{}
	var auto, approve, manual int
	for _, set := range reg.Sets {
		byTool[set.Tool] = set.Flows
		for _, f := range set.Flows {
			byID[f.ID] = f
			switch {
			case f.Gate == FlowGateAuto:
				auto++
			case strings.HasPrefix(f.Gate, "approve:"):
				approve++
				if f.Budget.MaxRequests <= 0 && !f.Budget.Offline {
					t.Fatalf("approve flow %s unbounded", f.ID)
				}
				if f.Evidence.Control == "" {
					t.Fatalf("approve flow %s has no control", f.ID)
				}
			case f.Gate == FlowGateManual:
				manual++
				head := strings.SplitN(f.ManualReason, ":", 2)[0]
				if !ManualReasonEnum[head] {
					t.Fatalf("manual flow %s reason %q not in enum", f.ID, f.ManualReason)
				}
				if f.Phase != "manual" {
					t.Fatalf("manual flow %s phase = %q, want manual", f.ID, f.Phase)
				}
			default:
				t.Fatalf("flow %s gate %q invalid", f.ID, f.Gate)
			}
			if f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none" && f.Evidence.Record == "raw" {
				t.Fatalf("secret flow %s records raw", f.ID)
			}
		}
	}
	if auto+approve+manual != 443 {
		t.Fatalf("gate split %d/%d/%d does not sum to 443", auto, approve, manual)
	}
	// Lane N4 Metasploit: f1/f2 manual terminal, f3 aux
	// allowlist approve:exploit only (Tier A, one module+host).
	for _, f := range byTool["metasploit"] {
		want := FlowGateManual
		if f.ID == "metasploit.f3-aux-allowlist-check" {
			want = "approve:exploit"
		}
		if f.Gate != want {
			t.Fatalf("metasploit flow %s gate = %q, want %q", f.ID, f.Gate, want)
		}
	}
	// Lane I1 convert34 flips: interactsh-server infra flows
	// stay manual, only f3 staged-log review is auto:offline;
	// curl flows are approve:replay, never auto.
	for _, f := range byTool["interactsh-server"] {
		want := FlowGateManual
		if f.ID == "interactsh-server.f3-callback-store-review" {
			want = "auto"
		}
		if f.Gate != want {
			t.Fatalf("interactsh-server flow %s gate = %q, want %q", f.ID, f.Gate, want)
		}
	}
	for _, f := range byTool["curl"] {
		if f.Gate != "approve:replay" {
			t.Fatalf("curl flow %s gate = %q, want approve:replay (never auto)", f.ID, f.Gate)
		}
	}
	// Lane K1 convert21 flips: httpie f1/f2 live-pass proof,
	// approve:replay only (never auto, curl precedent); f3
	// session-file flow stays manual.
	for _, f := range byTool["httpie"] {
		want := FlowGateManual
		if f.ID == "httpie.f1-json-api-replay" || f.ID == "httpie.f2-auth-variant-diff" {
			want = "approve:replay"
		}
		if f.Gate != want {
			t.Fatalf("httpie flow %s gate = %q, want %q (never auto)", f.ID, f.Gate, want)
		}
	}
	// Superseded tools: single manual routing record each.
	for _, tool := range []string{"uro"} {
		flows := byTool[tool]
		if len(flows) != 1 || flows[0].Gate != FlowGateManual || flows[0].ManualReason != "superseded" {
			t.Fatalf("superseded tool %s flows = %+v, want one manual superseded record", tool, flows)
		}
	}
	// Credential-online and injection families are approve-gated.
	for _, tool := range []string{"hydra"} {
		for _, f := range byTool[tool] {
			if f.Gate != "approve:bruteforce" && f.Gate != FlowGateManual {
				t.Fatalf("credential tool %s flow %s gate = %q", tool, f.ID, f.Gate)
			}
		}
	}
	for _, tool := range []string{"ghauri", "commix", "nosqli", "bxss", "kxss", "gxss", "airixss", "xsser"} {
		for _, f := range byTool[tool] {
			if !strings.HasPrefix(f.Gate, "approve:") {
				t.Fatalf("injection/xss tool %s flow %s gate = %q, want approve:*", tool, f.ID, f.Gate)
			}
		}
	}
	// Named cases.
	for id, gate := range map[string]string{
		"nuclei.f4-oast-shard":                       "approve:payloads",
		"dalfox.f3-stored-flow":                      "approve:exploit",
		"sqlmap.f6-deep-level-flow":                  "approve:exploit",
		"hashcat.f2-mask-attack":                     "approve:offline-crack",
		"hydra.f2-single-own-test-account":           "approve:bruteforce",
		"s3scanner.f2-check-write-no-flow":           "approve:cloud-write",
		"secretz.f2-not-applicable-flow":             FlowGateManual,
		"whatweb.f2-aggressive-flow":                 "approve:payloads",
		"interactsh-client.f3-http-callback-variant": FlowGateAuto,
		"whois.f1-org-registrar-lookup":              FlowGateAuto,
		"sslscan.f1-cipher-protocol-flow":            FlowGateAuto,
	} {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("expected flow %q missing", id)
		}
		if f.Gate != gate {
			t.Fatalf("flow %q gate = %q, want %q", id, f.Gate, gate)
		}
	}
	if byID["secretz.f2-not-applicable-flow"].ManualReason != "missing-binary" {
		t.Fatal("secretz not-applicable flow must carry missing-binary reason")
	}
	// Selection: every flow explained, manual never selected,
	// key/auth flows block named without key/session.
	decisions := SelectFlows(reg, FlowSignals{"scope.root": 1, "host.live": 1}, SelectOptions{})
	if len(decisions) != 443 {
		t.Fatalf("decisions = %d, want 443 explained", len(decisions))
	}
	decByID := map[string]FlowDecision{}
	for _, d := range decisions {
		decByID[d.Flow.ID] = d
		if d.Reason == "" {
			t.Fatalf("flow %s unexplained", d.Flow.ID)
		}
		if d.Flow.Gate == FlowGateManual && d.Selected {
			t.Fatalf("manual flow %s selected", d.Flow.ID)
		}
		if d.Flow.Preconditions.Auth != "" && d.Flow.Preconditions.Auth != "none" && d.Selected {
			t.Fatalf("auth flow %s selected without session signal", d.Flow.ID)
		}
	}
	if d := decByID["shodan.f1-hostname-cert-search-org"]; d.Selected || d.Reason != "blocked:key-missing:shodan" {
		t.Fatalf("shodan without key must block named: %+v", d)
	}
	if d := decByID["whois.f1-org-registrar-lookup"]; !d.Selected {
		t.Fatalf("whois lookup should select on scope.root: %s", d.Reason)
	}
	if d := decByID["hydra.f2-single-own-test-account"]; d.Selected || !strings.Contains(d.Reason, "signal-absent") && !strings.Contains(d.Reason, "approve-required") {
		t.Fatalf("hydra must not select without service signal + approval: %+v", d)
	}
}
