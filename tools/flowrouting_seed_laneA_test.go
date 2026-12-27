package tools

import (
	"strings"
	"testing"
)

// Lane A owner set per synthesis single-owner rule: 71 distinct
// tools. B-owned (shortscan, whatweb, webanalyze, wafme0w, lbd)
// and D-owned (anew, censys, dnsmap, fierce, fping, httprobe,
// knockpy, massdns, shodan, sublist3r, uncover, unew,
// unicornscan, uro, zmap) must NOT appear as Lane A seed rows.
var laneAOwnerTools = []string{
	"SubOver", "alterx", "amass", "arjun", "asnmap", "assetfinder",
	"cariddi", "cdncheck", "cdnstrip", "cewl", "chaos",
	"dig", "dirsearch",
	"dnsrecon", "dnsx", "favirecon", "feroxbuster", "ffuf",
	"findomain", "gau", "getJS", "gf", "github-subdomains",
	"gitlab-subdomains", "gobuster", "gospider", "gotator",
	"hakip2host", "hakrawler", "hakrevdns", "httpx", "jsleak",
	"jsluice", "jsubfinder", "katana", "kiterunner",
	"mapcidr", "naabu", "nextr4y", "nmap",
	"page-fetch", "puredns", "qsreplace",
	"sdlookup", "shuffledns", "sigsubs",
	"sourcemapper", "subEX", "subfinder", "subjack", "subjs",
	"subzy", "tlsx", "unfurl", "urlfinder",
	"waybackurls", "wfuzz", "x8",
}

func TestLaneASeedExpansionCounts(t *testing.T) {
	if len(laneAOwnerTools) != 58 {
		t.Fatalf("expected owner list = %d, want 58", len(laneAOwnerTools))
	}
	names := LaneASeedToolNames()
	if len(names) != 58 {
		t.Fatalf("LaneASeedToolNames = %d distinct, want 58: %v", len(names), names)
	}
	want := map[string]bool{}
	for _, n := range laneAOwnerTools {
		want[n] = true
	}
	for _, n := range names {
		if !want[n] {
			t.Fatalf("Lane A seed tool %q not in owner set", n)
		}
	}
	for _, notOwned := range []string{
		"shortscan", "whatweb", "webanalyze", "wafme0w", "lbd",
		"censys", "fping", "massdns", "shodan", "uncover",
		"unew", "unicornscan", "uro", "zmap",
	} {
		for _, n := range names {
			if n == notOwned {
				t.Fatalf("tool %q is B/D-owned, must not be Lane A seed", n)
			}
		}
	}
	if len(laneASeedRows) != 160 {
		t.Fatalf("lane A seed rows = %d, want 160 variants (delete-catalog)", len(laneASeedRows))
	}
	reg := SeedFlowRegistry()
	seededTools, seededFlows, total := FlowCoverage(reg, 152)
	// 20 Phase 0-1 tools + 63 new Lane A sets = 83 distinct;
	// 40 Phase 0-1 flows + 191 Lane A + 363 Lane B/D variants = 594 distinct.
	if seededTools != 152 || seededFlows != 443 || total != 152 {
		t.Fatalf("coverage = %d tools %d flows of %d, want 152/443/152", seededTools, seededFlows, total)
	}
	if err := ValidateFlowRegistry(reg, seedCatalogNames(t)); err != nil {
		t.Fatalf("expanded seed invalid against catalog: %v", err)
	}
	// Every Lane A owner tool present in the registry, each with
	// at least 2 flows except the two superseded legacy tools.
	byTool := map[string]int{}
	ids := map[string]bool{}
	for _, set := range reg.Sets {
		byTool[set.Tool] = len(set.Flows)
		for _, f := range set.Flows {
			if ids[f.ID] {
				t.Fatalf("duplicate flow id %q", f.ID)
			}
			ids[f.ID] = true
		}
	}
	for _, n := range laneAOwnerTools {
		c, ok := byTool[n]
		if !ok {
			t.Fatalf("Lane A owner tool %q missing from seed registry", n)
		}
		if n != "dirb" && n != "dirbuster" && c < 2 {
			t.Fatalf("tool %q has %d flows, want >=2 variants", n, c)
		}
	}
}

func TestLaneASeedGateDiscipline(t *testing.T) {
	reg := SeedFlowRegistry()
	var auto, approve, manual int
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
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
			default:
				t.Fatalf("flow %s gate %q invalid", f.ID, f.Gate)
			}
			if f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none" && f.Evidence.Record == "raw" {
				t.Fatalf("secret flow %s records raw", f.ID)
			}
			if f.Title == "" {
				t.Fatalf("flow %s has empty title", f.ID)
			}
		}
	}
	// Distinct gate split over the whole 594-flow seed.
	if auto+approve+manual != 443 {
		t.Fatalf("gate split %d/%d/%d does not sum to 443", auto, approve, manual)
	}
	if manual < 9 {
		t.Fatalf("manual flows = %d, want at least 9 (4 Phase 0-1 + 5 Lane A)", manual)
	}
	// Named never-auto / approve cases from the lane report.
	byID := map[string]ToolFlow{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			byID[f.ID] = f
		}
	}
	for id, gate := range map[string]string{
		"dnsx.f5-brute": "approve:bruteforce",
		"puredns.f2-brute-wordlist-approve-gated": "approve:bruteforce",
		"x8.f5-method-matched-put-patch":          "approve:payloads",
		"dig.f2-axfr-proof-dig-axfr":              "approve:dns",
	} {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("expected flow %q missing", id)
		}
		if f.Gate != gate {
			t.Fatalf("flow %q gate = %q, want %q", id, f.Gate, gate)
		}
	}
	// Key-gated passive flows block named, never read as negative.
	decisions := SelectFlows(reg, FlowSignals{"scope.root": 1}, SelectOptions{})
	decByID := map[string]FlowDecision{}
	for _, d := range decisions {
		decByID[d.Flow.ID] = d
		if d.Reason == "" {
			t.Fatalf("flow %s unexplained", d.Flow.ID)
		}
		if d.Flow.Gate == FlowGateManual && d.Selected {
			t.Fatalf("manual flow %s selected", d.Flow.ID)
		}
	}
	if len(decisions) != 443 {
		t.Fatalf("decisions = %d, want 443 explained", len(decisions))
	}
	chaos := decByID["chaos.f1-program-dataset-lookup-root"]
	if chaos.Selected || chaos.Reason != "blocked:key-missing:pdcp" {
		t.Fatalf("chaos without key must block named: %+v", chaos)
	}
	if !decByID["assetfinder.f1-always-on-union-root"].Selected {
		t.Fatalf("assetfinder union should select on scope.root: %s", decByID["assetfinder.f1-always-on-union-root"].Reason)
	}
	// Auth flows block without a session (sessions are 0).
	for id, d := range decByID {
		if d.Flow.Preconditions.Auth != "" && d.Flow.Preconditions.Auth != "none" && d.Selected {
			t.Fatalf("auth flow %s selected without session signal", id)
		}
	}
}

func TestHunterArchetypeSeedFull122(t *testing.T) {
	if err := ValidateHunterArchetypeSeeds(); err != nil {
		t.Fatalf("hunter seeds invalid: %v", err)
	}
	if len(HunterArchetypeSeeds) != 122 {
		t.Fatalf("hunters seeded = %d distinct, want 122", len(HunterArchetypeSeeds))
	}
	assignments := 0
	byFamily := map[string]int{}
	byArchetype := map[string]int{}
	for hunter, codes := range HunterArchetypeSeeds {
		assignments += len(codes)
		switch {
		case strings.HasPrefix(hunter, "BC"):
			byFamily["BC"]++
		case strings.HasPrefix(hunter, "PSW"):
			byFamily["PSW"]++
		case strings.HasPrefix(hunter, "H"):
			byFamily["H"]++
		default:
			t.Fatalf("hunter id %q unknown family", hunter)
		}
		for _, c := range codes {
			byArchetype[c]++
		}
	}
	if byFamily["H"] != 61 || byFamily["BC"] != 46 || byFamily["PSW"] != 15 {
		t.Fatalf("family split = %v, want H61/BC46/PSW15", byFamily)
	}
	// Appendix A recount: 122 primary + 13 combo secondary = 135.
	if assignments != 135 {
		t.Fatalf("archetype assignments = %d, want 135", assignments)
	}
	if len(byArchetype) != 12 {
		t.Fatalf("archetypes used = %d, want all 12", len(byArchetype))
	}
	// Appendix-canonical rows where the old 16-seed differed.
	for hunter, want := range map[string][]string{
		"H01": {"F-XAB", "F-WRITE"}, "H02": {"F-ANON", "F-AUTH-A"},
		"H32": {"F-PROTO"}, "BC04": {"F-PARAM", "F-DOM"},
		"PSW10": {"F-PARAM", "F-BLIND"}, "H60": {"F-INV"},
		"BC46": {"F-FILE"}, "PSW15": {"F-AUTH-A"}, "H61": {"F-ANON", "F-XAB"},
	} {
		got := HunterArchetypeSeeds[hunter]
		if len(got) != len(want) {
			t.Fatalf("hunter %s archetypes = %v, want %v", hunter, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("hunter %s archetypes = %v, want %v", hunter, got, want)
			}
		}
	}
}

func TestFlowRegistryValidationRejectsNewDrift(t *testing.T) {
	base := func() *FlowRegistry {
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "nuclei", Platform: "either", Flows: []ToolFlow{
			{ID: "nuclei.a", Title: "a", Phase: "hunt", Gate: "auto", ArgvBuilder: "nuclei.shard", Parser: "parseNucleiJSONL", Consumer: "evidence"},
		}}}}
	}
	cases := map[string]func(*FlowRegistry){
		"empty title":       func(r *FlowRegistry) { r.Sets[0].Flows[0].Title = "" },
		"bad auth":          func(r *FlowRegistry) { r.Sets[0].Flows[0].Preconditions.Auth = "anyone" },
		"negative budget":   func(r *FlowRegistry) { r.Sets[0].Flows[0].Budget.MaxRequests = -1 },
		"negative timeout":  func(r *FlowRegistry) { r.Sets[0].Flows[0].Budget.TimeoutS = -5 },
		"bad consumer kind": func(r *FlowRegistry) { r.Sets[0].Flows[0].Consumer = "somewhere" },
		"candidate no kind": func(r *FlowRegistry) { r.Sets[0].Flows[0].Consumer = "candidate:" },
		"hunter no id":      func(r *FlowRegistry) { r.Sets[0].Flows[0].Consumer = "hunter:" },
		"manual reason on auto": func(r *FlowRegistry) {
			r.Sets[0].Flows[0].ManualReason = "superseded"
		},
		"self superseded": func(r *FlowRegistry) { r.Sets[0].Flows[0].SupersededBy = "nuclei.a" },
		"approve class charset": func(r *FlowRegistry) {
			f := &r.Sets[0].Flows[0]
			f.Gate = "approve:Pay loads!"
			f.Budget.MaxRequests = 10
			f.Evidence.Control = "c"
		},
	}
	for name, mutate := range cases {
		reg := base()
		mutate(reg)
		if err := ValidateFlowRegistry(reg, map[string]bool{"nuclei": true}); err == nil {
			t.Fatalf("case %q accepted", name)
		}
	}
	// missing-binary is a closed-enum manual reason now.
	reg := base()
	reg.Sets[0].Flows[0].Gate = FlowGateManual
	reg.Sets[0].Flows[0].ManualReason = "missing-binary"
	reg.Sets[0].Flows[0].Consumer = "none:missing-binary"
	if err := ValidateFlowRegistry(reg, map[string]bool{"nuclei": true}); err != nil {
		t.Fatalf("missing-binary manual flow rejected: %v", err)
	}
}
