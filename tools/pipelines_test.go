package tools

import (
	"strings"
	"testing"
)

// TestPipelinesCoverWebTools (plan/67): EVERY one of the 104 (batch12-16: recon-ng/spiderfoot/gron/meg/knockpy/sublist3r/syft manual, pipelines removed)
// web-pipeline tools in flow.json has exactly one pipeline entry
// in pipelines.json, no extras, and the counts add up. The loader
// fails loudly on any gap — this test is the in-repo proof that
// the shipped pipelines.json covers the whole web pipeline.
func TestPipelinesCoverWebTools(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	web := flow.FlowByClass(FlowWebPipeline)
	if len(web) != 111 {
		t.Fatalf("flow.json web-pipeline count %d, want 111", len(web))
	}
	if len(p.Tools) != 111 {
		t.Fatalf("pipelines tools %d, want 111", len(p.Tools))
	}
	if p.TotalWebPipeline != 111 {
		t.Errorf("total_web_pipeline %d, want 111", p.TotalWebPipeline)
	}
	seen := map[string]bool{}
	for _, pipe := range p.Tools {
		if seen[pipe.Name] {
			t.Errorf("duplicate pipeline entry %q", pipe.Name)
		}
		seen[pipe.Name] = true
		if pipe.Class != FlowWebPipeline {
			t.Errorf("pipeline %q: class %q, want web-pipeline", pipe.Name, pipe.Class)
		}
		if len(pipe.Invocations) == 0 {
			t.Errorf("pipeline %q: no invocation", pipe.Name)
		}
	}
	for _, e := range web {
		if !seen[e.Name] {
			t.Errorf("web-pipeline tool %q has no pipeline entry", e.Name)
		}
	}
}

// TestPipelinesDownstreamMatchesFlow: each pipeline entry's
// downstream is exactly flow.json's downstream for that tool —
// the loader cross-checks this, so a drifted file cannot load.
func TestPipelinesDownstreamMatchesFlow(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	for _, pipe := range p.Tools {
		fe, ok := flow.FlowByName(pipe.Name)
		if !ok {
			t.Errorf("pipeline %q not in flow.json", pipe.Name)
			continue
		}
		if !sameStringSet(pipe.Downstream, fe.Downstream) {
			t.Errorf("pipeline %q downstream %v != flow.json %v", pipe.Name, pipe.Downstream, fe.Downstream)
		}
		if !sameStringSet(pipe.BugClasses, fe.BugClasses) {
			t.Errorf("pipeline %q bug_classes drift from flow.json", pipe.Name)
		}
		if pipe.Parse.Artifact != fe.Outputs {
			t.Errorf("pipeline %q parse artifact %q != flow.json outputs %q", pipe.Name, pipe.Parse.Artifact, fe.Outputs)
		}
	}
}

// TestPipelinesFallbacksResolve: every fallback names a real
// flow.json tool or a shikari:<internal-runner>, and every skip
// carries a reason. No silent continuation on empty input.
func TestPipelinesFallbacksResolve(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	names := map[string]bool{}
	for _, e := range flow.Tools {
		names[e.Name] = true
	}
	fallbacks, skips := 0, 0
	for _, pipe := range p.Tools {
		if strings.TrimSpace(pipe.Empty.Reason) == "" {
			t.Errorf("pipeline %q: empty-output reason is empty", pipe.Name)
		}
		switch pipe.Empty.Action {
		case "fallback":
			fallbacks++
			fb := pipe.Empty.Fallback
			if strings.HasPrefix(fb, "shikari:") {
				continue
			}
			if !names[fb] {
				t.Errorf("pipeline %q: fallback %q not in flow.json", pipe.Name, fb)
			}
		case "skip":
			skips++
			if strings.TrimSpace(pipe.Empty.Fallback) != "" {
				t.Errorf("pipeline %q: skip names a fallback %q", pipe.Name, pipe.Empty.Fallback)
			}
		default:
			t.Errorf("pipeline %q: unknown empty action %q", pipe.Name, pipe.Empty.Action)
		}
	}
	if fallbacks == 0 || skips == 0 {
		t.Errorf("expected both fallback (%d) and skip (%d) empty behaviours", fallbacks, skips)
	}
	t.Logf("empty behaviours: %d fallback, %d skip", fallbacks, skips)
}

// TestPipelinesNonWebExcluded: the 149 non-web tools are recorded
// explicitly as excluded, with a reason each — and no web-pipeline
// tool is in the exclusion list.
func TestPipelinesNonWebExcluded(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	if len(p.NonWebExcluded) != 41 {
		t.Fatalf("non_web_excluded %d, want 41", len(p.NonWebExcluded))
	}
	if p.TotalNonWebExcluded != 41 {
		t.Errorf("total_non_web_excluded %d, want 41", p.TotalNonWebExcluded)
	}
	webNames := map[string]bool{}
	for _, e := range flow.FlowByClass(FlowWebPipeline) {
		webNames[e.Name] = true
	}
	for _, e := range p.NonWebExcluded {
		if webNames[e.Name] {
			t.Errorf("excluded tool %q is web-pipeline — it needs a pipeline entry, not an exclusion", e.Name)
		}
		if strings.TrimSpace(e.Reason) == "" {
			t.Errorf("excluded tool %q has no reason", e.Name)
		}
		if e.Class == FlowWebPipeline {
			t.Errorf("excluded tool %q has class web-pipeline", e.Name)
		}
		if _, ok := p.PipelineFor(e.Name); ok {
			t.Errorf("excluded tool %q also has a pipeline entry", e.Name)
		}
	}
	// Delete-catalog: wireless class empty (aircrack-ng deleted).
	wireless := flow.FlowByClass(FlowWireless)
	if len(wireless) != 0 {
		t.Errorf("wireless class must be empty after delete-catalog: %v", wireless)
	}
}

// TestPipelinesFlagsVerifiedOrMarked: every invocation carries a
// verification string; flags_verified=false invocations say
// "unverified" in it, and verified ones name their proof source:
// a --help capture, or an upstream shape proof naming the exact
// upstream reference (Lane L, binary absent — claiming a --help
// capture there would be false).
func TestPipelinesFlagsVerifiedOrMarked(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	verified, unverified := 0, 0
	for _, pipe := range p.Tools {
		for _, inv := range pipe.Invocations {
			if strings.TrimSpace(inv.Verification) == "" {
				t.Errorf("pipeline %q %s/%s: empty verification string", pipe.Name, inv.Phase, inv.Variant)
			}
			if inv.FlagsVerified {
				verified++
				if !strings.Contains(inv.Verification, "--help") &&
					!strings.Contains(inv.Verification, "upstream shape proof") {
					t.Errorf("pipeline %q %s/%s: verified but verification names no proof source (--help capture or upstream shape proof): %q",
						pipe.Name, inv.Phase, inv.Variant, inv.Verification)
				}
			} else {
				unverified++
				if !strings.Contains(strings.ToLower(inv.Verification), "unverified") {
					t.Errorf("pipeline %q %s/%s: unverified but verification does not say so: %q",
						pipe.Name, inv.Phase, inv.Variant, inv.Verification)
				}
			}
		}
	}
	if verified == 0 || unverified == 0 {
		t.Errorf("expected a mix of verified (%d) and unverified (%d) invocations", verified, unverified)
	}
	t.Logf("invocations: %d verified, %d unverified", verified, unverified)
}

// TestPipelinesResolveInvocation: placeholder substitution works,
// unknown placeholders and missing values fail loudly, and a
// resolved argv never contains a "{" token.
func TestPipelinesResolveInvocation(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	argv, stdin, err := p.DefaultInvocation("subfinder", "discover",
		map[string]string{"{target}": "example.test"})
	if err != nil {
		t.Fatalf("DefaultInvocation subfinder: %v", err)
	}
	if stdin != "" {
		t.Errorf("subfinder stdin %q, want empty", stdin)
	}
	want := []string{"-d", "example.test", "-silent", "-json", "-rl", "5", "-timeout", "15", "-max-time", "3", "-duc"} // batch06
	if len(argv) != len(want) {
		t.Fatalf("subfinder argv %v, want %v", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Errorf("subfinder argv[%d] %q, want %q", i, argv[i], want[i])
		}
	}
	if _, _, err := p.DefaultInvocation("subfinder", "discover", map[string]string{}); err == nil {
		t.Errorf("missing {target} value passed")
	}
	if _, _, err := p.ResolveInvocation("subfinder", "discover", "nope",
		map[string]string{"{target}": "example.test"}); err == nil {
		t.Errorf("unknown variant passed")
	}
	if _, _, err := p.ResolveInvocation("not-a-tool", "discover", "default", nil); err == nil {
		t.Errorf("unknown tool passed")
	}
	// Stdin-carrying invocation resolves its stdin kind too.
	argv, stdin, err = p.DefaultInvocation("httpx", "discover", nil)
	if err != nil {
		t.Fatalf("DefaultInvocation httpx: %v", err)
	}
	if stdin != "hosts" {
		t.Errorf("httpx stdin %q, want hosts", stdin)
	}
	if len(argv) != 13 || argv[0] != "-silent" || argv[1] != "-json" {
		t.Errorf("httpx argv %v, want batch07 pinned [-silent -json -td -title -rl 5 -t 10 -duc -timeout 10 -retries 1]", argv)
	}
}

// TestPipelinesMatchesTemplate: placeholders match any single
// argument; literals must match exactly; length must match.
func TestPipelinesMatchesTemplate(t *testing.T) {
	if !MatchesTemplate([]string{"-d", "{target}", "-silent", "-json"},
		[]string{"-d", "example.test", "-silent", "-json"}) {
		t.Errorf("placeholder template should match")
	}
	if MatchesTemplate([]string{"-d", "{target}", "-silent"},
		[]string{"-d", "example.test", "-silent", "-json"}) {
		t.Errorf("length mismatch should not match")
	}
	if MatchesTemplate([]string{"-d", "{target}", "-silent"},
		[]string{"-d", "example.test", "-json"}) {
		t.Errorf("literal mismatch should not match")
	}
	if MatchesTemplate([]string{"dir", "-u", "{base_url}", "-w", "{wordlist}"},
		[]string{"dir", "-u", "https://example.test", "-w", "/tmp/w.txt"}) {
		// expected match — two placeholders in one template
	} else {
		t.Errorf("multi-placeholder template should match")
	}
}

// TestPipelinesWiredInvocations: the exact argv lists the DAG
// runners and discovery use today must match a pipeline
// invocation each. If a runner's flags change without updating
// pipelines.json, this test — and DefaultDAG at runtime — fails.
func TestPipelinesWiredInvocations(t *testing.T) {
	wired := map[string][][]string{
		"subfinder":   {{"-d", "example.test", "-silent", "-json", "-rl", "5", "-timeout", "15", "-max-time", "3", "-duc"}}, // batch06
		"amass":       {{"enum", "-d", "example.test"}, {"subs", "-d", "example.test", "-names"}},
		"assetfinder": {{"--subs-only", "example.test"}},
		"httpx":       {{"-silent", "-json", "-td", "-title", "-rl", "5", "-t", "10", "-duc", "-timeout", "10", "-retries", "1"}, {"-silent", "-json", "-td", "-rl", "5", "-t", "10", "-duc", "-timeout", "10", "-retries", "1"}},
		"naabu":       {{"-host", "example.test", "-top-ports", "100", "-rate", "5", "-c", "5", "-silent", "-json", "-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s"}},
		"nmap":        {{"--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "20", "--max-rate", "5", "example.test"}}, // hunt-next7: --unprivileged --version-light production runners (discovery/ports.go, core/orchestrate/runners.go) + pipelines.json registry
		"katana":      {{"-u", "https://example.test", "-jsonl", "-silent", "-d", "3", "-jc", "-rl", "5", "-c", "2", "-p", "1", "-duc", "-timeout", "5", "-retry", "0", "-fs", "fqdn", "-or", "-ob", "-mdp", "500"}},
		"gau":         {{"--subs", "--threads", "1", "--timeout", "15", "--retries", "1"}}, // batch09 pins
		"waybackurls": {{}},
		"webanalyze":  {{"-host", "https://example.test", "-silent", "-output", "json", "-search=false", "-worker", "1", "-crawl", "0", "-apps", "/tmp/technologies.json"}},                    // -apps {apps_file} required (lane FLOW-ARGV)
		"ffuf":        {{"-u", "https://example.test/FUZZ", "-w", "-", "-mc", "200,301,302,403", "-s", "-rate", "5", "-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300"}}, // batch09 pins
		"gobuster":    {{"dir", "-u", "https://example.test", "-w", "/tmp/shikari-gobuster-1.txt", "-t", "2", "--delay", "400ms", "-s", "200,301,302,403", "-q", "--no-progress", "-e", "--status-codes-blacklist="}},
	}
	if err := ValidateDefaultWiredInvocations(wired); err != nil {
		t.Fatalf("ValidateDefaultWiredInvocations: %v", err)
	}
	// A drifted flag must fail loudly.
	drifted := map[string][][]string{
		"subfinder": {{"-d", "example.test", "-silent", "-json", "-made-up-flag"}},
	}
	if err := ValidateDefaultWiredInvocations(drifted); err == nil {
		t.Errorf("drifted subfinder invocation passed validation")
	}
	// An unknown tool must fail loudly.
	if err := ValidateDefaultWiredInvocations(map[string][][]string{
		"not-a-tool": {{}},
	}); err == nil {
		t.Errorf("unknown tool passed validation")
	}
}

// TestPipelinesBadDocuments: malformed version / JSON fails loudly.
func TestPipelinesBadDocuments(t *testing.T) {
	if _, err := parsePipelines([]byte(`{bad json`)); err == nil {
		t.Errorf("bad JSON passed")
	}
	if _, err := parsePipelines([]byte(`{"version": 99, "tools": []}`)); err == nil {
		t.Errorf("bad version passed")
	}
}
