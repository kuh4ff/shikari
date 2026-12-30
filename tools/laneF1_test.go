package tools

import (
	"strings"
	"testing"
)

// Lane F1 integration pins (E1-E4, 20 Dec 2026).

func TestLaneF1GospiderArgvPin(t *testing.T) {
	// v1.1.6 --help: -s/--site single site, -S/--sites site LIST.
	// Lane E1 -s->-S flip was wrong; pin the correct flag.
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	pipe, ok := p.PipelineFor("gospider")
	if !ok || len(pipe.Invocations) == 0 {
		t.Fatal("gospider pipeline missing")
	}
	argv := pipe.Invocations[0].Argv
	if len(argv) < 2 || argv[0] != "-s" {
		t.Fatalf("gospider argv must start -s {base_url}, got %v", argv)
	}
	for _, tok := range argv {
		if tok == "-S" {
			t.Fatalf("gospider -S is a site-list flag, must not carry a single base_url: %v", argv)
		}
	}
}

func TestLaneF1GateReconcile(t *testing.T) {
	contracts, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	gate := map[string]string{}
	for _, c := range contracts {
		gate[strings.ToLower(c.Name)] = c.ApproveGate
	}
	for _, name := range []string{"qsreplace", "interactsh-client", "webanalyze", "wpprobe", "shortscan"} {
		if gate[name] != "none" {
			t.Errorf("%s contract gate = %q, want none (E1 over-gate fix)", name, gate[name])
		}
	}
	// dirsearch/feroxbuster seed content-brute is approve now.
	for _, rows := range [][]laneASeedRow{laneASeedRows, laneBDSeedRows} {
		for _, r := range rows {
			if (r.tool == "dirsearch" || r.tool == "feroxbuster") && r.gate == "auto" {
				t.Errorf("%s.%s seed gate still auto (content brute)", r.tool, r.suffix)
			}
			if r.tool == "sqlmap" && r.parser == "parseCandidateRows" {
				t.Errorf("sqlmap.%s still generic parser, dedicated parseSqlmapLog exists", r.suffix)
			}
			if r.tool == "arjun" && r.parser == "parseJSONLines" {
				t.Errorf("arjun.%s still generic parser, dedicated parseArjunJSON exists", r.suffix)
			}
			if r.tool == "x8" && r.parser != "parseX8Lines" {
				t.Errorf("x8.%s parser = %s, want parseX8Lines", r.suffix, r.parser)
			}
		}
	}
}

func TestLaneF1NoPipelineBuilders(t *testing.T) {
	in := FlowArgvInput{
		Target: "example.com", BaseURL: "https://example.com", Host: "example.com",
		Keyword: "nginx", OutputFile: "out.txt", ScopeHosts: []string{"example.com"},
	}
	for _, tool := range []string{"censys", "shodan", "cewl", "exploitdb", "openssl"} {
		// NEXT39 fixture sach: Phase khaali tha, NEXT38 shape parity
		// par ye test pehle se toota tha (phase-invalid).
		f := ToolFlow{ID: tool + ".f1", Title: "t", Phase: "discover", Gate: "auto", ArgvBuilder: "recon.osintApi", Parser: "parseHostLines", Consumer: "asset-store"}
		res, err := BuildFlowArgv(tool, f, in)
		if err != nil {
			t.Errorf("%s argv build: %v", tool, err)
			continue
		}
		if len(res.Argv) == 0 || !strings.HasPrefix(res.Source, "laneF1-no-pipeline:") {
			t.Errorf("%s argv/source = %v %q", tool, res.Argv, res.Source)
		}
		for _, tok := range res.Argv {
			if tok == "--format" {
				t.Errorf("%s argv carries --format (censys help has no such flag): %v", tool, res.Argv)
			}
		}
	}
}

func TestLaneF1Parsers(t *testing.T) {
	// NEXT39 fixture sach: approve contract (bounded + control)
	// parser parity par bhi hai.
	f := ToolFlow{ID: "x8.f1", Title: "t", Phase: "hunt", Gate: "approve:payloads", Parser: "parseX8Lines", Consumer: "candidate:hidden-param", Budget: FlowBudget{MaxRequests: 100}, Evidence: FlowEvidence{Control: "benign-control"}}
	res := ParseFlowOutput("x8", f, "param: debug 200 -> 500\nGET https://example.com/ summary\n")
	if len(res.Records) != 1 || res.Records[0].Value != "debug" {
		t.Fatalf("x8 standart parse = %+v", res)
	}
	s3 := ToolFlow{ID: "s3scanner.f1", Gate: "auto", Parser: "parseCandidateRows", Consumer: "candidate:exposed-storage"}
	res = ParseFlowOutput("s3scanner", s3, "{\"level\":\"info\",\"msg\":\"checking bucket\"}\n{\"bucket\":\"example-backup\",\"public\":\"true\"}\n")
	if len(res.Records) != 1 || res.Records[0].Value != "example-backup" {
		t.Fatalf("s3scanner log-vs-result parse = %+v", res)
	}
}

func TestLaneF1AnewUnewNoCycle(t *testing.T) {
	// Lane N4: anew deleted, unew canonical dedup auto flow.
	found := false
	for _, r := range laneBDSeedRows {
		if r.tool == "anew" {
			t.Fatalf("anew seed row still present after lane N4 delete")
		}
		if r.tool == "unew" {
			found = true
			if r.supersededBy != "" {
				t.Fatalf("unew must be canonical (no supersededBy), got %q", r.supersededBy)
			}
		}
	}
	if !found {
		t.Fatal("unew canonical seed row missing")
	}
}

func TestLaneF1DenominatorAndTiers(t *testing.T) {
	if WebPipelineTools+NonWebByDesignTools != CatalogToolsTotal {
		t.Fatal("denominator split must sum to catalog total")
	}
	h := DenominatorHeadline(31)
	if !strings.Contains(h, "31/111") || !strings.Contains(h, "41 non-web") {
		t.Fatalf("headline = %q", h)
	}
	if len(WSLTierPack(1)) != 16 || len(WSLTierPack(2)) != 7 {
		t.Fatalf("tier packs = %d/%d, want 16/7 (delete-catalog: 10 tier-2 tools deleted)", len(WSLTierPack(1)), len(WSLTierPack(2)))
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, pack := range []string{"tier1", "tier2"} {
		plan, err := PlanWSLPack(cat, pack)
		if err != nil {
			t.Fatalf("PlanWSLPack(%s): %v", pack, err)
		}
		for _, tool := range plan {
			if tool.Name == "metasploit" {
				t.Fatalf("%s pack must never contain manual/superseded %s", pack, tool.Name)
			}
		}
	}
	// mitmproxy is the only E4 WIN-FIX flip (verify-gate passed).
	for i := range cat.Tools {
		if cat.Tools[i].Name == "mitmproxy" {
			if cat.Tools[i].Method != "pip" || !cat.Tools[i].SupportsOS("windows", "amd64") {
				t.Fatalf("mitmproxy catalog = %+v", cat.Tools[i])
			}
		}
	}
}
