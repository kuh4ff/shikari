package main

// Lane C batch-1 unit tests: approval-class separation,
// budget scaling, table-ownership dispatch and generic
// output parsing. All synthetic -- no recon/scan table
// needed, so these run before the other lanes land.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
)

// Each approve class is granted only by its own token;
// payloads needs --payloads + --approve payloads together;
// "all" grants nothing.
func TestMultiflowApprovedGatesSeparation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"none", nil, nil},
		{"portscan only", []string{"--approve", "portscan"}, []string{"approve:portscan"}},
		{"payloads bare token", []string{"--approve", "payloads"}, nil},
		{"payloads flag only", []string{"--payloads"}, nil},
		{"payloads pair", []string{"--payloads", "--approve", "payloads"}, []string{"approve:payloads"}},
		{"bruteforce only", []string{"--approve=bruteforce"}, []string{"approve:bruteforce"}},
		{"exploit only", []string{"--approve", "exploit"}, []string{"approve:exploit"}},
		{"all grants nothing", []string{"--payloads", "--approve", "all"}, nil},
		{"comma list exact", []string{"--payloads", "--approve", "portscan,exploit"},
			[]string{"approve:portscan", "approve:exploit"}},
		{"unknown token ignored", []string{"--approve", "msf-scan"}, nil},
	}
	for _, tc := range cases {
		got := multiflowApprovedGates(tc.args, 0)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: gates=%v, want %v", tc.name, got, tc.want)
		}
		for _, gate := range tc.want {
			if !got[gate] {
				t.Fatalf("%s: missing %s in %v", tc.name, gate, got)
			}
		}
	}
	// Cross-grant check in one breath: payloads pair must
	// not unlock exploit/bruteforce/portscan.
	got := multiflowApprovedGates([]string{"--payloads", "--approve", "payloads"}, 0)
	for _, gate := range []string{"approve:portscan", "approve:bruteforce", "approve:exploit"} {
		if got[gate] {
			t.Fatalf("payloads approval leaked into %s", gate)
		}
	}
}

func TestMultiflowBudgetScalingBounded(t *testing.T) {
	cases := map[int]int{
		0: 200, 12: 200, 13: 210, 32: 400, 52: 600,
		72: 800, 200: 800, 586: 800,
	}
	for jobDriven, want := range cases {
		if got := multiflowBudgetFor(jobDriven); got != want {
			t.Fatalf("budget(%d)=%d, want %d", jobDriven, got, want)
		}
	}
	if got := multiflowLegacyRemaining(12); got != 431 {
		t.Fatalf("legacy(12)=%d, want 431", got)
	}
	if got := multiflowLegacyRemaining(443); got != 0 {
		t.Fatalf("legacy(443)=%d, want 0", got)
	}
	if got := multiflowLegacyRemaining(700); got != 0 {
		t.Fatalf("legacy(700)=%d, want floored 0", got)
	}
}

func TestMultiflowVariantCategoryDispatch(t *testing.T) {
	pilot := []multiflow.Variant{{FlowID: "nmap.fast-top20", Tool: "nmap"}}
	recon := []multiflow.Variant{{FlowID: "httpx.live", Tool: "httpx"}, {FlowID: "nmap.recon-lookalike", Tool: "nmap"}}
	scan := []multiflow.Variant{{FlowID: "nuclei.tech-shard", Tool: "nuclei"}}
	cases := map[string]string{
		"nmap.fast-top20":      "pilot",
		"httpx.live":           "recon",
		"nmap.recon-lookalike": "recon", // table ownership, not tool name
		"nuclei.tech-shard":    "scan",
		"unknown.flow":         "",
	}
	for flow, want := range cases {
		if got := multiflowVariantCategory(flow, pilot, recon, scan); got != want {
			t.Fatalf("category(%s)=%q, want %q", flow, got, want)
		}
	}
	if multiflowJobTimeout(1) != 300 || multiflowJobTimeout(10) != 600 ||
		multiflowJobTimeout(50) != 900 || multiflowJobTimeout(100) != 900 {
		t.Fatalf("timeout scaling broken")
	}
}

func multiflowParseScope() *core.Scope {
	return &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}}
}

func signalKindsOf(sigs []multiflow.Signal) map[string]int {
	out := map[string]int{}
	for _, s := range sigs {
		out[s.Kind]++
	}
	return out
}

func TestMultiflowParseToolOutputFacts(t *testing.T) {
	job := multiflow.Job{FlowID: "katana.standard", Tool: "katana", Target: "example.test"}
	out := []byte(strings.Join([]string{
		"https://example.test/app.js",
		"https://api.example.test/api/users?id=7",
		"https://outside.invalid/evil",
		"www.example.test",
		`{"host":"live.example.test","status_code":200}`,
		`{"template-id":"xss-reflected","matched-at":"https://example.test/?q=1","info":{"severity":"medium"}}`,
		"[high] https://example.test/admin",
	}, "\n"))
	parsed, err := multiflowParseToolOutput(job, out, multiflowParseScope())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	kinds := signalKindsOf(parsed.Signals)
	for _, kind := range []string{
		"endpoint.selected", "js.bundle", "surface.api",
		"endpoint.param:any", "endpoint.param:id",
		"host.candidate", "host.live", "host.resolved",
		"candidate.found", "endpoint.reflecting",
	} {
		if kinds[kind] == 0 {
			t.Fatalf("kind %s missing; kinds=%v", kind, kinds)
		}
	}
	for _, s := range parsed.Signals {
		if strings.Contains(s.Target, "outside") {
			t.Fatalf("out-of-scope signal minted: %+v", s)
		}
		// host.live only from the status-bearing record.
		if s.Kind == "host.live" && s.Target != "live.example.test" {
			t.Fatalf("host.live minted without status proof: %+v", s)
		}
	}
	if len(parsed.Candidates) != 2 {
		t.Fatalf("candidates=%+v, want 2 (json + severity line)", parsed.Candidates)
	}
	if len(parsed.Endpoints) == 0 || len(parsed.Hosts) == 0 {
		t.Fatalf("store rows missing: hosts=%v endpoints=%v", parsed.Hosts, parsed.Endpoints)
	}
}

func TestMultiflowParseToolOutputDegraded(t *testing.T) {
	job := multiflow.Job{FlowID: "nuclei.tech-shard", Tool: "nuclei", Target: "example.test"}
	// Empty and recognised no-result output: clean, no signal.
	for _, out := range []string{"", "  \n", "No findings for target"} {
		parsed, err := multiflowParseToolOutput(job, []byte(out), multiflowParseScope())
		if err != nil || len(parsed.Signals) != 0 {
			t.Fatalf("out %q: parsed=%+v err=%v, want clean empty", out, parsed, err)
		}
	}
	// Non-empty garbage: named degraded, no fake signal.
	parsed, err := multiflowParseToolOutput(job,
		[]byte("banner line one\nsome summary without facts\n"), multiflowParseScope())
	if err == nil || !strings.Contains(err.Error(), "degraded:unparsed-output:nuclei") {
		t.Fatalf("garbage: err=%v, want degraded:unparsed-output:nuclei", err)
	}
	if len(parsed.Signals) != 0 {
		t.Fatalf("garbage minted signals: %+v", parsed.Signals)
	}
	// All facts out-of-scope: named degraded.
	_, err = multiflowParseToolOutput(job,
		[]byte("https://outside.invalid/x\n"), multiflowParseScope())
	if err == nil || !strings.Contains(err.Error(), "degraded:all-parsed-out-of-scope") {
		t.Fatalf("oos: err=%v, want degraded:all-parsed-out-of-scope", err)
	}
}
