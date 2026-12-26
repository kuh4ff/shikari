package tools

import (
	"strings"
	"testing"
)

// Next10 ffuf: param-fuzz bina -ac + -json, content -ac ke
// saath, pipelines drift match, NDJSON parser.
func TestNext10FfufParamFuzz(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "ffuf.param-fuzz")
	in := fullFlowArgvInput()
	in.URL = "https://lab.example.test/api/export.csv?q=FUZZ"
	in.BaseURL = in.URL
	res, err := BuildFlowArgv(tool, f, in)
	if err != nil {
		t.Fatalf("param-fuzz build: %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if strings.Contains(joined, " -ac") || !strings.Contains(joined, "-s -json") {
		t.Fatalf("param-fuzz argv %q, want -s -json bina -ac", joined)
	}
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	// Drift check rate pin 5 par hai; builder rate budget se
	// aata hai, isliye template-shape argv se match verify.
	ok, err := p.MatchesAnyInvocation("ffuf", []string{"-u",
		"https://lab.example.test/api/export.csv?q=FUZZ", "-w", "words.txt",
		"-mc", "200,301,302,403", "-s", "-json", "-rate", "5", "-t", "2",
		"-timeout", "5", "-noninteractive", "-maxtime", "300"})
	if err != nil || !ok {
		t.Fatalf("param-fuzz pipelines match ok=%v err=%v (DRIFT bacha)", ok, err)
	}
	tool2, f2 := flowByID(t, reg, "ffuf.content-precision")
	res2, err := BuildFlowArgv(tool2, f2, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("content build: %v", err)
	}
	if j2 := strings.Join(res2.Argv, " "); !strings.Contains(j2, " -ac") ||
		!strings.Contains(j2, "-s -json") {
		t.Fatalf("content argv %q, want -s -json + -ac", j2)
	}
	raw := "{\"url\":\"https://lab.example.test/api/export.csv?q=admin\",\"status\":200,\"length\":30}\n" +
		"{\"url\":\"https://lab.example.test/api/export.csv?q=csv\",\"status\":200,\"length\":28}\n"
	recs := parseFfufJSON("ffuf", f, raw)
	if len(recs) != 2 || recs[0].Fields["status"] != "200" ||
		!strings.Contains(recs[0].Value, "q=admin") {
		t.Fatalf("NDJSON parse recs=%+v", recs)
	}
	// dnsrecon brt argv + stdin kind + gate unchanged.
	tool3, f3 := flowByID(t, reg, "dnsrecon.f3-t-brt-brute-wildcard")
	res3, err := BuildFlowArgv(tool3, f3, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("dnsrecon brt build: %v", err)
	}
	want := "dnsrecon -d lab.example.test --threads 1 -j staged/out.json -t brt -D /dev/stdin -f --iw"
	if got := strings.Join(res3.Argv, " "); got != want {
		t.Fatalf("dnsrecon brt argv %q, want %q", got, want)
	}
	if res3.StdinKind != "wordlist" || f3.Gate != "approve:bruteforce" {
		t.Fatalf("dnsrecon stdin=%q gate=%q", res3.StdinKind, f3.Gate)
	}
}
