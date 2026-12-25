package tools

// Lease next-tranche lane (25 Dec 2026): title-sahi argv
// redesigns + variant-token precedence. Gates unchanged:
// approve classes pehle jitne hi required hain, argv sirf
// flow ke naam wale variant se banti hai.

import (
	"strings"
	"testing"
)

func lease2Argv(t *testing.T, id string) string {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	if !res.FlagsVerified {
		t.Errorf("%s FlagsVerified=false, want true (upstream/local-help proof)", id)
	}
	return strings.Join(res.Argv, " ")
}

func TestLeaseNext2ArgvRedesigns(t *testing.T) {
	cases := map[string]string{
		"getJS.f1-js-extraction-from-page":                     "getJS --url https://lab.example.test --complete --output staged/out.json",
		"getJS.f2-complete-mode-incl-inline":                   "getJS --url https://lab.example.test --complete --output staged/out.json",
		"cdncheck.f1-cdn-waf-cloud-verdict":                    "cdncheck -i lab.example.test -silent -jsonl -duc -retry 1",
		"cdncheck.f2-provider-identification-naabu-nmap":       "cdncheck -i lab.example.test -silent -jsonl -duc -retry 1",
		"urlcrazy.f2-homograph-variant-list":                   "urlcrazy -n -r -f json lab.example.test",
		"urlcrazy.f1-typosquat-domain-generation-registration": "urlcrazy -n -f json lab.example.test",
		"testssl.f3-header-flow":                               "testssl --jsonfile staged/out.json --quiet --warnings batch -h https://lab.example.test",
		"testssl.f1-deep-flow":                                 "testssl --jsonfile staged/out.json --quiet --warnings batch https://lab.example.test",
		"subjack.f2-fingerprint-targeted":                      "subjack -d lab.example.test -ssl -t 1 -timeout 10 -o staged/out.json",
		"subjack.f1-dangling-cname-check-on":                   "subjack -w staged/input.txt -ssl -t 2 -timeout 10 -o staged/out.json",
		// Named-still title splits: argv title se sahi,
		// lease phir bhi named (concurrency rate nahi).
		"shuffledns.f1-resolve-mode":                 "shuffledns -d lab.example.test -list staged/input.txt -r staged/resolvers.txt -mode resolve -silent -json -duc -t 20 -retries 1 -wt 10 -sw",
		"shuffledns.f2-brute-mode-approve-gated":     "shuffledns -d lab.example.test -w staged/words.txt -r staged/resolvers.txt -mode bruteforce -silent -json -duc -t 20 -retries 1 -wt 10 -sw",
		"crlfuzz.f2-approve-post":                    "crlfuzz -l staged/input.txt -o staged/out.json -c 2 -X POST",
		"hakrawler.f2-js-endpoint-extraction-mode":   "hakrawler -u -s -t 1 -d 1 -timeout 30 -size 1024",
		"hakrawler.f3-subs-mode-only-wildcard":       "hakrawler -u -subs -t 1 -d 1 -timeout 30 -size 1024",
		"clairvoyance.f1-schema-reconstruct":         "clairvoyance https://lab.example.test/api/items?id=1 -o staged/out.json --concurrent-requests 1",
		// Lease next3: f1 js variant single-url argv par
		// gaya (flowargv_lease3_test.go), f2 list named.
		"jsubfinder.f1-js-file-subdomain-extraction": "jsubfinder search -u https://lab.example.test -t 1 -o staged/out.json",
		"shortscan.f1-iis-gated-detect":              "shortscan --output json --norecurse --isvuln --concurrency 2 --timeout 5 https://lab.example.test",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	// sslyze slow_connection pin, baaki shape same.
	if got := lease2Argv(t, "sslyze.f1-json-flow"); !strings.Contains(got, "--slow_connection") {
		t.Errorf("sslyze argv %q: want --slow_connection", got)
	}
	// Gates unchanged: shuffledns brute + crlfuzz post +
	// testssl deep approve classes bina approval nahi bante.
	reg := SeedFlowRegistry()
	for id, class := range map[string]string{
		"shuffledns.f2-brute-mode-approve-gated": "bruteforce",
		"crlfuzz.f2-approve-post":                "payloads",
		"testssl.f1-deep-flow":                   "network-enum",
	} {
		tool, f := flowByID(t, reg, id)
		if f.Gate != "approve:"+class {
			t.Fatalf("%s gate=%q, want approve:%s (unchanged)", id, f.Gate, class)
		}
		in := fullFlowArgvInput()
		delete(in.Approvals, class)
		if _, err := BuildFlowArgv(tool, f, in); err == nil {
			t.Errorf("%s built argv without %s approval", id, class)
		} else if g, ok := err.(*FlowArgvGap); !ok || g.Kind != "approve-required" {
			t.Errorf("%s no-approval gap=%v, want approve-required", id, err)
		}
	}
}
