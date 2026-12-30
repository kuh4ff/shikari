package tools

// Next11 (26 Dec 2026): degraded-empty 4 root fixes.
//   - favirecon pipelines argv -silent -> -json -v: silent
//     verdict channel band karta tha (no-favicon aur
//     hash-not-in-DB dono 0B degraded-empty); manual runner
//     FaviReconArgs pehle se -json -v hai, bridge purani
//     shape par tha. -silent+-v incompatible hai (FTL).
//   - getJS/subjs seeded parser parseJSONLines (strict
//     JSON) tha jabki dono plain URL lines dete hain -- JS
//     mile tab bhi 0 records. Ab parseURLLines.

import (
	"strings"
	"testing"
)

func TestNext11FavireconVerdictArgv(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	pipe, ok := p.PipelineFor("favirecon")
	if !ok || len(pipe.Invocations) == 0 {
		t.Fatalf("favirecon pipeline missing: ok=%v", ok)
	}
	argv := pipe.Invocations[0].Argv
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "-silent") {
		t.Fatalf("favirecon argv still -silent (verdict channel band): %s", joined)
	}
	for _, want := range []string{"-json", "-v", "-t", "5"} {
		found := false
		for _, a := range argv {
			if a == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("favirecon argv %s missing %s", joined, want)
		}
	}
	// Drift matcher nayi shape ko pehchane (lab argv).
	ok, err = p.MatchesAnyInvocation("favirecon",
		[]string{"-u", "http://127.0.0.1:12799", "-json", "-v", "-rl", "2", "-c", "2", "-t", "5"})
	if err != nil || !ok {
		t.Fatalf("favirecon lab argv drift: ok=%v err=%v", ok, err)
	}
}

func TestNext11JSURLLineParser(t *testing.T) {
	reg := SeedFlowRegistry()
	for _, id := range []string{
		"getJS.f1-js-extraction-from-page",
		"getJS.f2-complete-mode-incl-inline",
		"subjs.f1-js-url-extraction-from",
		"subjs.f2-live-check-js-urls",
	} {
		tool, _, flow, ok := LookupSeededFlow(reg, id)
		if !ok {
			t.Fatalf("flow %s missing", id)
		}
		// NEXT114: getJS dedicated parseGetJSLines, subjs waisa hi.
		wantParser := "parseURLLines"
		if strings.HasPrefix(id, "getJS.") {
			wantParser = "parseGetJSLines"
		}
		if flow.Parser != wantParser {
			t.Fatalf("%s parser=%s, want %s (plain URL lines)", id, flow.Parser, wantParser)
		}
		// Lab ctrl output shape: bare JS URL lines.
		res := ParseFlowOutput(tool, flow,
			"http://127.0.0.1:12801/static/app.js\nhttps://127.0.0.1:12801/lib.js\n")
		if res.Status != FlowParseParsed || len(res.Records) != 2 {
			t.Fatalf("%s parse plain URL lines: status=%s records=%d",
				id, res.Status, len(res.Records))
		}
	}
}
