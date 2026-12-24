package tools

// Batch01 fail-first tests: broken-20 verdicts (FIX 9 / REPLACE 7
// / DEMOTE 2 / DROP-AUTO 1 / FIX-or-REPLACE 1) as contract truth.

import (
	"strings"
	"testing"
)

func batch01Contract(t *testing.T, name string) ToolContract {
	t.Helper()
	c, ok, err := ContractByName(name)
	if err != nil || !ok {
		t.Fatalf("contract %s: ok=%v err=%v", name, ok, err)
	}
	return c
}

func TestBatch01ReplaceDemotedWithNamedReplacement(t *testing.T) {
	want := map[string]string{
		"wfuzz": "ffuf",
		"gxss":  "dalfox", "airixss": "dalfox",
	}
	for name, repl := range want {
		c := batch01Contract(t, name)
		if c.FeedsHunt || c.Trigger != "never-auto" || c.ManualJust != JustSuperseded {
			t.Errorf("%s: feeds=%v trigger=%q just=%q, want manual superseded never-auto",
				name, c.FeedsHunt, c.Trigger, c.ManualJust)
		}
		if !strings.Contains(c.ManualNote, repl) {
			t.Errorf("%s: manual note %q does not name replacement %q", name, c.ManualNote, repl)
		}
		if strings.Contains(c.ManualNote, "httpx/native dedup") {
			t.Errorf("%s: manual note still generic httpx/native dedup: %q", name, c.ManualNote)
		}
	}
}

func TestBatch01DropAutoAndDemote(t *testing.T) {
	js := batch01Contract(t, "jsleak")
	if js.FeedsHunt || js.Trigger != "never-auto" {
		t.Errorf("jsleak must be DROP-AUTO: feeds=%v trigger=%q", js.FeedsHunt, js.Trigger)
	}
	sz := batch01Contract(t, "secretz")
	if sz.FeedsHunt || sz.Trigger != "never-auto" || !strings.Contains(sz.ManualNote, "Travis") {
		t.Errorf("secretz must be manual Travis fetcher: %+v", sz)
	}

}

func TestBatch01FixRateFlags(t *testing.T) {
	gb := batch01Contract(t, "gobuster")
	if !strings.Contains(gb.RateFlag, "--delay") || !strings.Contains(gb.RateFlag, "-t") {
		t.Errorf("gobuster rate flag %q: want -t + --delay (per-thread arithmetic)", gb.RateFlag)
	}
	fx := batch01Contract(t, "feroxbuster")
	if fx.Lane != "either" {
		t.Errorf("feroxbuster lane %q: official Windows release exists, want either", fx.Lane)
	}
	if !strings.Contains(fx.RateFlag, "-L 1") {
		t.Errorf("feroxbuster rate flag %q: --rate-limit is per-directory, scan-limit must pin -L 1", fx.RateFlag)
	}
	gl := batch01Contract(t, "gitleaks")
	if gl.Lane != "either" {
		t.Errorf("gitleaks lane %q: official Windows zip + native binary present, want either", gl.Lane)
	}
	kr := batch01Contract(t, "kiterunner")
	if !strings.Contains(kr.RateFlag, "-j 1") || len(kr.Deps) == 0 {
		t.Errorf("kiterunner rate/deps: %q %v, want -j 1 + routes dataset dep", kr.RateFlag, kr.Deps)
	}
	df := batch01Contract(t, "dalfox")
	if strings.Contains(df.RateFlag, "--rate-limit") {
		t.Errorf("dalfox v2 pin must not emit v3 --rate-limit: %q", df.RateFlag)
	}
	am := batch01Contract(t, "amass")
	if strings.Contains(am.RateFlag, "max-dns-queries") {
		t.Errorf("amass must not emit deprecated -max-dns-queries: %q", am.RateFlag)
	}
	jsf := batch01Contract(t, "jsubfinder")
	hasHost, hasSecret := false, false
	for _, p := range jsf.Produces {
		hasHost = hasHost || p == KindHost
		hasSecret = hasSecret || p == KindSecret
	}
	if !hasHost || !hasSecret {
		t.Errorf("jsubfinder produces %v: primary output is subdomains (Host) + secrets", jsf.Produces)
	}
	if len(jsf.Deps) == 0 {
		t.Errorf("jsubfinder signatures dep undeclared")
	}
}

func TestBatch01RateArithmeticWithinBudget(t *testing.T) {
	for _, tool := range []string{"gobuster", "feroxbuster", "dalfox", "cariddi"} {
		argv, rps, ok := RateArithmetic(tool, 5)
		if !ok || argv == "" {
			t.Fatalf("%s: no rate arithmetic", tool)
		}
		if rps > 5.01 {
			t.Errorf("%s argv %q effective %.2f rps exceeds budget 5", tool, argv, rps)
		}
	}
}

func TestBatch01Parsers(t *testing.T) {
	// gitleaks JSON array, secret hashed/dropped, dedup by fingerprint
	recs, err := ParseGitleaksJSON([]byte(`[
		{"RuleID":"aws-access-token","File":"config.txt","StartLine":1,"Secret":"AKIAIOSFODNN7EXAMPLE","Fingerprint":"config.txt:aws-access-token:1"},
		{"RuleID":"aws-access-token","File":"config.txt","StartLine":1,"Secret":"AKIAIOSFODNN7EXAMPLE","Fingerprint":"config.txt:aws-access-token:1"}
	]`))
	if err != nil || len(recs) != 1 {
		t.Fatalf("gitleaks parse: %v %+v", err, recs)
	}
	if strings.Contains(recs[0].Value, "AKIA") || recs[0].Fields["class"] != "aws-access-token" {
		t.Errorf("gitleaks record leaks secret or wrong class: %+v", recs[0])
	}
	if _, err := ParseGitleaksJSON([]byte(`{"RuleID":"x"}`)); err == nil {
		t.Errorf("gitleaks JSONL/object input must error loudly, not zero")
	}
	if recs, err := ParseGitleaksJSON([]byte(`[]`)); err != nil || len(recs) != 0 {
		t.Errorf("gitleaks clean []: %v %+v", err, recs)
	}
	// ferox JSONL response-only
	recs, err = ParseFeroxJSONL([]byte(
		"{\"type\":\"log\",\"message\":\"start\"}\n" +
			"{\"type\":\"response\",\"url\":\"http://127.0.0.1/admin/\",\"status\":200,\"content_length\":18}\n" +
			"{\"type\":\"response\",\"url\":\"http://127.0.0.1/admin/\",\"status\":200}\n"))
	if err != nil || len(recs) != 1 || recs[0].Fields["status"] != "200" {
		t.Fatalf("ferox parse: %v %+v", err, recs)
	}
	if _, err := ParseFeroxJSONL([]byte(`[{"type":"response"}]`)); err == nil {
		t.Errorf("ferox JSON array must error loudly (JSONL contract)")
	}
	// gobuster expanded lines
	recs = ParseGobusterLines([]byte(
		"http://127.0.0.1:18099/admin (Status: 301) [Size: 169]\n" +
			"http://127.0.0.1:18099/app.js (Status: 200) [Size: 42]\n" +
			"banner noise\n"))
	if len(recs) != 2 || recs[0].Fields["status"] != "301" {
		t.Fatalf("gobuster parse: %+v", recs)
	}

}

func TestBatch01PipelinesHonest(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	argvOf := func(name string) string {
		pipe, ok := p.PipelineFor(name)
		if !ok || len(pipe.Invocations) == 0 {
			t.Fatalf("pipeline %s missing", name)
		}
		return strings.Join(pipe.Invocations[0].Argv, " ")
	}
	if a := argvOf("gitleaks"); strings.Contains(a, "detect") {
		t.Errorf("gitleaks pipeline still uses deprecated detect verb: %q", a)
	}
	if a := argvOf("feroxbuster"); !strings.Contains(a, "--json") || !strings.Contains(a, "--rate-limit") {
		t.Errorf("feroxbuster pipeline argv %q: want --json + --rate-limit", a)
	}
	if a := argvOf("gobuster"); !strings.Contains(a, "--delay") {
		t.Errorf("gobuster pipeline argv %q: want --delay rate discipline", a)
	}
	if a := argvOf("kiterunner"); strings.Contains(a, "-x 20") || strings.Contains(a, "-j 10") {
		t.Errorf("kiterunner pipeline argv %q: -x20/-j10 not budget-derived", a)
	}
	if a := argvOf("secretz"); strings.Contains(a, "-f") {
		t.Errorf("secretz pipeline argv %q: -f does not exist (Travis -t org)", a)
	}
	if a := argvOf("jsleak"); strings.Contains(a, "-l ") {
		t.Errorf("jsleak pipeline argv %q: -l does not exist (-pattern/-json)", a)
	}
}
