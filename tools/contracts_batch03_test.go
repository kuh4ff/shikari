package tools

import (
	"strings"
	"testing"
)

// Batch03 (per-tool program, contract-only P033-P044): fail-first
// tests for the mistakes found in shipped new126 + batch02 side
// candidate. Evidence: loopback lab 16 Dec (kxss/sqlmap/ghauri),
// upstream docs (whatweb/wpscan/xsser/joomscan/searchsploit).

func batch03Contract(t *testing.T, name string) ToolContract {
	t.Helper()
	c, ok, err := ContractByName(name)
	if err != nil || !ok {
		t.Fatalf("contract %s ok=%v err=%v", name, ok, err)
	}
	return c
}

// bbqsql/jsql/sqlninja were CONNECTED feeds-hunt: jsql has no
// runner at all (GUI-first), bbqsql/sqlninja are unmaintained
// extraction/takeover tools superseded by sqlmap/ghauri.
func TestBatch03DemotedNotConnected(t *testing.T) {
	// Lane N4: bbqsql/jsql/sqlninja permanent-delete (sqlmap/ghauri own SQLi).
	for _, name := range []string{"bbqsql", "jsql", "sqlninja"} {
		if _, ok, _ := ContractByName(name); ok {
			t.Fatalf("%s contract still present after lane N4 delete", name)
		}
	}
}

// Rate-unit errors: {budget}=5 req/s substituted into delay flags.
// wpscan --throttle is milliseconds (5ms = 200 req/s), sqlmap/
// ghauri/commix --delay is seconds. Pinned delays must equal the
// budget, never carry the raw {budget} token.
func TestBatch03RateUnits(t *testing.T) {
	for name, want := range map[string]string{
		"wpscan":  "--throttle 200",
		"sqlmap":  "--delay 0.2",
		"ghauri":  "--delay 0.2",
		"commix":  "--delay 0.2",
		"xsser":   "--threads=1",
		"whatweb": "-a 1",
	} {
		c := batch03Contract(t, name)
		if strings.Contains(c.RateFlag, "{budget}") || !strings.Contains(c.RateFlag, want) {
			t.Fatalf("%s rate %q, want pinned %q without {budget}", name, c.RateFlag, want)
		}
	}
}

// Gate/produces honesty: whatweb fingerprint and exploitdb offline
// lookup are Read-class (approve none); exploitdb rows and commix
// annotations are Context, never new Candidates; CMS scanners and
// exploitdb are signal-triggered, never plain on-demand.
func TestBatch03GateAndProducesHonesty(t *testing.T) {
	for _, name := range []string{"whatweb", "exploitdb"} {
		if c := batch03Contract(t, name); c.ApproveGate != "none" {
			t.Fatalf("%s approve gate %q, want none (read/offline)", name, c.ApproveGate)
		}
	}
	for _, name := range []string{"exploitdb", "commix", "whatweb"} {
		c := batch03Contract(t, name)
		for _, k := range c.Produces {
			if k == KindCandidate {
				t.Fatalf("%s produces %v: not a candidate source", name, c.Produces)
			}
		}
	}
	for _, name := range []string{"wpscan", "joomscan", "exploitdb", "sqlmap", "ghauri", "commix", "kxss", "xsser"} {
		c := batch03Contract(t, name)
		if !c.FeedsHunt || c.Trigger != "signal" {
			t.Fatalf("%s feeds=%v trigger=%q, want feeds signal", name, c.FeedsHunt, c.Trigger)
		}
	}
	for _, name := range []string{"wpscan", "joomscan", "exploitdb"} {
		if c := batch03Contract(t, name); len(c.Deps) == 0 {
			t.Fatalf("%s must declare its signal dep", name)
		}
	}
}

// Dedicated parsers on documented/live shapes; wrong format errors.
func TestBatch03DedicatedParsers(t *testing.T) {
	ww := `[{"target":"https://example.com/","http_status":200,"plugins":{"WordPress":{"version":["6.4"]},"PHP":{"version":["8.2"]},"Email":{"string":["a@example.com"]}}}]`
	recs, err := ParseWhatWebJSON([]byte(ww))
	if err != nil || len(recs) != 2 {
		t.Fatalf("whatweb recs=%+v err=%v, want 2 tech (Email dropped)", recs, err)
	}
	if _, err := ParseWhatWebJSON([]byte("https://example.com [200 OK] WordPress\n")); err == nil {
		t.Fatal("whatweb brief log fed to JSON parser must error")
	}

	kx := "URL: http://127.0.0.1:18099/reflect?q=test Param: q Unfiltered: [\" ' < > $ |]\n"
	recs, err = ParseKXSSLines(kx)
	if err != nil || len(recs) != 1 || recs[0].Fields["param"] != "q" {
		t.Fatalf("kxss recs=%+v err=%v, want 1 candidate param=q", recs, err)
	}

	sq := "Parameter: id (GET)\n    Type: boolean-based blind\n    Title: AND boolean-based blind\n    Type: UNION query\nParameter: other (GET)\n    Type: stacked queries\n"
	recs, err = ParseSQLITechniques(sq, "id")
	if err != nil || len(recs) != 2 {
		t.Fatalf("sqli recs=%+v err=%v, want 2 techniques for id only", recs, err)
	}
	recs, err = ParseSQLITechniques("[CRITICAL] all tested parameters do not appear to be injectable\n", "id")
	if err != nil || len(recs) != 0 {
		t.Fatalf("sqli negative recs=%+v err=%v, want honest zero", recs, err)
	}
	if _, err := ParseSQLITechniques("sqlmap banner only\n", "id"); err == nil {
		t.Fatal("sqli banner fed to parser must error, not zero")
	}

	ss := `{"SEARCH":"wordpress","RESULTS_EXPLOIT":[{"Title":"WordPress Plugin X - SQLi","EDB-ID":"12345","Path":"exploits/php/webapps/12345.txt"}],"RESULTS_PAPER":[]}`
	recs, err = ParseSearchsploitJSON([]byte(ss))
	if err != nil || len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("searchsploit recs=%+v err=%v, want 1 Context row", recs, err)
	}
	recs, err = ParseSearchsploitJSON([]byte(`{"SEARCH":"x","RESULTS_EXPLOIT":[]}`))
	if err != nil || len(recs) != 0 {
		t.Fatalf("searchsploit empty recs=%+v err=%v, want honest zero", recs, err)
	}
	if _, err := ParseSearchsploitJSON([]byte("Exploit Title | Path\n")); err == nil {
		t.Fatal("searchsploit table fed to JSON parser must error")
	}

	js := "[+] Detecting Joomla Version\n[++] Joomla 3.8.6\n[+] Core Joomla Vulnerability\n[++] Target Joomla core is not vulnerable\n[+] Checking Directory Listing\n[++] directory has directory listing : http://localhost/administrator/components\n"
	recs, err = ParseJoomscanLines(js)
	if err != nil || len(recs) != 2 {
		t.Fatalf("joomscan recs=%+v err=%v, want 2 [++] findings (headers+negative dropped)", recs, err)
	}
}

// Pipeline argv honesty: sqlmap/ghauri technique excludes S
// stacked queries; xsser has no --batch; wpscan throttle pinned.
func TestBatch03PipelineArgv(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	argvOf := func(name string) string {
		pl, ok := p.PipelineFor(name)
		if !ok || len(pl.Invocations) == 0 {
			t.Fatalf("pipeline %s missing", name)
		}
		return strings.Join(pl.Invocations[0].Argv, " ")
	}
	if a := argvOf("sqlmap"); !strings.Contains(a, "--technique=BEUTQ") || strings.Contains(a, "BEUSTQ") {
		t.Fatalf("sqlmap argv %q must pin BEUTQ (no S stacked)", a)
	}
	if a := argvOf("ghauri"); !strings.Contains(a, "--technique=BET") {
		t.Fatalf("ghauri argv %q must pin BET (no S stacked)", a)
	}
	if a := argvOf("xsser"); strings.Contains(a, "--batch") || !strings.Contains(a, "--threads=1") {
		t.Fatalf("xsser argv %q: no --batch exists, threads must pin", a)
	}
	if a := argvOf("wpscan"); !strings.Contains(a, "--throttle 200") {
		t.Fatalf("wpscan argv %q must pin --throttle 200ms", a)
	}
	if a := argvOf("whatweb"); !strings.Contains(a, "--log-json=") || !strings.Contains(a, "-a 1") {
		t.Fatalf("whatweb argv %q must pin -a 1 + --log-json (hunt-next4: -a=1 binary reject karta hai)", a)
	}
}
