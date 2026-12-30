package core

import "testing"

// Successor Lane-2 targeted tests: rate-unit parse/rewrite,
// passive/few-shot shapes with refusal cases, xsstrike pacing.
// Gate safety is PlanFlowExec's; yahan sirf lease derivation.

func TestSuccLane2RateUnit(t *testing.T) {
	cases := []struct {
		argv  []string
		stdin string
		rate  int
		ok    bool
	}{
		{[]string{"schemathesis", "run", "schema.json", "--url", "https://lab.example.test", "--rate-limit", "2/s", "--workers", "1"}, "", 2, true},
		{[]string{"schemathesis", "run", "schema.json", "--url", "https://lab.example.test", "--rate-limit", "300/m"}, "", 5, true},
		{[]string{"schemathesis", "run", "schema.json", "--url", "https://lab.example.test", "--rate-limit", "90/m"}, "", 2, true},
		{[]string{"schemathesis", "run", "schema.json", "--url", "https://lab.example.test", "--rate-limit", "0/s"}, "", 0, false},
		{[]string{"schemathesis", "run", "schema.json", "--url", "https://lab.example.test", "--rate-limit", "fast"}, "", 0, false},
		{[]string{"nuclei", "-u", "https://lab.example.test", "-rl", "3"}, "", 3, true},
	}
	for _, c := range cases {
		hosts, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if ok != c.ok || (ok && rate != c.rate) {
			t.Errorf("%v: got hosts=%v rate=%d ok=%v, want rate=%d ok=%v", c.argv, hosts, rate, ok, c.rate, c.ok)
		}
	}
	// Rewrite preserves the unit suffix (bare "2" was the bug).
	out := RewriteArgvRate([]string{"schemathesis", "--rate-limit", "5/s"}, 2)
	if out[2] != "2/s" {
		t.Errorf("rewrite /s: got %q want 2/s (%v)", out[2], out)
	}
	out = RewriteArgvRate([]string{"schemathesis", "--rate-limit=300/m"}, 2)
	if out[1] != "--rate-limit=120/m" {
		t.Errorf("rewrite /m: got %q want --rate-limit=120/m (%v)", out[1], out)
	}
	out = RewriteArgvRate([]string{"nuclei", "-rl", "5"}, 2)
	if out[2] != "2" {
		t.Errorf("rewrite bare: got %q want 2 (%v)", out[2], out)
	}
}

func TestSuccLane2PassiveFewShot(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
		ok    bool
	}{
		{"dnsrecon crt passive", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-j", "out.json", "-t", "crt"}, "", true},
		{"dnsrecon std NEXT147 counting-proof cover", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "std,axfr"}, "", true},
		{"dnsrecon brt refused", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "brt", "-D", "words.txt"}, "", false},
		{"dnsrecon crt threads refused", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "5", "-t", "crt"}, "", false},
		{"sdlookup stdin ip", []string{"sdlookup", "-json", "-c", "2"}, "192.0.2.10\n", true},
		{"sdlookup concurrency refused", []string{"sdlookup", "-json", "-c", "20"}, "192.0.2.10\n", false},
		{"sdlookup no stdin named", []string{"sdlookup", "-json", "-c", "2"}, "", false},
		{"hakrevdns stdin ip", []string{"hakrevdns", "-d", "-t", "2"}, "192.0.2.10\n", true},
		{"hakrevdns custom resolver refused", []string{"hakrevdns", "-d", "-t", "2", "-r", "192.0.2.53"}, "192.0.2.10\n", false},
		{"hakrevdns threads refused", []string{"hakrevdns", "-d", "-t", "8"}, "192.0.2.10\n", false},
		{"wafw00f single url", []string{"wafw00f", "https://lab.example.test/api?id=1", "-f", "json", "-o", "-"}, "", true},
		{"wafw00f findall refused", []string{"wafw00f", "https://lab.example.test", "-a"}, "", false},
		{"wafw00f input file refused", []string{"wafw00f", "-i", "urls.txt"}, "lab.example.test\n", false},
		{"wafw00f two urls refused", []string{"wafw00f", "https://lab.example.test", "https://lab.example.test/x"}, "", false},
		{"graphql-cop single target", []string{"graphql-cop", "-t", "https://lab.example.test/graphql", "-o", "json"}, "", true},
		{"graphql-cop two targets refused", []string{"graphql-cop", "-t", "https://lab.example.test/graphql", "-t", "https://lab.example.test/g2"}, "", false},
		// Named lease-uncovered stays named: concurrency-only,
		// host-underivable cloud/keyword, local file shapes.
		{"gxss concurrency only named", []string{"gxss", "-p", "Gxss", "-c", "5"}, "https://lab.example.test/?q=1\n", false},
		{"cloudlist no host named", []string{"cloudlist", "-silent", "-json", "-ep", "-duc", "-o", "out.json"}, "", false},
		{"cloud-enum keyword named", []string{"cloud_enum", "-k", "lab", "-qs", "-t", "1"}, "", false},
		{"titus local file named", []string{"titus", "scan", "staged/input.txt", "--format", "json"}, "", false},
		{"zaproxy threadPerHost named", []string{"zaproxy", "-cmd", "-config", "scanner.threadPerHost=1", "-quickurl", "https://lab.example.test"}, "", false},
	}
	for _, c := range cases {
		_, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if ok != c.ok || (ok && rate != 1) {
			t.Errorf("%s: got rate=%d ok=%v, want rate=1 ok=%v", c.name, rate, ok, c.ok)
		}
	}
}

func TestSuccLane2XSStrikePacing(t *testing.T) {
	argv := []string{"xsstrike", "-u", "https://lab.example.test/?id=1", "--skip", "--skip-dom", "-t", "1", "-d", "1"}
	hosts, rate, ok := BudgetFromArgv(argv, "")
	if !ok || rate != 1 || len(hosts) != 1 {
		t.Fatalf("xsstrike pacing: hosts=%v rate=%d ok=%v, want 1 host rate 1", hosts, rate, ok)
	}
	// Without the pacing pin the shape stays named.
	_, _, ok = BudgetFromArgv([]string{"xsstrike", "-u", "https://lab.example.test/?id=1", "--skip", "--skip-dom"}, "")
	if ok {
		t.Fatal("xsstrike without -d must stay lease-uncovered")
	}
	// Grant rewrite keeps seconds rendering.
	out := RewriteArgvRate(argv, 1)
	found := ""
	for i, a := range out {
		if a == "-d" && i+1 < len(out) {
			found = out[i+1]
		}
	}
	if found != "1" {
		t.Errorf("xsstrike rewrite: -d=%q want 1 (%v)", found, out)
	}
}
