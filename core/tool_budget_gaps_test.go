package core

import "testing"

// Gaps lane (22 Dec 2026): lease-uncovered 241 me se pacing-
// bounded argv (delay/throttle/sleep/Pause) aur single-shot
// argv (ek connection/request) asal me lease-derive ho sakte
// hain. Ambiguous concurrency flag ho to derivation refuse --
// jhootha lease nahi.
func TestBudgetFromArgvPacingAndSingleShot(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		rate int // 0 = no lease derivation
		host string
	}{
		{"dalfox delay ms worker2", []string{"dalfox", "url", "https://lab.example.test/?id=1", "--worker", "2", "--delay", "500"}, 4, "lab.example.test"},
		{"sqlmap delay sec threads1", []string{"sqlmap", "-u", "https://lab.example.test/?id=1", "--threads=1", "--delay=1.000"}, 1, "lab.example.test"},
		{"ghauri delay sec", []string{"ghauri", "-u", "https://lab.example.test/?id=1", "--threads=1", "--delay=0.5"}, 2, "lab.example.test"},
		{"gobuster delay ms t2", []string{"gobuster", "dir", "-u", "https://lab.example.test", "-t", "2", "--delay", "200ms"}, 5, "lab.example.test"},
		{"wpscan throttle max-threads1", []string{"wpscan", "--url", "https://lab.example.test", "--throttle", "200", "--max-threads", "1"}, 5, "lab.example.test"},
		{"nikto Pause sec", []string{"nikto", "-h", "https://lab.example.test", "-Pause", "0.2"}, 5, "lab.example.test"},
		{"sslscan sleep bare host", []string{"sslscan", "--sleep=200", "lab.example.test"}, 5, "lab.example.test"},
		{"xsser delay sec threads1", []string{"xsser", "-u", "https://lab.example.test/?id=1", "--threads=1", "--delay=0.5"}, 2, "lab.example.test"},
		{"curl single-shot", []string{"curl", "-sS", "-i", "--max-time", "15", "--max-redirs", "0", "https://lab.example.test/api"}, 1, "lab.example.test"},
		{"openssl single connect", []string{"openssl", "s_client", "-connect", "lab.example.test:443", "-servername", "lab.example.test"}, 1, "lab.example.test"},
		{"whois single object", []string{"whois", "lab.example.test"}, 1, "lab.example.test"},
		{"dig single query", []string{"dig", "+noall", "+answer", "lab.example.test", "A"}, 1, "lab.example.test"},
		{"ambiguous -c refuses pacing", []string{"sometool", "-u", "https://lab.example.test", "-c", "50", "--delay", "200"}, 0, ""},
		{"no pacing no lease", []string{"joomscan", "-u", "https://lab.example.test"}, 0, ""},
		{"delay zero no lease", []string{"dalfox", "url", "https://lab.example.test", "--worker", "2", "--delay", "0"}, 0, ""},
	}
	for _, tc := range cases {
		hosts, rate, ok := BudgetFromArgv(tc.argv, "")
		if tc.rate == 0 {
			if ok {
				t.Errorf("%s: derived hosts=%v rate=%d, want no lease", tc.name, hosts, rate)
			}
			continue
		}
		if !ok || rate != tc.rate || len(hosts) != 1 || hosts[0] != tc.host {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want [%s] rate %d", tc.name, hosts, rate, ok, tc.host, tc.rate)
		}
	}
}

// Partial grant par delay badhna chahiye, warna tool grant se
// tez chalega aur lease jhootha hoga.
func TestRewriteArgvRateRaisesDelay(t *testing.T) {
	out := RewriteArgvRate([]string{"dalfox", "url", "https://lab.example.test", "--worker", "2", "--delay", "500"}, 2)
	// worker2, grant2 => delay >= 1000ms
	found := ""
	for i, a := range out {
		if a == "--delay" && i+1 < len(out) {
			found = out[i+1]
		}
	}
	if found != "1000" {
		t.Fatalf("dalfox delay after grant2 = %q argv=%v, want 1000", found, out)
	}
	// gobuster --delay duration hai: rewrite par ms unit
	// barkarar, bare number invalid argv hota hai.
	out = RewriteArgvRate([]string{"gobuster", "dir", "-u", "https://lab.example.test", "-t", "2", "--delay", "200ms"}, 5)
	found = ""
	for i, a := range out {
		if a == "--delay" && i+1 < len(out) {
			found = out[i+1]
		}
	}
	if found != "400ms" {
		t.Fatalf("gobuster delay after grant5 = %q argv=%v, want 400ms", found, out)
	}
	out = RewriteArgvRate([]string{"sqlmap", "-u", "https://lab.example.test", "--threads=1", "--delay=0.2"}, 1)
	if out[len(out)-1] != "--delay=1.000" {
		t.Fatalf("sqlmap delay after grant1 = %v, want --delay=1.000", out)
	}
}
