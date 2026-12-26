package core

import "testing"

// NEXT14 lease lane A (26 Dec 2026): honest cover 0 --
// lease-uncovered 40 waisa hi. Lekin invented rate/pacing
// flag se fake lease banne ka raasta band hai: in 21 tools
// ke paas asal --delay/--sleep/--throttle/--rate-limit/-rl
// argv flag hai hi nahi (evidence tool_budget_next14.go),
// phir bhi pehle generic derivation flag-naam trust karke
// rate=1 lease de deti thi (probe: --delay 14/21 shape,
// --rate-limit 13/16 shape derive karte the).
//
// Fresh evidence is lane ki, per tool group:
//   - cewl lab counting server (127.0.0.1, 30-link page):
//     seed -d 2 = 331 request; --allowed '^/$' = 1 request
//     lekin homepage-only 6 word (d2 ke 13 ke muqable) --
//     spider function-loss, cover fake hota. -d 1 = 31.
//   - dnsrecon installed source: srvrcd 68 entries
//     (67 distinct) + har hit par A lookup; --threads 1
//     sequential phir bhi 68 > bound. Lab DNS count
//     inconclusive raha (queries lab server tak nahi
//     pahunche), source count hi evidence hai.
//   - testssl lab TLS counting server: single-check
//     -S = 43 connection, -p = 36, -R = 13, -h = 12.
//     f1 deep / f2 starttls title se koi match nahi
//     (-h header f3 pehle se covered hai).
//   - jwt_tool: rate-limiting config-side (jwtconf.ini),
//     argv flag reference me nahi; host request-file ke
//     andar. -r /dev/stdin supply angle par bhi playbook
//     request-count proof nahi (binary absent) -- refuse.
//   - shortscan/smuggler/urlcrazy/lbd/nextr4y upstream
//     usage me delay/rate/limit flag 0; titus/trufflehog
//     validation third-party API, count secrets-found par.
//
// Positive controls neeche pin hain: asal pacing/rate
// tool aur pehle se covered few-shot shapes derive hoti
// rehti hain -- fix sirf invented flag rokta hai.
func TestNext14InventedRatePacingFlagsRefuse(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
	}{
		// Invented pacing flag (--delay/--sleep/--throttle).
		{"cewl delay", []string{"cewl", "-d", "2", "--delay", "1000", "https://lab.example.test"}, ""},
		{"cewl allowed root only", []string{"cewl", "-d", "2", "--allowed", "^/$", "https://lab.example.test"}, ""},
		{"dnsrecon srv delay", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "srv", "--delay", "1000"}, ""},
		{"dnsrecon std delay", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "std,axfr", "--sleep", "1000"}, ""},
		{"testssl delay", []string{"testssl", "--jsonfile", "staged/out.json", "--delay", "1000", "https://lab.example.test"}, ""},
		{"testssl server-defaults", []string{"testssl", "-S", "https://lab.example.test"}, ""},
		{"testssl protocols", []string{"testssl", "-p", "https://lab.example.test"}, ""},
		{"testssl renegotiation no title", []string{"testssl", "-R", "https://lab.example.test"}, ""},
		{"shortscan sleep", []string{"shortscan", "--output", "json", "--norecurse", "--isvuln", "--concurrency", "1", "--sleep", "1000", "https://lab.example.test"}, ""},
		{"shortscan characters narrow", []string{"shortscan", "--isvuln", "--concurrency", "1", "--characters", "A", "https://lab.example.test"}, ""},
		{"smuggler delay", []string{"smuggler", "-u", "https://lab.example.test", "-x", "--delay", "1000"}, ""},
		{"lbd delay", []string{"lbd", "--delay", "1000", "lab.example.test"}, ""},
		{"urlcrazy delay", []string{"urlcrazy", "-n", "-f", "json", "--delay", "1000", "lab.example.test"}, ""},
		{"nextr4y delay", []string{"nextr4y", "scan", "-f", "json", "--delay", "1000", "https://lab.example.test"}, ""},
		{"jwt delay", []string{"jwt_tool", "-t", "https://lab.example.test", "-M", "pb", "--delay", "1000"}, ""},
		{"jwt stdin request supply", []string{"jwt_tool", "-r", "/dev/stdin", "-M", "pb"}, "GET / HTTP/1.1\nHost: lab.example.test\n\n"},
		{"sslyze delay", []string{"sslyze", "--slow_connection", "--certinfo", "--delay", "1000", "lab.example.test:443"}, ""},
		{"kxss delay", []string{"kxss", "--delay", "1000"}, "https://lab.example.test/?id=1\n"},
		{"crlfuzz delay", []string{"crlfuzz", "-u", "https://lab.example.test", "--delay", "1000"}, ""},
		{"nosqli delay", []string{"nosqli", "scan", "-t", "https://lab.example.test/api/items?id=1", "--delay", "1000"}, ""},
		{"joomscan throttle", []string{"joomscan", "-u", "https://lab.example.test", "--throttle", "1000"}, ""},
		{"clairvoyance delay", []string{"clairvoyance", "https://lab.example.test", "--concurrent-requests", "1", "--delay", "1000"}, ""},
		{"titus delay url token", []string{"titus", "scan", "https://lab.example.test", "--validate", "--validate-workers", "1", "--delay", "1000"}, ""},
		{"trufflehog delay url token", []string{"trufflehog", "filesystem", "--json", "--concurrency=1", "--delay", "1000", "https://lab.example.test"}, ""},
		{"cloudlist delay url token", []string{"cloudlist", "-silent", "--delay", "1000", "https://lab.example.test"}, ""},
		{"s3scanner delay url token", []string{"s3scanner", "-bucket", "lab", "-threads", "1", "--delay", "1000", "https://lab.example.test"}, ""},
		{"cloud-enum delay", []string{"cloud_enum", "-k", "lab", "-qs", "-t", "1", "--delay", "1000", "https://lab.example.test"}, ""},
		// Invented rate flag (--rate-limit/-rl/--rate).
		{"shortscan rate-limit", []string{"shortscan", "--isvuln", "--concurrency", "1", "--rate-limit", "1", "https://lab.example.test"}, ""},
		{"testssl rl", []string{"testssl", "-rl", "1", "https://lab.example.test"}, ""},
		{"cewl rate", []string{"cewl", "-d", "2", "--rate", "1", "https://lab.example.test"}, ""},
		{"crlfuzz rate-limit", []string{"crlfuzz", "-u", "https://lab.example.test", "-c", "1", "--rate-limit", "1"}, ""},
		{"jwt rate-limit", []string{"jwt_tool", "-t", "https://lab.example.test", "-M", "pb", "--rate-limit", "1"}, ""},
		{"dnsrecon rate-limit", []string{"dnsrecon", "-d", "lab.example.test", "-t", "srv", "--rate-limit", "1"}, ""},
		{"smuggler rate-limit", []string{"smuggler", "-u", "https://lab.example.test", "--rate-limit", "1"}, ""},
		{"nextr4y rate-limit", []string{"nextr4y", "scan", "--rate-limit", "1", "https://lab.example.test"}, ""},
		{"kxss rate-limit", []string{"kxss", "--rate-limit", "1"}, "https://lab.example.test/?id=1\n"},
		{"nosqli rate-limit", []string{"nosqli", "scan", "-t", "https://lab.example.test/?id=1", "--rate-limit", "1"}, ""},
		{"joomscan rate-limit", []string{"joomscan", "-u", "https://lab.example.test", "--rate-limit", "1"}, ""},
		{"clairvoyance rate-limit", []string{"clairvoyance", "https://lab.example.test", "--rate-limit", "1"}, ""},
		{"lbd rate-limit", []string{"lbd", "--rate-limit", "1", "lab.example.test"}, ""},
		{"urlcrazy rate-limit", []string{"urlcrazy", "--rate-limit", "1", "lab.example.test"}, ""},
		{"sslyze rate-limit", []string{"sslyze", "--slow_connection", "--rate-limit", "1", "lab.example.test:443"}, ""},
	}
	for _, tc := range cases {
		if hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived hosts=%v rate=%d, want lease refuse (invented flag / bound proof nahi)", tc.name, hosts, rate)
		}
	}
}

// Positive controls: asal pacing/rate flag aur pehle se
// covered few-shot shapes NEXT14 fix ke baad bhi derive
// hoti hain.
func TestNext14RealShapesStillDerive(t *testing.T) {
	accept := map[string][]string{
		"sslscan sleep real":     {"sslscan", "--sleep=200", "lab.example.test"},
		"xsstrike delay real":    {"xsstrike", "-u", "https://lab.example.test/?id=1", "--skip", "--skip-dom", "-t", "1", "-d", "1"},
		"sslyze reneg covered":   {"sslyze", "--quiet", "--json_out", "staged/out.json", "--slow_connection", "--reneg", "lab.example.test:443"},
		"testssl header covered": {"testssl", "--jsonfile", "staged/out.json", "--quiet", "--warnings", "batch", "-h", "https://lab.example.test"},
		"urlcrazy list covered":  {"urlcrazy", "-n", "-r", "-f", "json", "lab.example.test"},
	}
	for name, argv := range accept {
		hosts, rate, ok := BudgetFromArgv(argv, "")
		if !ok || len(hosts) != 1 || hosts[0] != "lab.example.test" || rate < 1 {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want derive", name, hosts, rate, ok)
		}
	}
	// dnsrecon brt bounded-stdin cover (next10) waisa hi.
	argv := []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1",
		"-j", "staged/out.json", "-t", "brt", "-D", "/dev/stdin", "-f", "--iw"}
	if hosts, rate, ok := BudgetFromArgv(argv, DnsreconBoundedWordlist); !ok || rate != 1 || len(hosts) != 1 {
		t.Errorf("dnsrecon brt bounded: hosts=%v rate=%d ok=%v, want derive", hosts, rate, ok)
	}
	// Invented rate flag rewrite bhi nahi hota.
	out := RewriteArgvRate([]string{"shortscan", "--rate-limit", "9", "https://lab.example.test"}, 1)
	if out[2] != "9" {
		t.Errorf("shortscan invented rate flag rewritten: %v", out)
	}
}
