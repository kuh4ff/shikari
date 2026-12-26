package core

import "testing"

// NEXT15 lease lane (26 Dec 2026): honest cover 0,
// lease-uncovered 40 waisa hi. NEXT14 trap ke
// alias/wrapper bypass band: probe me jwt-tool,
// jwt_tool.py/dnsrecon.py/smuggler.py/cewl.rb/
// joomscan.pl aur python3/ruby/perl/wsl wrapper argv
// invented --delay/--rate-limit se rate=1 fake lease
// derive karte the (wrapper 7/7). Ab refuse pin hai.
// Synonym flag (--wait/--interval/--ratelimit/--rps)
// pehle se trusted nahi the -- wahi sach pin hai taaki
// kal koi generic synonym jode to test toote.
func TestNext15AliasWrapperInventedFlagsRefuse(t *testing.T) {
	cases := []struct {
		name string
		argv []string
	}{
		{"jwt-tool hyphen delay", []string{"jwt-tool", "--delay", "1000", "https://lab.example.test"}},
		{"jwt_tool.py delay", []string{"jwt_tool.py", "--delay", "1000", "https://lab.example.test"}},
		{"dnsrecon.py delay", []string{"dnsrecon.py", "--delay", "1000", "-d", "lab.example.test"}},
		{"smuggler.py rate-limit", []string{"smuggler.py", "--rate-limit", "1", "-u", "https://lab.example.test"}},
		{"cewl.rb delay", []string{"cewl.rb", "--delay", "1000", "https://lab.example.test"}},
		{"joomscan.pl delay", []string{"joomscan.pl", "--delay", "1000", "-u", "https://lab.example.test"}},
		{"cloud-enum hyphen delay", []string{"cloud-enum", "--delay", "1000", "https://lab.example.test"}},
		{"python3 jwt_tool.py", []string{"python3", "jwt_tool.py", "--delay", "1000", "https://lab.example.test"}},
		{"python3 -m jwt_tool", []string{"python3", "-m", "jwt_tool", "--delay", "1000", "https://lab.example.test"}},
		{"python3 path smuggler.py", []string{"python3", "/opt/smuggler/smuggler.py", "--rate-limit", "1", "-u", "https://lab.example.test"}},
		{"ruby cewl.rb", []string{"ruby", "cewl.rb", "--delay", "1000", "https://lab.example.test"}},
		{"perl joomscan.pl", []string{"perl", "joomscan.pl", "--delay", "1000", "-u", "https://lab.example.test"}},
		{"wsl -d cewl", []string{"wsl", "-d", "Ubuntu", "cewl", "--delay", "1000", "https://lab.example.test"}},
		{"wsl -d -- testssl", []string{"wsl", "-d", "kali-linux", "--", "testssl", "--delay", "1000", "https://lab.example.test"}},
		{"wsl testssl rate-limit", []string{"wsl", "testssl", "--rate-limit", "1", "https://lab.example.test"}},
		{"bash -c cewl", []string{"bash", "-c", "cewl --delay 1000 https://lab.example.test"}},
		{"env cewl", []string{"env", "FOO=bar", "cewl", "--delay", "1000", "https://lab.example.test"}},
		{"timeout shortscan", []string{"timeout", "60", "shortscan", "--sleep", "1000", "https://lab.example.test"}},
		// Synonym flag naam generic derivation me trusted
		// nahi -- pin, taaki synonym jodne par proof lage.
		{"cewl wait synonym", []string{"cewl", "--wait", "1000", "https://lab.example.test"}},
		{"cewl interval synonym", []string{"cewl", "--interval", "1000", "https://lab.example.test"}},
		{"cewl ratelimit synonym", []string{"cewl", "--ratelimit", "1", "https://lab.example.test"}},
		{"cewl rps synonym", []string{"cewl", "--rps", "1", "https://lab.example.test"}},
		{"cewl concurrency only", []string{"cewl", "--concurrency", "1", "https://lab.example.test"}},
	}
	for _, tc := range cases {
		if hosts, rate, ok := BudgetFromArgv(tc.argv, ""); ok {
			t.Errorf("%s: derived hosts=%v rate=%d, want lease refuse (alias/wrapper invented flag)", tc.name, hosts, rate)
		}
	}
	// Invented flag wrapper argv me rewrite bhi nahi hota.
	out := RewriteArgvRate([]string{"python3", "jwt_tool.py", "--rate-limit", "9", "https://lab.example.test"}, 1)
	if out[3] != "9" {
		t.Errorf("wrapper invented rate flag rewritten: %v", out)
	}
	out = RewriteArgvRate([]string{"wsl", "cewl", "--delay", "1000", "https://lab.example.test"}, 1)
	if out[3] != "1000" {
		t.Errorf("wrapper invented delay rewritten: %v", out)
	}
}

// Positive controls: asal rate/pacing tool, covered
// few-shot shape, aur flag ke baad template-token naam
// NEXT15 guard se nahi rukte.
func TestNext15RealShapesStillDerive(t *testing.T) {
	accept := map[string][]string{
		"sslscan sleep real":       {"sslscan", "--sleep=200", "lab.example.test"},
		"testssl header covered":   {"testssl", "--jsonfile", "staged/out.json", "--quiet", "--warnings", "batch", "-h", "https://lab.example.test"},
		"sslyze reneg covered":     {"sslyze", "--quiet", "--json_out", "staged/out.json", "--slow_connection", "--reneg", "lab.example.test:443"},
		"nuclei rl template token": {"nuclei", "-u", "https://lab.example.test", "-rl", "1", "-t", "testssl"},
		"nuclei rl plain":          {"nuclei", "-u", "https://lab.example.test", "-rl", "1"},
	}
	for name, argv := range accept {
		hosts, rate, ok := BudgetFromArgv(argv, "")
		if !ok || len(hosts) != 1 || hosts[0] != "lab.example.test" || rate < 1 {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want derive", name, hosts, rate, ok)
		}
	}
}
