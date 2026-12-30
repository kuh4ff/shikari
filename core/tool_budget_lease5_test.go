package core

// Lease next5 lane (26 Dec 2026): zaproxy ratelimit
// config + gowitness bounded-stdin accept/refuse proof.
// Gate/approve derivation se kabhi unlock nahi hota --
// ye sirf lease slice hai.

import (
	"strings"
	"testing"
)

func zapArgv(rps string) []string {
	return []string{"zaproxy", "-cmd",
		"-config", "scanner.threadPerHost=1",
		"-config", "network.ratelimit.rules.rule.description=shikari",
		"-config", "network.ratelimit.rules.rule.enabled=true",
		"-config", "network.ratelimit.rules.rule.matchString=lab.example.test",
		"-config", "network.ratelimit.rules.rule.matchRegex=false",
		"-config", "network.ratelimit.rules.rule.requestsPerSecond=" + rps,
		"-quickurl", "https://lab.example.test",
		"-quickout", "staged/out.json"}
}

func TestLeaseNext5Shapes(t *testing.T) {
	accept := []struct {
		name  string
		argv  []string
		stdin string
		rate  int
	}{
		{"zaproxy rps5", zapArgv("5"), "", 5},
		{"zaproxy rps1", zapArgv("1"), "", 1},
		{"gowitness stdin 2 url",
			[]string{"gowitness", "scan", "file", "-f", "-",
				"--screenshot-path", "staged/out.json", "--threads", "1"},
			"https://a.example.test/\nhttps://b.example.test/\n", 1},
		{"gowitness stdin 10 bare host = 20 loads",
			[]string{"gowitness", "scan", "file", "-f", "-",
				"--screenshot-path", "staged/out.json", "--threads", "1"},
			strings.Repeat("a.example.test\n", 10), 1},
	}
	for _, tc := range accept {
		hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin)
		if !ok || rate != tc.rate || len(hosts) == 0 {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want rate %d",
				tc.name, hosts, rate, ok, tc.rate)
		}
	}
	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		// Purana shape: threadPerHost akela rate nahi.
		{"zaproxy no ratelimit", []string{"zaproxy", "-cmd",
			"-config", "scanner.threadPerHost=1",
			"-quickurl", "https://lab.example.test",
			"-quickout", "staged/out.json"}, ""},
		{"zaproxy rps 6 over cap", zapArgv("6"), ""},
		{"zaproxy rps 0", zapArgv("0"), ""},
		// matchString dusra host: rule target par lagta hi nahi.
		{"zaproxy match mismatch", func() []string {
			a := zapArgv("5")
			for i, v := range a {
				if strings.Contains(v, "matchString=") {
					a[i] = "network.ratelimit.rules.rule.matchString=other.example.test"
				}
			}
			return a
		}(), ""},
		{"zaproxy disabled rule", func() []string {
			a := zapArgv("5")
			for i, v := range a {
				if strings.Contains(v, "enabled=") {
					a[i] = "network.ratelimit.rules.rule.enabled=false"
				}
			}
			return a
		}(), ""},
		{"zaproxy regex match", func() []string {
			a := zapArgv("5")
			for i, v := range a {
				if strings.Contains(v, "matchRegex=") {
					a[i] = "network.ratelimit.rules.rule.matchRegex=true"
				}
			}
			return a
		}(), ""},
		// Proxy config widening refuse.
		{"zaproxy proxy config", append(zapArgv("5"),
			"-config", "network.connection.httpProxy.enabled=true"), ""},
		{"zaproxy groupBy unproven", append(zapArgv("5"),
			"-config", "network.ratelimit.rules.rule.groupBy=host"), ""},
		{"zaproxy duplicate rps", append(zapArgv("5"),
			"-config", "network.ratelimit.rules.rule.requestsPerSecond=1"), ""},
		{"zaproxy autorun", append(zapArgv("5"),
			"-autorun", "plan.yaml"), ""},
		// gowitness: file path content nahi dikhta.
		{"gowitness file path", []string{"gowitness", "scan", "file",
			"-f", "staged/input.txt", "--screenshot-path",
			"staged/out.json", "--threads", "1"},
			"https://a.example.test/\n"},
		{"gowitness threads absent", []string{"gowitness", "scan",
			"file", "-f", "-", "--screenshot-path", "staged/out.json"},
			"https://a.example.test/\n"},
		{"gowitness threads 2", []string{"gowitness", "scan", "file",
			"-f", "-", "--screenshot-path", "staged/out.json",
			"--threads", "2"}, "https://a.example.test/\n"},
		{"gowitness port widening", []string{"gowitness", "scan",
			"file", "-f", "-", "--screenshot-path", "staged/out.json",
			"--threads", "1", "--port", "8080"},
			"https://a.example.test/\n"},
		{"gowitness 21 url over bound", []string{"gowitness", "scan",
			"file", "-f", "-", "--screenshot-path", "staged/out.json",
			"--threads", "1"},
			strings.Repeat("https://a.example.test/\n", 21)},
		{"gowitness 11 bare host = 22 loads", []string{"gowitness",
			"scan", "file", "-f", "-", "--screenshot-path",
			"staged/out.json", "--threads", "1"},
			strings.Repeat("a.example.test\n", 11)},
		{"gowitness empty stdin", []string{"gowitness", "scan",
			"file", "-f", "-", "--screenshot-path", "staged/out.json",
			"--threads", "1"}, ""},
		// Named baki: count/host bound proven nahi.
		{"joomscan default 312 lab", []string{"joomscan", "-u",
			"https://lab.example.test"}, ""},
		{"dnsrecon zonewalk NEXT147 HF", []string{"dnsrecon", "-d",
			"lab.example.test", "--threads", "1", "-t", "zonewalk"}, ""},
		{"nextr4y asset scaling", []string{"nextr4y", "scan", "-f",
			"json", "-o", "staged/out.json",
			"https://lab.example.test"}, ""},
	}
	for _, tc := range refuse {
		if hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived lease hosts=%v rate=%d, want named lease-uncovered",
				tc.name, hosts, rate)
		}
	}
	// Partial grant rewrite: rps grant par aaye.
	out := RewriteArgvRate(zapArgv("5"), 2)
	joined := strings.Join(out, " ")
	if !strings.Contains(joined,
		"network.ratelimit.rules.rule.requestsPerSecond=2") {
		t.Errorf("rewrite grant: %q", joined)
	}
	if strings.Contains(joined, "requestsPerSecond=5") {
		t.Errorf("rewrite grant purana rps bacha: %q", joined)
	}
}
