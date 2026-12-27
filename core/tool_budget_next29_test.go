package core

import (
	"strings"
	"testing"
)

// NEXT29: count-multiplier / synonym-config round-2 /
// positional-pin / wrapper round-3 / argfile-bare trap
// refuse; seeded value-aware exemption aur rate/pacing
// context ke honest shape derive (positive control).
func TestNext29TrapRefuse(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "whatweb --wait 1 " + url
	few := "testssl -h " + url
	single := "curl " + url
	refuse := []string{
		// Count-multiplier count-context me.
		single + " --retry 100",
		single + " -retries 100",
		few + " --attempts 100",
		single + " --max-redirs 50",
		single + " -L",
		single + " --location",
		single + " --follow-redirects",
		few + " --depth 10",
		few + " --recursive",
		few + " --limit 10000",
		few + " --batch-size 1000",
		"curl https://lab.example.test/[1-100]",
		"curl https://lab.example.test/{a,b,c}",
		single + " --next https://api.lab.example.test",
		// Synonym round-2 pin ke saath.
		rate + " --num-threads 50",
		rate + " --max-workers 50",
		pacing + " --worker-count 50",
		rate + " --processes 50",
		rate + " --req-rate 100",
		rate + " --throughput 100",
		rate + " --tps 100",
		rate + " --requests-per-minute 6000",
		rate + " --burst 1000",
		rate + " --job 50",
		rate + " --no-delay",
		rate + " --no-rate-limit",
		rate + " --unlimited",
		rate + " --delay-ms 0",
		rate + " --interval-ms 0",
		rate + " --cooldown-ms 0",
		rate + " --jobs-count 50",
		rate + " --parallel-max 50",
		pacing + " --wait-ms 0",
		// Config round-2 pin ke saath.
		rate + " --configfile /tmp/x.ini",
		rate + " --conf /tmp/x.ini",
		rate + " --settings /tmp/x.ini",
		rate + " --profile /tmp/x.ini",
		rate + " --preset /tmp/x.ini",
		rate + " --rcfile /tmp/x.ini",
		rate + " --set rate=100",
		rate + " --define rate=100",
		rate + " --env RATE=100",
		rate + " -env RATE=100",
		single + " -K /tmp/curlrc",
		single + " -K/tmp/curlrc",
		// Positional-ke-baad pin (Go flag stop).
		"nuclei " + url + " -rl 1",
		"whatweb " + url + " --wait 1",
		"sslscan lab.example.test --sleep=200",
		// Wrapper round-3 peeche no-rate tool.
		"setpriv --reuid=1 cewl --delay 1000 " + url,
		"python3.12 -m cewl --delay 1000 " + url,
		"java -jar /tmp/x.jar cewl --delay 1000 " + url,
		// Bare argfile / colon / +flag / env positional.
		rate + " @args",
		rate + " @-",
		rate + " -rl:100",
		rate + " --rl 100",
		pacing + " --wait:0",
		rate + " +rl 100",
		rate + " /rl 100",
		rate + " RATE_LIMIT=100",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive rate=%d hosts=%v, want refuse: %q", r, hosts, a)
		}
	}
	// Rewrite trap argv ko chhuta nahi.
	argv := strings.Fields(rate + " --num-threads 50")
	if out := RewriteArgvRate(argv, 1); strings.Join(out, " ") != strings.Join(argv, " ") {
		t.Errorf("rewrite trap argv badla: %v", out)
	}
}

func TestNext29PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	derive := []struct {
		argv  string
		stdin string
	}{
		// Rate/pacing context me count token honest hai:
		// cap/delay har request par lagta hai.
		{"nuclei -u " + url + " -rl 1 --retries 100", ""},
		{"nuclei -u " + url + " -rl 1 --depth 10", ""},
		{"whatweb --wait 1 " + url + " --max-redirs 50", ""},
		{"feroxbuster -u " + url + " -L 1 --rate-limit 2", ""},
		// Seeded value-aware exemption.
		{"cdncheck -i lab.example.test -silent -jsonl -duc -retry 1", ""},
		{"curl -sS --max-redirs 5 " + url, ""},
		{"curl -sS --max-redirs 0 " + url, ""},
		{"shodan search --limit 20 lab.example.test", ""},
		{"alterx -silent -limit 20000", "lab.example.test\n"},
		// Pin-first seeded order, flag-value positional
		// nahi hai.
		{"nuclei -u " + url + " -rl 1", ""},
		{"whatweb --wait 1 " + url, ""},
		{"sslscan --sleep=200 lab.example.test", ""},
		{"subzy run --target lab.example.test --concurrency 1", ""},
		// Subcommand parser seeded shape: pin subcommand
		// ke baad bhi asal hai (dalfox/gobuster/kr).
		{"dalfox url " + url + " --worker 2 --delay 500", ""},
		{"gobuster dir -u " + url + " -t 2 --delay 400ms", ""},
		{"kr brute " + url + " -x 3 -j 1 --delay 600ms", ""},
		// dig resolver dot wala, globoff literal,
		// benign env, zaproxy -config value.
		{"dig @1.1.1.1 lab.example.test", ""},
		{"curl -g https://lab.example.test/[1-100]", ""},
		{"nuclei -u " + url + " -rl 1 FOO=1", ""},
		{"zaproxy -cmd -config scanner.threadPerHost=1 -config network.ratelimit.rules.rule.description=shikari -config network.ratelimit.rules.rule.enabled=true -config network.ratelimit.rules.rule.matchString=lab.example.test -config network.ratelimit.rules.rule.matchRegex=false -config network.ratelimit.rules.rule.requestsPerSecond=5 -quickurl " + url + " -quickout staged/out.json", ""},
		// Bounded-stdin seeded shape waisa hi.
		{"hakrawler -t 1 -d 1", url + "\n"},
		{"shuffledns -d lab.example.test -mode resolve -t 1 -retries 1 -wt 1", "lab.example.test\n"},
	}
	for _, tc := range derive {
		argv := strings.Fields(tc.argv)
		if _, _, ok := BudgetFromArgv(argv, tc.stdin); !ok {
			t.Errorf("refuse, want derive: %q stdin=%q", tc.argv, tc.stdin)
		}
	}
}
