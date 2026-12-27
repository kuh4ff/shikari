package core

import (
	"strings"
	"testing"
)

// NEXT30: positional round-2 / bundle / count-synonym-
// config round-3 / dig multi trap refuse; seeded
// subcommand/value-flag/batch exemption aur rate/pacing
// context ke honest shape derive (positive control).
func TestNext30TrapRefuse(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "whatweb --wait 1 " + url
	few := "testssl -h " + url
	single := "curl " + url
	refuse := []string{
		// Positional round-2: boolean flag / bare shabd
		// ke baad pin Go parser padhta nahi (lab proof).
		"nuclei -silent " + url + " -rl 1",
		"nuclei -jsonl -duc " + url + " -rl 1",
		"whatweb -v " + url + " --wait 1",
		"sslscan --no-colour lab.example.test --sleep=200",
		"nuclei scan -u " + url + " -rl 1",
		"nuclei scan " + url + " -rl 1",
		"httpx scan -rl 1 -u " + url,
		"whatweb scan " + url + " --wait 1",
		"nuclei -u " + url + " scan -rl 1",
		"nuclei -silent scan -u " + url + " -rl 1",
		// Bundle count/config + follow/redirect.
		single + " -Ls",
		single + " -sSL",
		single + " --follow",
		few + " --follow",
		few + " --redirect",
		single + " -sK /tmp/curlrc",
		rate + " -sK /tmp/curlrc",
		"http --follow " + url,
		"http -F " + url,
		// Count round-2 count-context me.
		single + " --tries 100",
		single + " --tries=100",
		few + " --attempt 100",
		few + " --max-pages 1000",
		few + " --pages 100",
		few + " --spider",
		few + " --mirror",
		few + " --level 5",
		few + " --max-crawl-depth 9",
		few + " --crawl",
		few + " --recurse",
		few + " --timing-template 5",
		few + " --input-file staged/input.txt",
		few + " --targets-file staged/input.txt",
		// Dig multi-query / list / retry.
		"dig lab.example.test api.lab.example.test",
		"dig @1.1.1.1 lab.example.test api.lab.example.test",
		"dig -f/tmp/list.txt lab.example.test",
		"dig +retry=100 lab.example.test",
		"dig +tries=100 lab.example.test",
		// Synonym round-3 + unlimited suffix.
		rate + " --unlimited-threads",
		rate + " --unlimited-rate",
		rate + " --no-limit",
		rate + " --nolimit",
		rate + " --limitless",
		rate + " --uncapped",
		rate + " --max-speed 100",
		rate + " --full-speed",
		pacing + " --unlimited-workers",
		rate + " --qps-limit 100",
		rate + " --rps-limit 100",
		rate + " --per-second-limit 100",
		rate + " --rate-per-min 6000",
		rate + " --max-qps 100",
		rate + " --min-interval 0",
		rate + " --request-interval 0",
		rate + " --send-rate 100",
		rate + " --simultaneous 50",
		rate + " --inflight 50",
		rate + " --in-flight 50",
		rate + " --fanout 50",
		pacing + " --batch 50",
		// Config round-3.
		rate + " --rc /tmp/x",
		rate + " --ini /tmp/x.ini",
		rate + " --yaml /tmp/x.yaml",
		rate + " --toml /tmp/x.toml",
		rate + " --options /tmp/x",
		rate + " --opts /tmp/x",
		rate + " --flags /tmp/x",
		rate + " --args-file /tmp/x",
		rate + " --envfile /tmp/x",
		rate + " --dotenv /tmp/x",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive rate=%d hosts=%v, want refuse: %q", r, hosts, a)
		}
	}
	// Rewrite trap argv ko chhuta nahi.
	argv := strings.Fields("nuclei -silent " + url + " -rl 1")
	if out := RewriteArgvRate(argv, 1); strings.Join(out, " ") != strings.Join(argv, " ") {
		t.Errorf("rewrite trap argv badla: %v", out)
	}
}

func TestNext30PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	derive := []string{
		// Boolean flag ke baad value-flag URL: pin asal hai.
		"nuclei -silent -u " + url + " -rl 1",
		// Seeded subcommand jodi pin ke saath.
		"dalfox url " + url + " --delay 500",
		"gobuster dir -u " + url + " --delay 400ms",
		"kr brute " + url + " --delay 600ms",
		"subzy run --target lab.example.test --concurrency 1",
		"amass enum -d lab.example.test -rl 1",
		"schemathesis run " + url + " --delay 500",
		"wpprobe scan -u " + url + " --delay 500",
		// Value-flag URL/word seeded shape.
		"gospider -s " + url + " -k 1",
		"whatweb --wait=0.2 " + url,
		"sslscan --no-colour --sleep=200 lab.example.test",
		// --batch/--level seeded pacing context.
		"sqlmap -u " + url + " --batch --level=1 --delay=1",
		// Rate/pacing context me count token honest hai.
		"nuclei -u " + url + " -rl 1 --tries 100",
		"nuclei -u " + url + " -rl 1 --input-file staged/input.txt",
		"whatweb --wait 1 " + url + " --follow",
		// Timing rate context me honest named hai.
		"nmap -T5 --max-rate 1 lab.example.test",
		"nuclei -u " + url + " -rl 1 --timing-template 5",
		// Dig ek naam + type seeded shape.
		"dig +noall +answer lab.example.test A",
		"dig @8.8.8.8 +noall +answer lab.example.test CNAME",
		"dig lab.example.test",
		// Double target rate context me dono host reserve.
		"nuclei -u " + url + " -u https://api.lab.example.test -rl 1",
	}
	for _, a := range derive {
		argv := strings.Fields(a)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("refuse, want derive: %q", a)
		}
	}
}
