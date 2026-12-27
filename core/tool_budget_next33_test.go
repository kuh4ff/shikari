package core

import (
	"fmt"
	"strings"
	"testing"
)

// NEXT33 lease lane: suffix/negation/pacing-par-round5/
// code-load-concat/daemon/host-widening/abbrev-round4/
// colon-plus/count/env-code-load trap + host truncation
// refuse proof, positive control ke saath (evidence
// tool_budget_next33.go header me).
func TestNext33TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	refuse := []string{
		// Suffix *-rate/*-delay/*-multiplier har context.
		rate + " --global-rate 100",
		rate + " --min-rate 100",
		pacing + " --scan-rate 100",
		count + " --packet-rate 100",
		rate + " --max-delay 0",
		pacing + " --scan-delay 0",
		count + " --initial-delay 0",
		rate + " --rate-multiplier 100",
		pacing + " --worker-multiplier 50",
		rate + " --rate-v2 100",
		// Suffix threads/concurrency/workers pacing me.
		pacing + " --total-threads 50",
		pacing + " --worker-threads 50",
		pacing + " --total-concurrency 50",
		pacing + " --per-host-concurrency 50",
		pacing + " --total-workers 50",
		// Negation/speed synonym.
		rate + " --disable-delay",
		pacing + " --skip-delay",
		count + " --no-sleep",
		rate + " --no-wait",
		pacing + " --without-delay",
		rate + " --enable-turbo",
		pacing + " --quick",
		count + " --accelerate",
		rate + " --quota 100",
		pacing + " --max-per-second 100",
		// Pacing parallelism round-5.
		pacing + " --worker-pool 50",
		pacing + " --thread-pool 50",
		pacing + " --queue-size 50",
		pacing + " --shards 50",
		pacing + " --goroutines 50",
		pacing + " --subprocesses 50",
		pacing + " --semaphore 50",
		pacing + " --fibers 50",
		// Code-load synonym + concat/digit.
		rate + " --shell /bin/sh",
		pacing + " --interpreter /usr/bin/python3",
		count + " --executable /tmp/x",
		rate + " --binary /tmp/x",
		rate + " --bin /tmp/x",
		pacing + " --editor /tmp/x",
		rate + " --chrome-path /tmp/x",
		count + " --argfile /tmp/x",
		rate + " --response-file /tmp/x",
		pacing + " --chdir /tmp/x",
		rate + " --data-dir /tmp/x",
		rate + " --pluginDir /tmp/x",
		pacing + " --scriptpath /tmp/x",
		count + " --modulePath /tmp/x",
		count + " --templateDir /tmp/x",
		rate + " --optionsFile /tmp/x",
		pacing + " --homeDir /tmp/x",
		rate + " --plugin2 /tmp/x",
		count + " --template2 /tmp/x",
		// Daemon/watch/loop.
		rate + " --daemon",
		pacing + " --background",
		count + " --detach",
		rate + " --watch",
		pacing + " --loop",
		count + " --forever",
		rate + " --monitor",
		pacing + " --serve",
		count + " --listen",
		rate + " --every 1",
		// Host-widening bare value.
		rate + " -target other.example.test",
		pacing + " --hostname other.example.test",
		count + " --endpoint other.example.test",
		rate + " --base-url other.example.test",
		pacing + " --address other.example.test",
		rate + " --domains other.example.test",
		count + " --url other.example.test",
		rate + " --targets other.example.test,api.example.test",
		rate + " --host other.example.test/path",
		pacing + " -d other.example.test/path",
		count + " //other.example.test/path",
		rate + " https:other.example.test",
		rate + " -u https://lab.example.test,https://other.example.test",
		// Abbrev round-4 double-dash 2-akshar.
		rate + " --op /tmp/x",
		pacing + " --no",
		count + " --un",
		rate + " --pl /tmp/x",
		count + " --te /tmp/x",
		pacing + " --ho /tmp/x",
		rate + " --in /tmp/x",
		// Abbrev single-dash >=3.
		rate + " -opti /tmp/x",
		pacing + " -plug /tmp/x",
		count + " -templ /tmp/x",
		rate + " -no-l",
		pacing + " -hom /tmp/x",
		rate + " -overr 100",
		// Colon/plus pin round.
		rate + " --rate:100",
		pacing + " --worker:50",
		count + " --workers:50",
		rate + " --max-threads:50",
		pacing + " +worker=50",
		// Count synonym sirf count context me.
		count + " --page-limit 1000",
		count + " --scan-count 1000",
		count + " --request-count 1000",
		count + " --total-requests 1000",
		count + " --checks 1000",
		count + " --probes 1000",
		count + " --payload-count 1000",
		count + " --max-checks 1000",
		// Env code-load assignment.
		rate + " LD_PRELOAD=/tmp/x.so",
		pacing + " NODE_OPTIONS=--require=/tmp/x.js",
		count + " RUBYOPT=-r/tmp/x",
		rate + " PYTHONPATH=/tmp/x",
		pacing + " OPENSSL_CONF=/tmp/x.cnf",
		count + " PATH=/tmp/x",
		rate + " DYLD_INSERT_LIBRARIES=/tmp/x.dylib",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive, want refuse: %q hosts=%v rate=%d", a, hosts, r)
		}
	}
	// Host truncation: 501 distinct URL / 600 stdin host.
	argv := []string{"nuclei", "-rl", "1"}
	for i := 0; i < 501; i++ {
		argv = append(argv, "-u",
			fmt.Sprintf("https://h%d.example.test", i))
	}
	if _, _, ok := BudgetFromArgv(argv, ""); ok {
		t.Errorf("501 distinct URL derive, want refuse")
	}
	var sb strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&sb, "h%d.example.test\n", i)
	}
	if _, _, ok := BudgetFromArgv(
		strings.Fields(rate), sb.String()); ok {
		t.Errorf("600 stdin host derive, want refuse")
	}
	// Rewrite/pacing hook pin: trap argv rewrite nahi
	// hota, pacing derivation bhi refuse karti hai.
	trap := strings.Fields(rate + " --global-rate 100")
	if out := RewriteArgvRate(trap, 1); strings.Join(out, " ") != strings.Join(trap, " ") {
		t.Errorf("trap argv rewrite hua: %v", out)
	}
	if _, ok := pacingRateFromArgv("sometool",
		strings.Fields(pacing+" --worker-pool 50")); ok {
		t.Errorf("pacing trap derive, want refuse")
	}
}

func TestNext33PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	derive := []string{
		// Rate cap ke andar pacing-par/count honest hai.
		rate + " --total-threads 50",
		rate + " --worker-pool 50",
		rate + " --page-limit 1000",
		rate + " --templateDir /tmp/x",
		pacing + " --templateDir /tmp/x",
		pacing + " --scan-count 1000",
		// Count nominal ke andar value-aware exempt.
		count + " --page-limit 20",
		count + " --checks 20",
		count + " --repeat 1",
		count + " --repea 1",
		// Seeded exact-tool/body exemption census se.
		"findomain -t lab.example.test -q --lightweight-threads 5",
		"wafme0w -t " + url + " -c 1 --rate 5 --per-origin-rate 5 --max-requests 5",
		"xsstrike -u " + url + " --skip --skip-dom -t 1 -d 1",
		"nmap --max-rate 1 --script http-title lab.example.test",
		"getJS --url " + url + " --complete --output staged/out.json",
		// Same-host bare value reserve pehle se hai.
		pacing + " -target lab.example.test",
		rate + " --endpoint lab.example.test",
		// URL value counted hai, honest hai.
		rate + " --url https://other.example.test",
		rate + " --endpoint https://other.example.test",
		// Same-host comma URL seeded shape.
		"jsubfinder -u https://lab.example.test/,https://lab.example.test/a -rl 1",
		// Generic named baki trap nahi hai.
		rate + " --cap 100",
		rate + " --file /tmp/x",
		rate + " --proxy 127.0.0.1:8080",
		count + " --http2",
		// Env value position / benign env honest hai.
		"env -i nuclei -u " + url + " -rl 1",
		rate + " FOO=1",
	}
	for _, a := range derive {
		argv := strings.Fields(a)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("refuse, want derive: %q", a)
		}
	}
	// 500 distinct host bound ke andar derive hota hai,
	// same-host stdin repeat bhi honest hai.
	argv := []string{"nuclei", "-rl", "1"}
	for i := 0; i < 500; i++ {
		argv = append(argv, "-u",
			fmt.Sprintf("https://h%d.example.test", i))
	}
	if hosts, _, ok := BudgetFromArgv(argv, ""); !ok || len(hosts) != 500 {
		t.Errorf("500 distinct URL: hosts=%d ok=%v, want 500/true", len(hosts), ok)
	}
	// Seeded puredns --bin shape stdin host ke saath.
	if _, _, ok := BudgetFromArgv([]string{
		"puredns", "resolve", "staged/input.txt", "-q",
		"-r", "staged/resolvers.txt", "--bin", "massdns",
		"--rate-limit", "5", "--rate-limit-trusted", "5",
	}, "lab.example.test\n"); !ok {
		t.Errorf("puredns seeded --bin shape refuse, want derive")
	}
	if _, _, ok := BudgetFromArgv(strings.Fields(rate),
		strings.Repeat("lab.example.test\n", 600)); !ok {
		t.Errorf("same-host stdin repeat refuse, want derive")
	}
}
