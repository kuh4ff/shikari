package core

import (
	"strings"
	"testing"
)

// NEXT31: glob round-2 / single-shot widen / synonym-
// code-load-count round-3-4 / abbrev trap refuse; seeded
// exact-tool exemption aur rate/pacing context ke honest
// shape derive (positive control).
func TestNext31TrapRefuse(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "whatweb --wait 1 " + url
	few := "testssl -h " + url
	single := "curl " + url
	refuse := []string{
		// Curl glob round-2 count-context me (lab proof).
		"curl https://lab.example.test/[a-z]",
		"curl https://lab.example.test/[a-e:2]",
		"curl https://lab.example.test/[1-10:2]",
		// Single-shot widening.
		"dig +trace lab.example.test",
		"dig +nssearch lab.example.test",
		"openssl s_client -connect lab.example.test:443 -reconnect",
		"ncat lab.example.test 443 --exec /tmp/script.sh",
		"ncat lab.example.test 443 -e /tmp/script.sh",
		"ncat lab.example.test 443 --sh-exec curl",
		"ncat lab.example.test 443 -c curl",
		"ncat lab.example.test 443 --lua-exec /tmp/s.lua",
		"ncat lab.example.test 443 --keep-open",
		"ncat lab.example.test 443 --max-conns 100",
		// Pacing parallelism synonym round-4.
		pacing + " --max-connections 50",
		pacing + " --connections 50",
		pacing + " --sockets 50",
		pacing + " --coroutines 50",
		pacing + " --tasks 50",
		pacing + " --async 50",
		pacing + " --multiprocess 50",
		pacing + " --cpu-count 50",
		pacing + " --agents 50",
		pacing + " --clients 50",
		pacing + " --sessions 50",
		pacing + " --max-concurrency 50",
		// Rate-override synonym round-4.
		rate + " --override-rate 100",
		rate + " --rate-override 100",
		rate + " --force-rate 100",
		rate + " --bypass-rate-limit",
		rate + " --ignore-rate-limit",
		rate + " --disable-throttling",
		// Code-load / config-home round-4.
		rate + " --plugin /tmp/p.so",
		rate + " --script /tmp/s.py",
		rate + " --module /tmp/m.py",
		rate + " --extension /tmp/e.so",
		rate + " --load /tmp/x",
		rate + " --require /tmp/x",
		rate + " --import /tmp/x",
		rate + " --exec /tmp/x.sh",
		rate + " --command /tmp/x.sh",
		rate + " --hook /tmp/x.sh",
		rate + " --home /tmp/home",
		rate + " --workdir /tmp/wd",
		// Count round-3 count-context me.
		single + " --repeat 100",
		few + " --iterations 100",
		few + " --rounds 100",
		few + " --passes 100",
		few + " --cycles 100",
		few + " --count 100",
		few + " --num 100",
		few + " --samples 100",
		few + " --full-scan",
		few + " --scan-all",
		few + " --deep",
		few + " --thorough",
		few + " --everything",
		few + " --all-checks",
		few + " --complete",
		few + " --max-urls 1000",
		// Abbrev round-2 (NEXT30 named baki).
		rate + " --no-lim",
		rate + " --optio /tmp/x",
		rate + " --unlimited-thread",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive rate=%d hosts=%v, want refuse: %q", r, hosts, a)
		}
	}
	// Rewrite trap argv ko chhuta nahi.
	argv := strings.Fields(rate + " --plugin /tmp/p.so")
	if out := RewriteArgvRate(argv, 1); strings.Join(out, " ") != strings.Join(argv, " ") {
		t.Errorf("rewrite trap argv badla: %v", out)
	}
}

func TestNext31PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	derive := []string{
		// Globoff literal / brace-step literal (lab).
		"curl -g https://lab.example.test/[a-z]",
		"curl https://lab.example.test/{1..10}",
		// Dig ek naam + type, multi-type ek query (lab).
		"dig lab.example.test A",
		"dig lab.example.test A AAAA MX",
		"dig +notrace lab.example.test A",
		// Openssl/ncat/whois seeded single shape.
		"openssl s_client -connect lab.example.test:443 -servername lab.example.test -showcerts",
		"ncat lab.example.test 443",
		"whois -I lab.example.test",
		"whois --no-recursion lab.example.test",
		// Rate pin global cap: pacing-par naam honest.
		"nuclei -u " + url + " -rl 1 --max-concurrency 50",
		"nuclei -u " + url + " -rl 1 --sessions 50",
		// Seeded exact-tool exemption (census).
		"nmap --max-rate 1 --script http-title lab.example.test",
		"getJS --url " + url + " --complete --output staged/out.json",
		// Count value-aware nominal ke andar.
		"curl " + url + " --repeat 1",
		"testssl -h " + url + " --max-urls 20",
		// Rate context me count token honest hai.
		"nuclei -u " + url + " -rl 1 --repeat 100",
		"nuclei -u " + url + " -rl 1 --deep",
		// --limit seeded cap abbrev exempt hai.
		"shodan search --limit 10 lab.example.test",
	}
	for _, a := range derive {
		argv := strings.Fields(a)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("refuse, want derive: %q", a)
		}
	}
}
