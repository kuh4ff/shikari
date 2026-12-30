package core

import (
	"strings"
	"testing"
)

// NEXT34 lease lane: wrapper/positional-host/host-value-
// separator/synonym-round6/code-load-round6/daemon-
// round2/redirect/count-round2/dot-plus/abbrev-round5/
// env-round2 trap refuse proof, positive control ke
// saath (evidence tool_budget_next34.go header me).
func TestNext34TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	refuse := []string{
		// Wrapper argv0 round-2.
		"nohup nuclei -u " + url + " -rl 1",
		"setsid nuclei -u " + url + " -rl 1",
		"nice nuclei -u " + url + " -rl 1",
		"sudo nuclei -u " + url + " -rl 1",
		"doas nuclei -u " + url + " -rl 1",
		"ionice nuclei -u " + url + " -rl 1",
		// Positional bare host reserve set ke bahar.
		rate + " other.example.test",
		pacing + " other.example.test",
		count + " other.example.test",
		count + " 127.0.0.1:18099/b",
		rate + " other.example.test/path",
		rate + " other.example.test:8080/path",
		// Host-value separator/userinfo round.
		rate + " --endpoint user@other.example.test",
		rate + " --endpoint other.example.test#frag",
		rate + " --endpoint other.example.test?x=1",
		rate + " --endpoint other.example.test;api.example.test",
		rate + " --endpoint other.example.test|api.example.test",
		rate + " --endpoint=//other.example.test/path",
		rate + " --endpoints other.example.test",
		rate + " --endpoint lab.example.test;api.example.test",
		// Rate synonym round-6 + per-second suffix.
		rate + " --reqs-per-sec 100",
		pacing + " --hits-per-second 100",
		count + " --bandwidth 100",
		rate + " --bwlimit 100",
		pacing + " --rate-limiting 100",
		rate + " --gap 0",
		pacing + " --spacing 0",
		pacing + " --jitter 1000",
		pacing + " --min-wait 0",
		rate + " --max-wait 0",
		rate + " --req-per-second 100",
		pacing + " --checks-per-minute 100",
		// Pacing parallelism round-6.
		pacing + " --connection-pool 50",
		pacing + " --parallelism 50",
		pacing + " --max-parallel 50",
		pacing + " --thread-count 50",
		pacing + " --worker-num 50",
		pacing + " --max-inflight 50",
		pacing + " --degree 50",
		// Code-load round-6.
		rate + " --preload /tmp/x",
		pacing + " --eval code",
		count + " --execute code",
		rate + " --callback /tmp/x",
		pacing + " --handler /tmp/x",
		rate + " --middleware /tmp/x",
		count + " --addon /tmp/x",
		rate + " --addons /tmp/x",
		pacing + " --bootstrap /tmp/x",
		rate + " --startup /tmp/x",
		count + " --init /tmp/x",
		rate + " --entry /tmp/x",
		pacing + " --settings-file /tmp/x",
		rate + " --profile-dir /tmp/x",
		count + " --conf-file /tmp/x",
		rate + " --ini-file /tmp/x",
		pacing + " --curlrc /tmp/x",
		// Daemon round-2.
		rate + " --cron",
		pacing + " --periodic",
		count + " --poll",
		rate + " --polling",
		pacing + " --recurring",
		count + " --timer",
		rate + " --repeat-every 1",
		pacing + " --repeat-every 1",
		// Redirect host-widening.
		rate + " --follow-redirects",
		pacing + " --follow-redirect",
		count + " --allow-redirects",
		rate + " --redirects 5",
		pacing + " --max-redirects 5",
		// Count synonym round-2 (sirf count context).
		count + " --brute-force",
		count + " --fuzz",
		count + " --enumerate",
		count + " --expand",
		count + " --ports 1-1000",
		count + " --port-list /tmp/x",
		count + " --paths /tmp/x",
		count + " --routes /tmp/x",
		count + " --params /tmp/x",
		count + " --methods GET,POST,PUT",
		count + " --users /tmp/x",
		count + " --passwords /tmp/x",
		count + " --credentials /tmp/x",
		count + " --corpus /tmp/x",
		count + " --mutations 100",
		count + " --variants 100",
		count + " --seeds 5",
		// Dot/plus flag form.
		rate + " --global.rate=100",
		pacing + " --rate.limit=100",
		count + " --options.file=/tmp/x",
		rate + " +options=/tmp/x",
		pacing + " +daemon",
		count + " +plugin=/tmp/x",
		// Abbrev round-5 double 1 / single 2 + naya body.
		rate + " --o /tmp/x",
		pacing + " --e /tmp/x",
		count + " --f",
		rate + " -op /tmp/x",
		pacing + " -pl /tmp/x",
		count + " -prel /tmp/x",
		rate + " --prel /tmp/x",
		pacing + " --follo",
		count + " --mutat 100",
		// Env code-load round-2.
		rate + " BASH_ENV=/tmp/x",
		pacing + " ENV=/tmp/x",
		count + " ZDOTDIR=/tmp/x",
		rate + " NODE_PATH=/tmp/x",
		pacing + " CLASSPATH=/tmp/x",
		count + " PERL5DB=/tmp/x",
		rate + " PYTHONBREAKPOINT=/tmp/x",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive hosts=%v rate=%d, want refuse: %q",
				hosts, r, a)
		}
	}
	// Rewrite/pacing hook pin: trap argv rewrite nahi
	// hota, pacing derivation bhi refuse karti hai.
	trap := strings.Fields(rate + " --reqs-per-sec 100")
	if out := RewriteArgvRate(trap, 1); strings.Join(out, " ") != strings.Join(trap, " ") {
		t.Errorf("trap argv rewrite hua: %v", out)
	}
	if _, ok := pacingRateFromArgv("sometool",
		strings.Fields(pacing+" --connection-pool 50")); ok {
		t.Errorf("pacing trap derive, want refuse")
	}
}

func TestNext34PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	derive := []string{
		// Duplicate pin max over-reserve honest hai.
		rate + " -rl 100",
		// Userinfo URL dono host reserve honest hai.
		rate + " https://lab.example.test@other.example.test/",
		// Wahi host positional/endpoint honest hai.
		rate + " lab.example.test",
		count + " lab.example.test",
		rate + " --endpoint lab.example.test",
		// Positional target hi asal hai (reserved khaali).
		"nmap --max-rate 1 lab.example.test",
		// Rate/pacing cap ke andar count honest hai.
		rate + " --mutations 100",
		pacing + " --mutations 100",
		rate + " --fuzz",
		pacing + " --enumerate all",
		rate + " --connection-pool 50",
		// Multiplier value<=1 nominal ke andar hai.
		count + " --mutations 1",
		count + " --seeds 1",
		// Seeded exact/body exemption census se.
		rate + " --disable-redirects",
		count + " --seed 42",
		rate + " -ac",
		rate + " -en x",
		pacing + " -cl 50",
		// Named baki trap nahi hai.
		rate + " /config:/tmp/x",
		rate + " SSL_CERT_FILE=/tmp/x",
		count + " -",
		rate + " --insecure",
		// Env value position honest hai.
		rate + " -H BASH_ENV=/tmp/x",
	}
	for _, a := range derive {
		argv := strings.Fields(a)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("refuse, want derive: %q", a)
		}
	}
}
