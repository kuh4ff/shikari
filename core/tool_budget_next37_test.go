package core

import (
	"strings"
	"testing"
)

// NEXT37 lease lane: wrapper-round5/rate-synonym-round8/
// expansion/multiplier/parallelism-round8/daemon-round5/
// negation-round3/list-file-round2/code-load-round8/
// count-round3/host-value-round3/header/env-round5/
// dotted-aton/flag-syntax/stdin-round3/abbrev-round8
// trap refuse proof, positive control ke saath
// (evidence tool_budget_next37.go header me).
func TestNext37TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	refuse := []string{
		// Wrapper argv0 round-5.
		"busybox nuclei -u " + url + " -rl 1",
		"timeout 5 nuclei -u " + url + " -rl 1",
		"chrt nuclei -u " + url + " -rl 1",
		"taskset nuclei -u " + url + " -rl 1",
		"stdbuf nuclei -u " + url + " -rl 1",
		"script nuclei -u " + url + " -rl 1",
		"env nuclei -u " + url + " -rl 1",
		// Rate synonym round-8.
		rate + " --throttling 100",
		pacing + " --allowance 100",
		count + " --token-bucket 100",
		rate + " --drip 100",
		pacing + " --slowdown 100",
		count + " --bandwidth-limit 100",
		// Expansion round.
		rate + " --spider",
		pacing + " --recursive",
		rate + " --recurse",
		count + " --follow-links",
		rate + " --extract-links",
		pacing + " --sitemap",
		count + " --robots",
		rate + " --discover",
		pacing + " --expand",
		count + " --expansion",
		rate + " --payload-file /tmp/x",
		// Multiplier round, bina rate pin (pacing/count).
		pacing + " --max-retries 100",
		pacing + " --attempts 100",
		count + " --max-attempts 100",
		pacing + " --tries 100",
		count + " --resend 100",
		pacing + " --replay 100",
		pacing + " --replay-count 100",
		count + " --duplicate 100",
		pacing + " --mirror-request",
		count + " --shadow",
		pacing + " --tee",
		pacing + " --brute",
		pacing + " --bruteforce",
		pacing + " --fuzz",
		pacing + " --dictionary /tmp/x",
		pacing + " --payloads /tmp/x",
		count + " --injection-points 100",
		// Parallelism round-8, bina rate pin.
		pacing + " --outstanding 100",
		count + " --sockets 100",
		count + " --connections 100",
		pacing + " --streams 100",
		count + " --lanes 100",
		count + " --shards 100",
		count + " --replicas 100",
		count + " --children 100",
		count + " --agents 100",
		pacing + " --max-jobs 100",
		count + " --num-workers 100",
		count + " --worker-pool 100",
		// Daemon/duration/loop round-5.
		rate + " --duration 100",
		pacing + " --runtime 100",
		count + " --until 100",
		rate + " --deadline 100",
		pacing + " --infinite",
		count + " --endless",
		rate + " --loop-count 100",
		pacing + " --iterations 100",
		rate + " --rounds 100",
		pacing + " --passes 100",
		count + " --epochs 100",
		rate + " --cycles 100",
		pacing + " --sweeps 100",
		count + " --times 100",
		rate + " --factor 100",
		pacing + " --scale 100",
		count + " --amplification 100",
		rate + " --cycle",
		pacing + " --sweep",
		// Negation round-3.
		rate + " --unthrottled",
		pacing + " --faster",
		count + " --boost",
		rate + " --overdrive",
		pacing + " --instant",
		count + " --immediate",
		// List-file round-2.
		rate + " --url-list /tmp/x",
		pacing + " --host-list /tmp/x",
		rate + " --target-list /tmp/x",
		pacing + " --urls-file /tmp/x",
		rate + " --hosts-file /tmp/x",
		pacing + " --input-urls /tmp/x",
		count + " --seed-list /tmp/x",
		rate + " --seeds-file /tmp/x",
		pacing + " --wordlist-file /tmp/x",
		count + " --dict-file /tmp/x",
		rate + " --payload-list /tmp/x",
		pacing + " --stdin-list",
		count + " --pipe-input",
		// Code-load/hook round-8.
		rate + " --preferences /tmp/x",
		pacing + " --shell-command /tmp/x",
		count + " --pre-hook /tmp/x",
		rate + " --post-hook /tmp/x",
		pacing + " --on-start /tmp/x",
		count + " --on-complete /tmp/x",
		rate + " --external /tmp/x",
		pacing + " --library /tmp/x",
		count + " --lib /tmp/x",
		rate + " --jar /tmp/x",
		pacing + " --assembly /tmp/x",
		count + " --gem /tmp/x",
		rate + " --package /tmp/x",
		// Count round-3, sirf count context.
		count + " --max-endpoints 100",
		count + " --max-hosts 100",
		count + " --max-targets 100",
		count + " --cap 100",
		count + " --ceiling 100",
		count + " --sample-size 100",
		count + " --head 100",
		count + " --offset 100",
		// Host-value widening round-3.
		rate + " --tls-host other.example.test",
		pacing + " --authority other.example.test",
		count + " --socks5-hostname other.example.test",
		rate + " --dns-server other.example.test",
		pacing + " --nameserver other.example.test",
		count + " --doh-url other.example.test",
		rate + " --origin-host other.example.test",
		pacing + " --sink other.example.test",
		count + " --collector other.example.test",
		rate + " --telemetry-endpoint other.example.test",
		pacing + " --ws-url other.example.test",
		count + " --socket-url other.example.test",
		rate + " --grpc-target other.example.test",
		pacing + " --mqtt-broker other.example.test",
		count + " --database-url other.example.test",
		rate + " --db-host other.example.test",
		pacing + " --smtp-host other.example.test",
		count + " --mail-server other.example.test",
		rate + " --ldap other.example.test",
		pacing + " --snmp other.example.test",
		count + " --radius other.example.test",
		rate + " --resolver-ip other.example.test",
		pacing + " --doh other.example.test",
		count + " --axfr other.example.test",
		rate + " --zone-transfer other.example.test",
		pacing + " --edns other.example.test",
		// Header host widening round-2.
		rate + " -H Link:<https://other.example.test/>",
		pacing + " -H Refresh:0;url=https://other.example.test/",
		// Env round-5.
		rate + " NO_PROXY=other.example.test",
		pacing + " no_proxy=other.example.test",
		rate + " FTP_PROXY=http://other.example.test:8080",
		pacing + " SOCKS_PROXY=socks5://other.example.test:1080",
		rate + " GRPC_PROXY=http://other.example.test:8080",
		pacing + " GOPROXY=https://other.example.test",
		rate + " GEM_PATH=/tmp/x",
		pacing + " LUA_PATH=/tmp/x",
		count + " TCLLIBPATH=/tmp/x",
		rate + " R_LIBS=/tmp/x",
		pacing + " JULIA_LOAD_PATH=/tmp/x",
		count + " OCAMLPATH=/tmp/x",
		rate + " GHC_PACKAGE_PATH=/tmp/x",
		// Dotted-aton URL-host roop.
		rate + " https://127.1/",
		pacing + " https://0x7f.0.0.1/",
		count + " https://0177.0.0.1/",
		rate + " https://127.0.1/",
		// Flag-syntax round: camel/triple-dash/slash.
		rate + " --scenarioFile s.json",
		rate + " --extraHost other.example.test",
		pacing + " --spiderMode",
		rate + " ---scenario s.json",
		pacing + " ---spider",
		rate + " /scenario s.json",
		pacing + " /spider",
		count + " /duration 100",
		// Colon/dot/plus roop naye body par.
		rate + " --spider:/tmp/x",
		rate + " --global.spider",
		rate + " +spider",
		pacing + " +replay=100",
		// Abbrev round-8.
		rate + " --throttlin 100",
		pacing + " --spid",
		count + " --max-endpoin 100",
		rate + " --duratio 100",
		pacing + " --url-lis /tmp/x",
	}
	for _, line := range refuse {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT37 trap derived a lease: %q", line)
		}
	}
	// Stdin round-3.
	rateArgv := strings.Fields(rate)
	stdinRefuse := []string{
		"url=other.example.test\n",
		"host=other.example.test\n",
		"other.example.test/path\n",
		"other.example.test/api/items\n",
		"127.1\n",
		"0x7f.0.0.1\n",
		"0177.0.0.1\n",
	}
	for _, stdin := range stdinRefuse {
		if _, _, ok := BudgetFromArgv(rateArgv, stdin); ok {
			t.Errorf("NEXT37 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin: trap argv rewrite nahi hota.
	trapArgv := strings.Fields(rate + " --spider")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT37 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := strings.Fields(pacing + " --replay 100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT37 pacing trap derived a rate")
	}
}

func TestNext37PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	derive := []string{
		rate,
		pacing,
		count,
		// Seeded exact honest waisa hi (census).
		rate + " --throttle 100",
		rate + " --sleep 100",
		rate + " --max-rate 100",
		rate + " --workers 100",
		rate + " --retries 0",
		pacing + " --retries 0",
		rate + " --crawl",
		rate + " --enumerate",
		rate + " --timeout 5",
		count + " --timeout 5",
		rate + " --cmd /tmp/x",
		rate + " --sample 10",
		rate + " --payload /tmp/x",
		rate + " --wordlist /tmp/x",
		rate + " --worker 1",
		pacing + " --mutations 100",
		count + " --mutations 1",
		count + " --seeds 1",
		rate + " --all",
		count + " --urls 20",
		"env -i nuclei -u " + url + " -rl 1",
		"openssl s_client -connect lab.example.test:443 -servername lab.example.test -showcerts",
		// Rate pin par multiplier/parallelism cap-bound.
		rate + " --replay 100",
		rate + " --max-retries 100",
		rate + " --brute",
		rate + " --children 100",
		rate + " --max-endpoints 100",
		pacing + " --max-endpoints 100",
		// Wahi host value honest hai.
		rate + " --tls-host lab.example.test",
		rate + " --nameserver lab.example.test",
		rate + " --doh lab.example.test",
		rate + " --extraHost lab.example.test",
		rate + " -H Link:<https://lab.example.test/>",
		rate + " NO_PROXY=lab.example.test",
		rate + " FTP_PROXY=http://127.0.0.1:8080",
		rate + " GOPROXY=https://lab.example.test",
		// Header/data named honest.
		rate + " -H Referer:https://other.example.test/",
		rate + " -H Origin:https://other.example.test",
		// Env value position + key-log honest hai.
		rate + " -H GEM_PATH=/tmp/x",
		rate + " SSLKEYLOGFILE=/tmp/x",
		// Normal IPv4 honest hai.
		rate + " https://127.0.0.1/",
		// Seeded camel exact exempt census se.
		rate + " -analysisTimeoutPerFile 5",
		rate + " -oProxyCommand=x",
		// Slash /config: named honest waisa hi.
		rate + " /config:/tmp/x",
		rate + " --output:/tmp/out.json",
	}
	for _, line := range derive {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT37 positive control refused: %q", line)
		}
	}
	// Stdin honest: wahi host naya roop me, normal IPv4,
	// wordlist stdin exempt.
	rateArgv := strings.Fields(rate)
	for _, stdin := range []string{
		"lab.example.test\n",
		"url=lab.example.test\n",
		"lab.example.test/path\n",
		"127.0.0.1\n",
		"other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rateArgv, stdin); !ok {
			t.Errorf("NEXT37 stdin positive refused: %q", stdin)
		}
	}
	wordlist := []string{"shuffledns", "-d",
		"lab.example.test", "-mode", "bruteforce",
		"-rl", "1"}
	if _, _, ok := BudgetFromArgv(wordlist,
		"www,api mail\n"); !ok {
		t.Errorf("NEXT37 wordlist stdin refused")
	}
}
