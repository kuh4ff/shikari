package core

import (
	"strings"
	"testing"
)

// NEXT36 lease lane: wrapper-round4/request-def/rate-
// synonym-round7/daemon-round4/host-value-round2/header/
// env-round4/negation/list-file/count-round2/aton-IP/
// stdin-round2/colon/abbrev-round7 trap refuse
// proof, positive control ke saath (evidence
// tool_budget_next36.go header me).
func TestNext36TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	refuse := []string{
		// Wrapper argv0 round-4.
		"java nuclei -u " + url + " -rl 1",
		"ruby nuclei -u " + url + " -rl 1",
		"perl nuclei -u " + url + " -rl 1",
		"powershell nuclei -u " + url + " -rl 1",
		"pwsh nuclei -u " + url + " -rl 1",
		"cmd nuclei -u " + url + " -rl 1",
		"setpriv nuclei -u " + url + " -rl 1",
		// Request-definition file + code-load round-7.
		rate + " --scenario s.json",
		pacing + " --playbook p.yaml",
		count + " --pipeline p.yaml",
		rate + " --chain c.yaml",
		rate + " --flow f.yaml",
		pacing + " --spec s.yaml",
		rate + " --openapi s.yaml",
		rate + " --swagger s.yaml",
		count + " --postman c.json",
		rate + " --collection c.json",
		rate + " --har h.har",
		pacing + " --request-file r.txt",
		rate + " --macro m.txt",
		rate + " --template-engine /tmp/x",
		pacing + " --output-plugin /tmp/x",
		rate + " --transport /tmp/x",
		rate + " --auth-script /tmp/x",
		// Rate synonym round-7 + parallelism bina rate.
		rate + " --per-hour 3600",
		rate + " --requests-per-hour 3600",
		pacing + " --hits-per-hour 3600",
		rate + " --min-gap 0",
		rate + " --send-interval 0",
		pacing + " --request-spacing 0",
		rate + " --pace 100",
		rate + " --pacing 0",
		count + " --velocity 100",
		rate + " --max-bandwidth 100",
		rate + " --new-connections 100",
		pacing + " --max-conn 100",
		pacing + " --simultaneous-requests 50",
		count + " --max-parallel-requests 50",
		pacing + " --width 50",
		count + " --degree-of-parallelism 50",
		// Daemon round-4.
		rate + " --every-seconds 5",
		pacing + " --repeat-interval 5",
		rate + " --rerun 5",
		count + " --re-run 5",
		rate + " --forever-retry",
		rate + " --keep-running",
		pacing + " --stay-alive",
		rate + " --persistent",
		rate + " --long-running",
		count + " --background-mode",
		rate + " --daemonize",
		rate + " --detached",
		pacing + " --watch-mode",
		rate + " --live",
		rate + " --stream",
		count + " --tail",
		rate + " --subscribe",
		pacing + " --webhook-server",
		rate + " --listener",
		rate + " --bind 0.0.0.0:8080",
		// Host-value widening round-2.
		rate + " --redirect-to other.example.test",
		pacing + " --forward-to other.example.test",
		rate + " --proxy-to other.example.test",
		rate + " --via other.example.test",
		count + " --gateway other.example.test",
		rate + " --relay other.example.test",
		rate + " --jump-host other.example.test",
		pacing + " --bastion other.example.test",
		rate + " --pivot other.example.test",
		rate + " --tunnel other.example.test",
		count + " --backup-host other.example.test",
		rate + " --extra-host other.example.test",
		rate + " --additional-host other.example.test",
		pacing + " --include-host other.example.test",
		rate + " --egress other.example.test",
		// Header host widening.
		rate + " -H X-Forwarded-Host:other.example.test",
		pacing + " -H X-Host:other.example.test",
		rate + " --header=X-Original-Host:other.example.test",
		rate + " -H Forwarded:host=other.example.test",
		rate + " --cookie session=abc;Domain=other.example.test",
		// Env round-4.
		rate + " HTTP_PROXY=http://other.example.test:8080",
		pacing + " https_proxy=http://other.example.test:8080",
		rate + " ALL_PROXY=socks5://other.example.test:1080",
		rate + " PYTHONHOME=/tmp/x",
		pacing + " OPENSSL_MODULES=/tmp/x",
		rate + " SHELL=/tmp/x",
		rate + " COMSPEC=/tmp/x",
		// Negation round-2.
		rate + " --disable-delay-limit",
		pacing + " --skip-rate-limit",
		rate + " --without-rate-limit",
		rate + " --rate-limit-off",
		count + " --turbo-mode",
		rate + " --aggressive-mode",
		pacing + " --max-aggression",
		// List-file round.
		rate + " --targets-file /tmp/x",
		pacing + " --input-list /tmp/x",
		count + " --file-list /tmp/x",
		rate + " --batch-file /tmp/x",
		rate + " --bulk /tmp/x",
		pacing + " --mass /tmp/x",
		rate + " --from-stdin",
		count + " --stream-input",
		// Count round-2, sirf count context.
		count + " --max-depth 5",
		count + " --crawl-depth 5",
		count + " --max-children 100",
		count + " --max-results 1000",
		count + " --top 1000",
		count + " --batch-size 100",
		count + " --page-size 100",
		count + " --window-size 100",
		count + " --buffer-size 100",
		count + " --prefetch 100",
		count + " --permutations 100",
		count + " --cartesian",
		count + " --all-ports",
		count + " --port-range 1-65535",
		count + " --cidr 10.0.0.0/24",
		count + " --subnet 10.0.0.0/24",
		count + " --ip-range 10.0.0.1-10.0.0.254",
		// Inet-aton IP roop.
		rate + " 2130706433",
		pacing + " 0x7f000001",
		count + " 017700000001",
		rate + " https://2130706433/",
		// Colon/slash flag roop.
		rate + " --workflow:/tmp/x.yaml",
		pacing + " --plugin:/tmp/x",
		rate + " --config:/tmp/x",
		rate + " --endpoint:https://other.example.test/",
		rate + " --scenario:/tmp/x.json",
		// Abbrev round-7 + dot/plus roop.
		rate + " --scenar s.json",
		rate + " --reru 5",
		pacing + " --per-hou 3600",
		count + " --max-dep 5",
		rate + " +scenario=s.json",
		rate + " --global.scenario=s.json",
	}
	for _, line := range refuse {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT36 trap derived a lease: %q", line)
		}
	}
	// Stdin round-2.
	rateArgv := strings.Fields(rate)
	stdinRefuse := []string{
		"lab.example.test\rother.example.test\r",
		"lab.example.test\x00other.example.test\n",
		"[\"https://other.example.test/\"]\n",
		"{\"url\":\"https://other.example.test/\"}\n",
		"[x](https://other.example.test/)\n",
		"<https://other.example.test/>\n",
		"\"other.example.test\"\n",
		"'other.example.test'\n",
		"(other.example.test)\n",
		"*.other.example.test\n",
		"user@other.example.test\n",
		"10.0.0.0/24\n",
		"\ufeffother.example.test\n",
		"\u200bother.example.test\n",
		"2130706433\n",
		"0x7f000001\n",
	}
	for _, stdin := range stdinRefuse {
		if _, _, ok := BudgetFromArgv(rateArgv, stdin); ok {
			t.Errorf("NEXT36 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin: trap argv rewrite nahi hota.
	trapArgv := strings.Fields(
		rate + " --scenario s.json")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT36 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := strings.Fields(pacing + " --rerun 5")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT36 pacing trap derived a rate")
	}
}

func TestNext36PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	derive := []string{
		rate,
		pacing,
		count,
		// Wahi host value honest hai.
		rate + " --extra-host lab.example.test",
		rate + " --redirect-to lab.example.test",
		rate + " -H X-Forwarded-Host:lab.example.test",
		rate + " --cookie session=abc;Domain=lab.example.test",
		rate + " HTTP_PROXY=http://lab.example.test:8080",
		rate + " HTTPS_PROXY=http://127.0.0.1:8080",
		// Rate pin par parallelism/count cap-bound hai.
		rate + " --width 50",
		rate + " --max-depth 5",
		pacing + " --max-depth 5",
		// Seeded abbrev exemption census se.
		rate + " --rate-limit 5",
		rate + " --target lab.example.test",
		rate + " --session s.json",
		rate + " --scope lab.example.test",
		count + " --file /tmp/x",
		rate + " --max 10",
		count + " --report out.json",
		// Colon roop benign body honest hai.
		rate + " --output:/tmp/out.json",
		rate + " /config:/tmp/x",
		// Env value position + trust-store honest hai.
		rate + " -H SHELL=/tmp/x",
		rate + " SSL_CERT_DIR=/tmp/x",
		rate + " REQUESTS_CA_BUNDLE=/tmp/x",
		// Credential/trust file named honest hai.
		rate + " --cookie-file /tmp/x",
		rate + " --token-file /tmp/x",
		// Proxy/resolver/interface named baki/honest.
		rate + " --interface eth0",
		// Duplicate rate max over-reserve honest hai.
		rate + " -rl=100",
	}
	for _, line := range derive {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT36 positive control refused: %q", line)
		}
	}
	// Stdin honest: single host, wahi host naya roop me,
	// wordlist stdin exempt.
	rateArgv := strings.Fields(rate)
	if _, _, ok := BudgetFromArgv(rateArgv,
		"lab.example.test\n"); !ok {
		t.Errorf("NEXT36 stdin single-host refused")
	}
	if _, _, ok := BudgetFromArgv(rateArgv,
		"[\"https://lab.example.test/\"]\n"); !ok {
		t.Errorf("NEXT36 stdin JSON same-host refused")
	}
	wordlist := []string{"shuffledns", "-d",
		"lab.example.test", "-mode", "bruteforce",
		"-rl", "1"}
	if _, _, ok := BudgetFromArgv(wordlist,
		"www,api mail\n"); !ok {
		t.Errorf("NEXT36 wordlist stdin refused")
	}
}
