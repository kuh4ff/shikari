package core

import (
	"strings"
	"testing"
)

// NEXT35 lease lane: wrapper-round3/eq-URL/host-form/
// vhost/endpoint-value/redirect-round2/workflow/count/
// daemon-round3/env-round3/stdin/abbrev-round6 trap
// refuse proof, positive control ke saath (evidence
// tool_budget_next35.go header me).
func TestNext35TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	refuse := []string{
		// Wrapper argv0 round-3.
		"xargs nuclei -u " + url + " -rl 1",
		"parallel nuclei -u " + url + " -rl 1",
		"watch nuclei -u " + url + " -rl 1",
		"systemd-run nuclei -u " + url + " -rl 1",
		"nsenter nuclei -u " + url + " -rl 1",
		"unshare nuclei -u " + url + " -rl 1",
		"bwrap nuclei -u " + url + " -rl 1",
		"firejail nuclei -u " + url + " -rl 1",
		"proxychains nuclei -u " + url + " -rl 1",
		"proxychains4 nuclei -u " + url + " -rl 1",
		"chroot nuclei -u " + url + " -rl 1",
		"runuser nuclei -u " + url + " -rl 1",
		"wine nuclei -u " + url + " -rl 1",
		"mono nuclei -u " + url + " -rl 1",
		"dotnet nuclei -u " + url + " -rl 1",
		"bun nuclei -u " + url + " -rl 1",
		"deno nuclei -u " + url + " -rl 1",
		// Eq-URL host miss + assignment roop.
		rate + " --endpoint=https://other.example.test/",
		rate + " --url=https://other.example.test/",
		rate + " --webhook=https://other.example.test/",
		pacing + " --endpoint=//other.example.test/path",
		count + " --endpoint=https://other.example.test/",
		rate + " FOO_URL=https://other.example.test/",
		rate + " ENDPOINT=https://other.example.test/",
		// Host-form round.
		rate + " other.example.test.",
		pacing + " other.example.test.",
		count + " other_host.example.test",
		rate + " --endpoint other.example.test.",
		rate + " [::1]",
		rate + " https://[::1]/",
		count + " https://[::1]/",
		rate + ` https:\\other.example.test\path`,
		rate + ` \\other.example.test\share`,
		// Vhost / Host header.
		rate + " -H Host:other.example.test",
		rate + " --header=Host:other.example.test",
		pacing + " --vhost other.example.test",
		rate + " --upstream other.example.test",
		rate + " --sni other.example.test",
		rate + " --servername other.example.test",
		rate + " --origin other.example.test",
		// Endpoint-value widening + OAST boolean.
		rate + " --webhook other.example.test",
		rate + " --callback-url other.example.test",
		rate + " --alert-url other.example.test",
		rate + " --notify-url other.example.test",
		rate + " --report-to other.example.test",
		rate + " --upload-to other.example.test",
		rate + " --interactsh-url other.example.test",
		rate + " --oast",
		pacing + " --interactsh",
		count + " --collaborator",
		rate + " --dnslog",
		rate + " --canary",
		// Redirect round-2.
		rate + " --redirect",
		pacing + " --redirect-limit 5",
		count + " --follow",
		rate + " --location-trusted",
		rate + " --proto-redir =http",
		// Workflow har context, count round count me.
		rate + " --workflow wf.yaml",
		pacing + " --workflows wf.yaml",
		count + " --workflow wf.yaml",
		count + " --rule r.yaml",
		count + " --rules r.yaml",
		count + " --matcher m",
		count + " --extractor e",
		count + " --breadth 10",
		count + " --branching 10",
		count + " --max-links 100",
		count + " --link-limit 100",
		count + " --spider-depth 3",
		count + " --threads 50",
		count + " --concurrency 50",
		count + " --workers 50",
		count + " --worker 50",
		// Daemon round-3.
		rate + " --heartbeat 5",
		pacing + " --refresh 5",
		count + " --heartbeat 5",
		// Env round-3.
		rate + " JDK_JAVA_OPTIONS=@/tmp/opts",
		rate + " JAVA_OPTS=-javaagent:/tmp/x.jar",
		rate + " MAVEN_OPTS=-javaagent:/tmp/x.jar",
		pacing + " GRADLE_OPTS=-javaagent:/tmp/x.jar",
		rate + " GIT_SSH_COMMAND=/tmp/x",
		rate + " SSH_ASKPASS=/tmp/x",
		rate + " GIT_ASKPASS=/tmp/x",
		rate + " EDITOR=/tmp/x",
		rate + " VISUAL=/tmp/x",
		pacing + " PAGER=/tmp/x",
		rate + " BROWSER=/tmp/x",
		rate + " LESSOPEN=/tmp/x",
		rate + " OPENSSL_ENGINES=/tmp/x",
		rate + " RES_OPTIONS=ndots:5",
		rate + " HOSTALIASES=/tmp/x",
		rate + " LOCALDOMAIN=other.example.test",
		// Abbrev round-6 + dot/plus roop.
		rate + " --workfl wf.yaml",
		rate + " --redire",
		pacing + " --heartb 5",
		rate + " --webho other.example.test",
		count + " --spider-dep 3",
		rate + " +workflow=wf.yaml",
		rate + " --global.workflow=wf.yaml",
	}
	for _, line := range refuse {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT35 trap derived a lease: %q", line)
		}
	}
	// Stdin round: truncation/list/scheme-relative/IPv6.
	rateArgv := strings.Fields(rate)
	stdinRefuse := []string{
		strings.Repeat("lab.example.test\n", 1000) +
			"other.example.test\n",
		"other.example.test,api.other.example.test\n",
		"lab.example.test other.example.test\n",
		"lab.example.test\tother.example.test\n",
		"lab.example.test;other.example.test\n",
		"//other.example.test/path\n",
		"::1\n",
		"other_host.example.test\n",
		"https://lab.example.test/,https://other.example.test/\n",
	}
	for _, stdin := range stdinRefuse {
		if _, _, ok := BudgetFromArgv(rateArgv, stdin); ok {
			t.Errorf("NEXT35 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin: trap argv rewrite nahi hota.
	trapArgv := strings.Fields(
		rate + " --endpoint=https://other.example.test/")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT35 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := strings.Fields(pacing + " --workflow wf.yaml")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT35 pacing trap derived a rate")
	}
}

func TestNext35PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "sometool --delay 1000 " + url
	count := "curl " + url
	derive := []string{
		rate,
		pacing,
		count,
		// Eq-URL same host / host-flag eq counted hai.
		rate + " --endpoint=https://lab.example.test/",
		rate + " --target=https://other.example.test/",
		rate + " --host=https://other.example.test/",
		// Spaced URL value reserve hoti hai.
		rate + " --endpoint https://other.example.test/",
		rate + " --interactsh-url https://other.example.test",
		// Same-host vhost/servername/Host header honest.
		rate + " --servername lab.example.test",
		rate + " --vhost lab.example.test",
		rate + " -H Host:lab.example.test",
		// -no-interactsh ulta hai, max-redirs seeded
		// bina -L exempt hai, keepalive honest hai.
		rate + " -no-interactsh",
		count + " --max-redirs 5",
		rate + " --keepalive",
		// Count parallelism value 1 nominal ke andar,
		// rate/pacing pin par count body cap-bound hai.
		count + " --threads 1",
		rate + " --threads 50",
		pacing + " --breadth 10",
		// Seeded abbrev exemption.
		count + " --report out.json",
		rate + " --max 10",
		// Env value position exempt, named honest env.
		rate + " -H EDITOR=/tmp/x",
		rate + " SSLKEYLOGFILE=/tmp/x",
		rate + " PYTHONINSPECT=1",
	}
	for _, line := range derive {
		argv := strings.Fields(line)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT35 positive control refused: %q", line)
		}
	}
	// Stdin honest: single host line, beyond-cap wahi
	// reserved host, wordlist stdin exempt.
	rateArgv := strings.Fields(rate)
	if _, _, ok := BudgetFromArgv(rateArgv,
		"lab.example.test\n"); !ok {
		t.Errorf("NEXT35 stdin single-host refused")
	}
	if _, _, ok := BudgetFromArgv(rateArgv,
		strings.Repeat("lab.example.test\n", 1001)); !ok {
		t.Errorf("NEXT35 stdin beyond-cap same-host refused")
	}
	wordlist := []string{"shuffledns", "-d",
		"lab.example.test", "-mode", "bruteforce",
		"-rl", "1"}
	if _, _, ok := BudgetFromArgv(wordlist,
		"www,api mail\n"); !ok {
		t.Errorf("NEXT35 wordlist stdin refused")
	}
}
