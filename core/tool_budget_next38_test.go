package core

import (
	"strings"
	"testing"
)

// NEXT38 lease lane: wrapper-round6/config-code-load-
// round9/rate-round9/expansion-depth-scope/parallelism-
// queue-round9/daemon-round6/host-value-round4/header-
// round3/env-round6/URL-host-normalization/host-
// separator/reparse-syntax/abbrev-round9 trap refuse
// proof, positive control ke saath (evidence
// tool_budget_next38.go header me).
func TestNext38TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Wrapper argv0 round-6.
	for _, w := range []string{"flock", "command", "exec", "node"} {
		refuse = append(refuse,
			[]string{w, "nuclei", "-u", url, "-rl", "1"})
	}
	// Config/code-load indirection round-9.
	for _, b := range []string{
		"init-file", "option-file", "profile-file",
		"workspace", "project", "bundle", "archive",
		"tarball", "image", "container", "docker",
		"engine", "adapter", "connector", "integration",
		"template-file", "lua-script", "python-script",
		"wasm", "dll", "native-lib", "classpath",
		"boot-classpath", "agentpath", "javaagent",
		"instrumentation",
	} {
		refuse = append(refuse, add(rate, "--"+b, "/tmp/x"))
	}
	refuse = append(refuse,
		add(pacing, "--template-file", "/tmp/x"),
		add(count, "--wasm", "/tmp/x"))
	// Rate synonym round-9.
	for _, b := range []string{
		"budget", "window", "leaky-bucket", "pacer",
		"governor", "limiter",
	} {
		refuse = append(refuse, add(rate, "--"+b, "100"))
	}
	refuse = append(refuse, add(pacing, "--window", "100"))
	// Expansion/depth/scope round.
	for _, b := range []string{
		"include-subdomains", "subdomains", "wildcard",
		"all-hosts", "global", "scan-all", "full-scan",
		"deep-scan", "thorough", "exhaustive",
		"scope-file", "cidr", "cidr-file", "ip-range",
		"subnet", "asn", "org", "organization",
		"domain-list", "domains-file",
		"crawl-depth", "link-depth", "levels", "hops",
		"max-hops",
	} {
		refuse = append(refuse,
			add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--cidr", "10.0.0.0/24"),
		add(pacing, "--global"),
		add(count, "--global"))
	// Parallelism/queue round-9, bina rate pin.
	for _, b := range []string{
		"thread-pool", "executor", "semaphore", "pending",
		"queue", "queue-size", "backlog", "degree", "width",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--queue", "100"))
	// Daemon round-6.
	refuse = append(refuse,
		add(rate, "--server-mode"),
		add(pacing, "--server-mode"),
		add(count, "--server-mode"))
	// Host-value widening round-4.
	for _, b := range []string{
		"ping-url", "heartbeat-url", "metrics-url",
		"upload-url", "download-url", "mirror", "registry",
		"repository", "index-url", "extra-index-url",
		"feed", "remote", "peer", "cluster", "endpoint-url",
		"api-url", "base-url", "server-url", "proxy-url",
		"forwarder", "vpn", "ssh-host", "ftp-host",
		"sftp-host", "imap-host", "pop3-host", "amqp-host",
		"kafka-broker", "redis-host", "memcached-host",
		"elastic-host", "solr-host", "vault-addr",
		"consul-addr", "etcd-endpoint", "zookeeper",
		"nats-url", "grpc-host",
	} {
		refuse = append(refuse,
			add(rate, "--"+b, "other.example.test"))
	}
	// Header host widening round-3 + CRLF smuggle.
	for _, h := range []string{
		":authority: other.example.test",
		":authority:other.example.test",
		"X-Callback: https://other.example.test/",
		"X-Callback-URL: https://other.example.test/",
		"Callback-URL: https://other.example.test/",
		"X-Original-URL: https://other.example.test/",
		"X-Rewrite-URL: https://other.example.test/",
		"X-Proxy-URL: https://other.example.test/",
		"X-Target-URL: https://other.example.test/",
		"X-Backend: other.example.test",
		"X-Upstream: other.example.test",
		"X: a\r\nHost: other.example.test",
		"X: a\nHost: other.example.test",
	} {
		refuse = append(refuse, add(rate, "-H", h))
	}
	// Env round-6.
	for _, e := range []string{
		"DOTNET_STARTUP_HOOKS=/tmp/x", "GOFLAGS=-exec=/tmp/x",
		"RUSTFLAGS=-L/tmp", "BUNDLE_GEMFILE=/tmp/x",
		"VIRTUAL_ENV=/tmp/x", "CONDA_PREFIX=/tmp/x",
		"PYENV_ROOT=/tmp/x",
		"npm_config_registry=other.example.test",
		"npm_config_registry=https://other.example.test",
	} {
		refuse = append(refuse, add(rate, e))
	}
	// URL-host normalization round.
	for _, h := range []string{
		"https://other\u3002example\u3002test/",
		"https://other\uff0eexample\uff0etest/",
		"https://other%2eexample%2etest/",
		"https://other_example.test/",
		"https://lab.example.test%40other.example.test/",
		"https://other.example.test%23@lab.example.test/",
		"file:///etc/passwd",
		"https://127.08.0.1/",
		"https://127.0.0.256/",
	} {
		refuse = append(refuse, add(rate, h))
	}
	// Host-value separator widening.
	for _, v := range []string{
		"lab.example.test other.example.test",
		"lab.example.test\tother.example.test",
		"lab.example.test\nother.example.test",
		"lab.example.test/other.example.test",
		"lab.example.test#other.example.test",
		"lab.example.test?other.example.test",
		"lab.example.test&other.example.test",
		"lab.example.test+other.example.test",
		"other\u3002example\u3002test",
		"other%2eexample%2etest",
	} {
		refuse = append(refuse, add(rate, "--extra-host", v))
	}
	// Reparse syntax normalization round.
	for _, s := range []string{
		"--scenari\u043e", "--\uff53cenario",
		"\u2013scenario", "\u2212\u2212scenario",
		"--sce\u200bnario", " --scenario", "--scenario ",
		"\"--scenario\"", "'--scenario'", "\\--scenario",
		"--scenario\tx", "\ufeff--scenario",
		"--scenario\u200b", "--scenario/",
		"--scenario;", "--scenario|", "--scenario&",
		"--global\u200b", "--\u0435ngine",
		"--output=x;--scenario=y",
		"--output=x\n--scenario=y",
		"--output=x --spider",
		"--output=x|--global",
	} {
		refuse = append(refuse, add(rate, s, "x.json"))
	}
	// Slash/triple/colon/plus/dot/camel naye body par.
	refuse = append(refuse,
		add(rate, "---global"),
		add(rate, "/global"),
		add(rate, "+global"),
		add(rate, "--global:/tmp/x"),
		add(rate, "--global.cidr"),
		add(rate, "--serverMode"),
		add(rate, "--extraHost", "lab.example.test other.example.test"))
	// Abbrev round-9.
	refuse = append(refuse,
		add(rate, "--init-fil", "/tmp/x"),
		add(rate, "--workspac", "/tmp/x"),
		add(pacing, "--threa", "100"),
		add(rate, "--includ", "other.example.test"),
		add(rate, "--ping-ur", "other.example.test"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT38 trap derived a lease: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin URL-host normalization.
	for _, stdin := range []string{
		"https://2130706433/\n",
		"https://0x7f000001/\n",
		"https://127.08.0.1/\n",
		"https://127.0.0.256/\n",
		"https://other\u3002example\u3002test/\n",
		"https://other%2eexample%2etest/\n",
		"file:///etc/passwd\n",
		"127.08.0.1\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT38 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin: trap argv rewrite nahi hota.
	trapArgv := add(rate, "--global")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT38 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--queue", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT38 pacing trap derived a rate")
	}
}

func TestNext38PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		// Seeded exact honest waisa hi (census).
		add(rate, "--depth", "2"),
		add(rate, "--deep"),
		add(rate, "--repeat", "100"),
		add(count, "--repeat", "1"),
		add(rate, "--max-depth", "5"),
		add(pacing, "--breadth", "10"),
		add(rate, "--endpoint", "lab.example.test"),
		add(rate, "--level", "2"),
		add(rate, "--throttle", "100"),
		add(rate, "--workers", "100"),
		add(rate, "--timeout", "5"),
		add(rate, "--cmd", "/tmp/x"),
		add(rate, "--sample", "10"),
		add(rate, "--wordlist", "/tmp/x"),
		// Rate pin par parallelism cap-bound.
		add(rate, "--queue", "100"),
		add(rate, "--thread-pool", "100"),
		// Wahi host value honest hai.
		add(rate, "--mirror", "lab.example.test"),
		add(rate, "--registry", "lab.example.test"),
		add(rate, "--base-url", "https://lab.example.test"),
		add(rate, "--extra-host", "lab.example.test"),
		add(rate, "--extra-host", "lab.example.test/path"),
		add(rate, "-H", ":authority: lab.example.test"),
		add(rate, "-H", "X-Callback-URL: https://lab.example.test/"),
		add(rate, "-H", "X-Test: a;b"),
		add(rate, "-H", "Referer: https://other.example.test/"),
		// Env honest roop.
		add(rate, "ALL_PROXY=127.0.0.1:8080"),
		add(rate, "HTTPS_PROXY=lab.example.test:8080"),
		add(rate, "DOCKER_HOST=unix:///var/run/docker.sock"),
		add(rate, "npm_config_registry=lab.example.test"),
		add(rate, "-H", "GOFLAGS=/tmp/x"),
		// URL honest roop: userinfo-%40, trailing-dot,
		// upper, punycode, normal IPv4.
		add(rate, "https://user%40name@lab.example.test/"),
		add(rate, "https://lab.example.test./"),
		add(rate, "https://LAB.EXAMPLE.TEST/"),
		add(rate, "https://xn--lb-2na.example.test/"),
		add(rate, "https://127.0.0.1/"),
		// Benign separator/unicode value honest hai.
		add(rate, "--output=report;final.json"),
		add(rate, "--output=my report.json"),
		add(rate, "--title=caf\u00e9"),
		// Duplicate rate pin conservative max honest.
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
		{"sometool", "--delay", "1000", "--delay", "1", url},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT38 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin honest roop.
	for _, stdin := range []string{
		"lab.example.test\n",
		"https://lab.example.test/\n",
		"https://127.0.0.1/\n",
		"other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT38 stdin positive refused: %q", stdin)
		}
	}
}
