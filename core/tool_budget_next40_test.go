package core

import (
	"strings"
	"testing"
)

// NEXT40 lease lane: wrapper-r8/config-r11/rate-r11/
// expansion-r3/daemon-r8/negation-r5/list-r4/fuzz-r2/
// proxy-r2/ua-schema-r2/parallelism-r11/host-value-r6/
// header-r5/env-r8/URL-normalization-r3/syntax-r2/
// stdin-r5/abbrev-r11 trap refuse proof, positive
// control ke saath (evidence next40 header me).
func TestNext40TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string

	// Config/code-load indirection round-11.
	for _, b := range []string{
		"devcontainer", "codespace", "gitpod", "stackblitz",
		"replit", "glitch", "jsfiddle", "codepen",
		"observable", "importmap", "systemjs", "requirejs",
		"amd", "commonjs", "esm", "cjs",
		"mjs", "webassembly", "bytecode", "shared-lib",
		"shared-library", "jni", "ffi", "theme",
		"skin", "language-pack", "grammar-pack",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Rate synonym round-11.
	for _, b := range []string{
		"throughput-cap", "stagger", "spread", "smoothing",
		"gcra", "sliding-window", "fixed-window", "window-size",
		"quota-window", "rate-window", "limit-window", "requests-per-day",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Expansion round-3.
	for _, b := range []string{
		"neighbours", "neighbors", "adjacent", "linked",
		"links", "hrefs", "anchors", "assets",
		"resources", "routes", "paths", "hosts-list",
		"ips", "cidrs", "networks", "ranges",
		"zones", "records", "dns-records", "certificates",
		"sans", "alt-names", "subject-alt-names", "wildcards",
		"tlds", "suffixes", "permutations",
		"variations", "crawl-all",
		"bruteforce", "fetch-all", "download-all", "replicate",
		"clone", "bridge", "beacon", "consume",
		"produce", "publish", "broadcast", "multicast",
		"gossip", "mesh", "swarm", "accept",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Daemon round-8.
	for _, b := range []string{
		"immortal", "eternal", "perpetual", "nonstop",
		"non-stop", "around-clock", "service-mode", "listen-mode",
		"listening", "bind-mode", "accept-loop", "event-loop",
		"main-loop", "poll-loop", "poller", "scheduler",
		"schedule-file", "at-job", "batch-job", "background-job",
		"async-job", "job-queue", "task-queue", "queue-worker",
		"consumer", "subscriber", "acceptor", "serve-all",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Negation round-5.
	for _, b := range []string{
		"no-cap", "no-ceiling", "no-max", "max-out",
		"full-throttle", "flat-out", "boost-mode", "nitro",
		"insane", "extreme", "attack-mode", "hammer",
		"hammering", "flood", "flooding", "blast",
		"blasting", "spray", "spraying", "saturate",
		"saturation",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// List-file round-4.
	for _, b := range []string{
		"inventory-list", "ip-list", "address-book", "contacts",
		"phone-list", "mailing-list", "distribution-list", "blocklist",
		"denylist", "safelist", "whitelist-file", "blacklist-file",
		"greylist", "watchlist", "hitlist", "checklist",
		"allowlist-file",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Fuzz/corpus round-2.
	for _, b := range []string{
		"corpus-dir", "seed-corpus", "input-corpus", "testcase",
		"test-case", "testcases", "crash-file", "crash-dir",
		"queue-dir", "findings-dir", "mutations-dir", "dictionary-dir",
		"dict-dir", "payloads-file", "attack-file", "exploit-file",
		"exploit-dir", "poc-file", "poc-dir", "shellcode",
		"shellcode-file", "gadget", "gadgets",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Proxy round-2.
	for _, b := range []string{
		"egress-proxy", "ingress-proxy", "forward-proxy", "reverse-proxy",
		"transparent-proxy", "intercepting-proxy", "mitm", "mitm-proxy",
		"burp-proxy", "zap-proxy", "upstream-proxy", "chain-proxy",
		"proxy-chain", "socks-proxy", "tor-proxy", "onion",
		"onion-service", "hidden-service",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// UA/header/auth-file + API-schema round-2.
	for _, b := range []string{
		"ua-rotation", "agent-rotation", "header-file", "headers-file",
		"header-list", "cookie-jar", "auth-file", "credential-file",
		"credentials-file", "api-definition", "api-schema", "schema-file",
		"graphql-schema", "proto-file", "protobuf", "thrift",
		"avro", "json-schema", "xml-schema", "xsd",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--devcontainer", "/tmp/x"),
		add(count, "--assets"),
		add(pacing, "--flood"))
	// Parallelism round-11: bina rate pin.
	for _, b := range []string{
		"shard", "shards", "sharding", "partition",
		"partitions", "replica", "replicas", "instance-count",
		"copies", "clones", "subprocesses", "thread-count",
		"queue-size", "backlog", "max-concurrency", "outstanding",
		"pending-limit",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
		refuse = append(refuse, add(count, "--"+b, "100"))
	}
	// Wrapper argv0 round-8.
	for _, w := range []string{
		"ts-node", "tsx", "swc", "esbuild",
		"webpack", "vite", "rollup", "parcel",
		"gulp", "grunt", "make", "cmake",
		"ninja", "bazel", "buck", "pants",
		"sbt", "gradle", "maven", "mvn",
		"ant", "cargo", "rustc", "gcc",
		"clang", "javac", "kotlin", "scala",
		"groovy", "lua", "tclsh", "awk",
		"gawk", "sed", "entr", "nodemon",
		"pm2", "forever", "supervisorctl", "systemctl",
		"cron", "batch", "daemon", "docker",
		"podman", "kubectl", "helm", "terraform",
		"ansible", "vagrant", "telnet", "toybox",
		"numactl", "unbuffer", "screen", "tmux",
		"dtach", "abduco", "su", "pkexec",
		"proot", "fakeroot",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-6 value-aware.
	refuse = append(refuse,
		add(rate, "--sentry-dsn", "other.example.test"),
		add(rate, "--domain-controller", "other.example.test"),
		add(rate, "--caldav", "other.example.test"),
		add(rate, "--carddav", "other.example.test"),
		add(rate, "--custom-dsn", "other.example.test"),
		add(rate, "--custom-dav", "other.example.test"))
	// Header round-5 value-aware.
	for _, h := range []string{
		"X-Beacon", "X-Tracking", "X-Telemetry",
		"X-Analytics", "X-Metrics", "X-Notify",
		"X-Alert", "X-Heartbeat", "X-DSN",
		"X-Database", "X-Cache", "X-Queue",
		"X-Storage", "X-Bucket", "X-Repo", "X-Git",
		"X-SSH", "X-FTP", "X-Syslog", "X-Sentry",
		"X-Log", "X-Alarm", "X-Notification",
		"X-Download", "X-Upload", "X-Update",
		"X-Custom-Beacon", "X-Custom-DSN",
	} {
		refuse = append(refuse, add(rate, "-H",
			h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			h+": other.example.test"))
	}
	// Env round-8.
	for _, e := range []string{
		"FOO_PLUGIN_DIR=/tmp/x",
		"FOO_EXTENSION_DIR=/tmp/x",
		"FOO_ADDON_DIR=/tmp/x",
		"FOO_MODULE_DIR=/tmp/x",
		"FOO_LIB_DIR=/tmp/x",
		"FOO_SCRIPT=/tmp/x",
		"FOO_HOOK=/tmp/x",
		"FOO_HANDLER=/tmp/x",
		"FOO_COMMAND=/tmp/x",
		"FOO_EXEC=/tmp/x",
		"FOO_BINARY=/tmp/x",
		"FOO_INTERPRETER=/tmp/x",
		"FOO_RUNTIME=/tmp/x",
		"FOO_ENGINE=/tmp/x",
		"FOO_VM=/tmp/x",
		"FOO_SANDBOX=/tmp/x",
		"FOO_DSN=https://other.example.test/x",
		"SENTRY_DSN=other.example.test",
		"FOO_MONGO_URI=other.example.test",
		"FOO_KAFKA_BROKER=other.example.test",
		"FOO_BUCKET=other.example.test",
		"FOO_UPSTREAM=other.example.test",
		"FOO_BACKEND=other.example.test",
		"FOO_GATEWAY=other.example.test",
		"FOO_BROKER=other.example.test",
		"FOO_CLUSTER=other.example.test",
		"FOO_NODE=other.example.test",
		"FOO_PEER=other.example.test",
		"FOO_REMOTE=other.example.test",
		"FOO_ORIGIN=other.example.test",
		"FOO_DESTINATION=other.example.test",
		"FOO_SINK=other.example.test",
		"FOO_COLLECTOR=other.example.test",
		"FOO_SERVER=other.example.test",
		"FOO_ADDR=other.example.test",
		"FOO_ADDRESS=other.example.test",
	} {
		refuse = append(refuse, add(rate, e))
	}
	// URL-host normalization round-3.
	for _, u := range []string{
		"https://-other.example.test/",
		"https://other-.example.test/",
		"https://other.example.test,lab.example.test/",
		"https://other.example.test;lab.example.test/",
		"https://other.example.test|lab.example.test/",
		"https://other.example.test:+443/",
		"https://other.example.test:443:80/",
		"ht\\ttps://other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Syntax round-2.
	for _, s := range []string{
		"discovery=1", "DISCOVERY=1", "assets=1",
		"--discovery/x", "--discovery\\x",
		"--discovery#x", "--discovery?x",
		"--discovery@x", "--discovery%20x",
		"--discovery+x", "--discovery~x",
		"--discovery!x", "--discovery*x",
		"--discovery,x", "--assets/x",
	} {
		refuse = append(refuse, add(rate, s))
	}
	// Abbrev round-11 (proper prefix namune).
	for _, s := range []string{
		"--devcontain", "--throughput-ca",
		"--certificat", "--immorta", "--no-ca",
		"--inventory-lis", "--corpus-di",
		"--egress-prox", "--ua-rotatio",
		"--sentry-ds",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--shar", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT40 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-5.
	for _, stdin := range []string{
		"other.example.test,\n",
		"other.example.test;\n",
		"other.example.test|\n",
		"%6fther.example.test\n",
		"-other.example.test\n",
		"other-.example.test\n",
		"lab.example.test\tother.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT40 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--assets")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT40 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--shard", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT40 pacing trap derived a rate")
	}
}

func TestNext40PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--enumerate"),
		add(rate, "--mutations", "100"),
		add(rate, "--brute"),
		add(rate, "-prefixes", "x"),
		add(rate, "--xml"),
		add(rate, "--json"),
		add(rate, "--cookie", "session=abc;Domain=lab.example.test"),
		add(rate, "--path", "/tmp/x"),
		add(rate, "--search", "lab"),
		add(rate, "--templates", "/tmp/t"),
		add(rate, "--queue", "100"),
		add(rate, "--depth", "2"),
		add(rate, "--shard", "100"),
		add(rate, "--replica", "3"),
		add(rate, "--thread-count", "10"),
		add(rate, "--sentry-dsn", "https://lab.example.test/1"),
		add(rate, "--sentry-dsn", "https://other.example.test/1"),
		add(rate, "--domain-controller", "lab.example.test"),
		add(rate, "--caldav", "127.0.0.1"),
		add(rate, "-H", "X-Beacon: lab.example.test"),
		add(rate, "-H", "X-DSN: 127.0.0.1"),
		add(rate, "FOO_DSN=lab.example.test"),
		add(rate, "FOO_UPSTREAM=127.0.0.1"),
		add(rate, "CUSTOM_REGISTRY=lab.example.test"),
		{"php", "-u", url, "-rl", "1"},
		{"python3", "nuclei.py", "-u", url, "-rl", "1"},
		{"wsl", "nuclei", "-u", url, "-rl", "1"},
		add(rate, "https://xn--ther-2ya.example.test/"),
		add(rate, "https://lab.example.test@other.example.test/"),
		add(rate, "https://other.example.test:/"),
		add(rate, "https://other.example.test./"),
		add(rate, "https://OTHER.EXAMPLE.TEST/"),
		add(rate, "ws://other.example.test/"),
		add(rate, "FOO=bar"),
		add(rate, "--output=$HOME/report.json"),
		add(rate, "-H", "X-Request-Id: abc"),
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "--proxy", "other.example.test:8080"),
		add(rate, "--keepalive"),
		add(rate, "--keystore", "/tmp/x"),
		{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}",
			"https://lab.example.test/api/items?id=1"},
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT40 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:8080\n",
		"other.example.test.\n",
		"OTHER.EXAMPLE.TEST\n",
		"https://other.example.test\n",
		"xn--lb-2na.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT40 stdin positive refused: %q", stdin)
		}
	}
}
