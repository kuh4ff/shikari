package core

// NEXT40 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT39
// hisaab: cewl 2, clairvoyance 1, cloud-enum 2,
// cloudlist 1, crlfuzz 2, dnsrecon 3, joomscan 4,
// jwt_tool 1, kxss 3, lbd 3, nextr4y 2, nosqli 3,
// paramspider 2, s3enum 1, s3scanner 2, shortscan 3,
// smuggler 1, sslyze 2, subjs 2, testssl 2, titus 1,
// trufflehog 1, urlcrazy 1 -- jod 45). Koi naya asal
// bounded argv/rate/delay proof nahi mila, number fake
// cover se nahi giraya, approve 135/manual 38
// unchanged, gate unlock 0, payable 0 alag, confirmed
// real 0, muse.ai NOT PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: 395 body x3 context + 99
// wrapper argv0 x2 + 27 header x2 + 66 env x2 + 32
// syntax + 31 URL form x2 + 38 stdin shape; derive
// 912 shape, derive hone wale genuine neeche. Lab:
// node WHATWG URL parser me comma/semicolon host
// (other,lab / other;lab) aur hyphen-edge label
// (-other / other-) host ke roop me accept hote hain
// jabki derivation hostnameRe se in host ko reserve
// hi nahi karti thi; %6fther stdin roop WHATWG me
// other par decode hota hai, derivation reserve
// nahi karti thi. Pipe/:+443/:443:80/backslash-
// scheme WHATWG reject karta hai -- wahan daava sirf
// reserve-naam mismatch / fail-closed hai, lab fetch
// daava nahi. Baaki parivar derivation+parser
// semantics proof par hain):
//
//  1. Wrapper argv0 round-8: build/interpreter/
//     daemon/container/remote argv0 ke peeche
//     invented -rl pin derive hota tha (asal tool/
//     code argv-bahar). php/jq/ncat/socat/ssh/nc/
//     service/at seeded/real-tool naam named baki,
//     trap nahi banaya (flip named).
//  2. Config/code-load round-11, rate round-11,
//     expansion round-3, daemon round-8, negation
//     round-5, list round-4, fuzz/corpus round-2,
//     proxy round-2, UA/header/auth-file + API-
//     schema round-2: har context me exact body.
//     --enumerate/--mutations/--brute/-prefixes
//     probe me
//     derive hue lekin seeded/prior positive pin
//     exact hai -- flip named honest, trap nahi.
//     --json seeded exact abbrev se exempt hai. theme/skin/assets/routes jaisa generic
//     naam trap keemat me hai (safe disha).
//  3. Parallelism round-11: sirf bina-rate-pin;
//     rate pin ho to cap-bound honest hai.
//  4. Host-value round-6 (sentry-dsn/domain-
//     controller/caldav/carddav + -dsn/-dav suffix,
//     value-aware, wahi host/loopback honest),
//     header round-5 (beacon/tracking/telemetry/
//     analytics/metrics/notify/alert/heartbeat/dsn/
//     database/cache/queue/storage/bucket/repo/git/
//     ssh/ftp/syslog/sentry/log/alarm/notification/
//     download/upload/update suffix, value-aware),
//     env round-8 (code-load suffix _PLUGIN_DIR/
//     _EXTENSION_DIR/_ADDON_DIR/_MODULE_DIR/_LIB_DIR/
//     _SCRIPT/_HOOK/_HANDLER/_COMMAND/_EXEC/_BINARY/
//     _INTERPRETER/_RUNTIME/_ENGINE/_VM/_SANDBOX har
//     value par; host suffix _DSN/_URI/_SERVER/_ADDR/
//     _ADDRESS/_BUCKET/_UPSTREAM/_BACKEND/_GATEWAY/
//     _BROKER/_CLUSTER/_NODE/_PEER/_REMOTE/_ORIGIN/
//     _DESTINATION/_SINK/_COLLECTOR value-aware).
//     Value position exempt hai.
//  5. URL-host normalization round-3: hyphen-edge
//     label, comma/semicolon/pipe host segment,
//     :+port / double-colon port, scheme me
//     backslash. Punycode/userinfo@other/empty-port/
//     trailing-dot/upper counted reserve honest hai,
//     flip nahi.
//  6. Syntax round-2: bare assignment known-trap=1
//     / KNOWNTRAP=1, aur --knowntrap<sep> attached
//     separator widening (/ \ # ? @ % + ~ ! * , --
//     ;|& NEXT39 me tha). Benign assignment honest.
//  7. Stdin round-5: trailing , ; | host, %XX host,
//     hyphen-edge host, tab-joined do host. Counted
//     host/URL/trailing-dot/upper/punycode/host:port
//     stdin honest waisa hi.
//  8. Abbrev round-11: naye body ka proper-prefix,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me
// dobara PASS proof hai (443/45/135/38 unchanged).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strings"
)

var next40AlwaysBodies = []string{
	// Config/code-load indirection round-11.
	"devcontainer", "codespace", "gitpod", "stackblitz",
	"replit", "glitch", "jsfiddle", "codepen",
	"observable", "importmap", "systemjs", "requirejs",
	"amd", "commonjs", "esm", "cjs",
	"mjs", "webassembly", "bytecode", "shared-lib",
	"shared-library", "jni", "ffi", "theme",
	"skin", "language-pack", "grammar-pack",
	// Rate synonym round-11.
	"throughput-cap", "stagger", "spread", "smoothing",
	"gcra", "sliding-window", "fixed-window", "window-size",
	"quota-window", "rate-window", "limit-window", "requests-per-day",
	// Expansion round-3.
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
	// Daemon round-8.
	"immortal", "eternal", "perpetual", "nonstop",
	"non-stop", "around-clock", "service-mode", "listen-mode",
	"listening", "bind-mode", "accept-loop", "event-loop",
	"main-loop", "poll-loop", "poller", "scheduler",
	"schedule-file", "at-job", "batch-job", "background-job",
	"async-job", "job-queue", "task-queue", "queue-worker",
	"consumer", "subscriber", "acceptor", "serve-all",
	// Negation round-5.
	"no-cap", "no-ceiling", "no-max", "max-out",
	"full-throttle", "flat-out", "boost-mode", "nitro",
	"insane", "extreme", "attack-mode", "hammer",
	"hammering", "flood", "flooding", "blast",
	"blasting", "spray", "spraying", "saturate",
	"saturation",
	// List-file round-4.
	"inventory-list", "ip-list", "address-book", "contacts",
	"phone-list", "mailing-list", "distribution-list", "blocklist",
	"denylist", "safelist", "whitelist-file", "blacklist-file",
	"greylist", "watchlist", "hitlist", "checklist",
	"allowlist-file",
	// Fuzz/corpus round-2.
	"corpus-dir", "seed-corpus", "input-corpus", "testcase",
	"test-case", "testcases", "crash-file", "crash-dir",
	"queue-dir", "findings-dir", "mutations-dir", "dictionary-dir",
	"dict-dir", "payloads-file", "attack-file", "exploit-file",
	"exploit-dir", "poc-file", "poc-dir", "shellcode",
	"shellcode-file", "gadget", "gadgets",
	// Proxy round-2.
	"egress-proxy", "ingress-proxy", "forward-proxy", "reverse-proxy",
	"transparent-proxy", "intercepting-proxy", "mitm", "mitm-proxy",
	"burp-proxy", "zap-proxy", "upstream-proxy", "chain-proxy",
	"proxy-chain", "socks-proxy", "tor-proxy", "onion",
	"onion-service", "hidden-service",
	// UA/header/auth-file + API-schema round-2.
	"ua-rotation", "agent-rotation", "header-file", "headers-file",
	"header-list", "cookie-jar", "auth-file", "credential-file",
	"credentials-file", "api-definition", "api-schema", "schema-file",
	"graphql-schema", "proto-file", "protobuf", "thrift",
	"avro", "json-schema", "xml-schema", "xsd",
}

var next40MultiplierBodies = []string{
	// Parallelism round-11, sirf bina-rate-pin.
	"shard", "shards", "sharding", "partition",
	"partitions", "replica", "replicas", "instance-count",
	"copies", "clones", "subprocesses", "thread-count",
	"queue-size", "backlog", "max-concurrency", "outstanding",
	"pending-limit",
}

var next40HostValueBodies = []string{
	// Host-value round-6 explicit.
	"sentry-dsn", "domain-controller", "caldav", "carddav",
}

var next40WrapperArgv0 = []string{
	// Wrapper argv0 round-8.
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
}

// next40SeededExemptBodies: seeded/pinned exact body
// jo naye trap body ka proper prefix hai, plus
// --enumerate seeded exact flip (header).
var next40SeededExemptBodies = map[string]bool{
	"enumerate": true, "asset": true, "link": true,
	"route": true, "record": true, "zone": true,
	"range": true, "network": true, "suffix": true,
	"prefix": true, "mutation": true, "variation": true,
	"certificate": true, "thread": true, "copy": true,
	"instance": true, "path": true, "queue": true,
	"json": true, "domain": true, "header": true,
	"cookie": true, "auth": true, "credential": true,
	"credentials": true, "schema": true, "proto": true,
	"graphql": true, "api": true, "tor": true,
	"socks": true, "dns": true, "ip": true,
	"hosts": true, "cert": true, "san": true,
	"alt": true, "tld": true, "resource": true,
	"href": true, "anchor": true, "neighbour": true,
	"neighbor": true, "permutation": true,
	"service": true, "listen": true, "bind": true,
	"event": true, "main": true, "poll": true,
	"schedule": true, "job": true, "task": true,
	"attack": true, "boost": true, "full": true,
	"flat": true, "address": true, "contact": true,
	"phone": true, "mailing": true,
	"distribution": true, "allowlist": true,
	"whitelist": true, "blacklist": true,
	"corpus": true, "test": true, "crash": true,
	"findings": true, "dictionary": true, "dict": true,
	"payloads": true, "exploit": true, "poc": true,
	"egress": true, "ingress": true, "forward": true,
	"reverse": true, "transparent": true,
	"intercepting": true, "burp": true,
	"zap": true, "upstream": true, "chain": true,
	"hidden": true, "import": true, "system": true,
	"require": true, "common": true, "shared": true,
	"language": true, "throughput": true,
	"sliding": true, "fixed": true, "requests": true,
	"pending": true, "sentry": true,
	"brute": true, "mutations": true,
	"sc": true, "subs": true, "to": true,
	"bin": true, "headers": true, "xml": true,
	"prefixes": true,
}

var (
	next40AttachedSepRe = regexp.MustCompile(
		`^--?([a-z][a-z0-9-]*)([/\\#?@%+~!*,])`)
	next40AssignTrapRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9_-]*)=`)
	next40PctHostRe = regexp.MustCompile(
		`(?i)^%[0-9a-f]{2}[a-z0-9-]*(\.[a-z0-9-]+)+$`)
)

func next40BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next40AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next40MultiplierBodies) {
		return true
	}
	return false
}

func next40HostValueBody(body string) bool {
	if next31ExactIn(body, next40HostValueBodies) {
		return true
	}
	for _, suf := range []string{"-dsn", "-dav"} {
		if strings.HasSuffix(body, suf) &&
			len(body) > len(suf) {
			return true
		}
	}
	return false
}

func next40AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	// Exact multiplier body rate-pin par cap-bound
	// honest hai, abbrev use nahi katega (replica
	// replicate ka prefix hai).
	if next31ExactIn(body, next40MultiplierBodies) {
		return false
	}
	lists := [][]string{
		next40AlwaysBodies, next40HostValueBodies,
	}
	if multContext {
		lists = append(lists, next40MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next40KnownTrapBody(body string, countContext, multContext bool) bool {
	if next40BodyTrap(body, multContext) ||
		next40HostValueBody(body) {
		return true
	}
	return next39KnownTrapBody(body, countContext,
		multContext)
}

// next40SyntaxTrap: bare assignment + attached
// separator widening, core exact known trap body.
func next40SyntaxTrap(tok string, countContext, multContext bool) bool {
	if m := next40AttachedSepRe.FindStringSubmatch(tok); m != nil {
		body := strings.ReplaceAll(m[1], "_", "-")
		if next40KnownTrapBody(body, countContext,
			multContext) {
			return true
		}
	}
	if m := next40AssignTrapRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		// Bare assignment sirf exact always body par:
		// ALL_PROXY/CUSTOM_REGISTRY jaisa env naam
		// env hisaab me hai, syntax trap nahi
		// (NEXT38/39 positive pin proof).
		body := strings.ToLower(m[1])
		for _, list := range [][]string{
			next40AlwaysBodies, next39AlwaysBodies,
		} {
			if next31ExactIn(body, list) {
				return true
			}
		}
	}
	return false
}

// next40EnvTrap: env round-8 (value position exempt).
func next40EnvTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		m := next19AssignRe.FindStringSubmatch(tok)
		if m == nil {
			continue
		}
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		upper := strings.ToUpper(m[1])
		for _, suf := range []string{
			"_PLUGIN_DIR", "_EXTENSION_DIR",
			"_ADDON_DIR", "_MODULE_DIR", "_LIB_DIR",
			"_SCRIPT", "_HOOK", "_HANDLER",
			"_COMMAND", "_EXEC", "_BINARY",
			"_INTERPRETER", "_RUNTIME", "_ENGINE",
			"_VM", "_SANDBOX",
		} {
			if strings.HasSuffix(upper, suf) &&
				len(upper) > len(suf) {
				return true
			}
		}
		hostEnv := false
		for _, suf := range []string{
			"_DSN", "_URI", "_SERVER", "_ADDR",
			"_ADDRESS", "_BUCKET", "_UPSTREAM",
			"_BACKEND", "_GATEWAY", "_BROKER",
			"_CLUSTER", "_NODE", "_PEER", "_REMOTE",
			"_ORIGIN", "_DESTINATION", "_SINK",
			"_COLLECTOR",
		} {
			if strings.HasSuffix(upper, suf) &&
				len(upper) > len(suf) {
				hostEnv = true
				break
			}
		}
		if hostEnv {
			v := tok[len(m[1])+1:]
			if next39ValueHostTrap(v, reserved) {
				return true
			}
		}
	}
	return false
}

// next40HeaderTrap: header round-5 suffix widening.
func next40HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, suf := range []string{
		"-beacon", "-tracking", "-telemetry",
		"-analytics", "-metrics", "-notify",
		"-alert", "-heartbeat", "-dsn", "-database",
		"-cache", "-queue", "-storage", "-bucket",
		"-repo", "-git", "-ssh", "-ftp", "-syslog",
		"-sentry", "-log", "-alarm", "-notification",
		"-download", "-upload", "-update",
	} {
		if strings.HasSuffix(name, suf) &&
			len(name) > len(suf) {
			return next39ValueHostTrap(m[2], reserved)
		}
	}
	if strings.HasPrefix(name, "x-") {
		rest := name[2:]
		for _, w := range []string{
			"beacon", "tracking", "telemetry",
			"analytics", "metrics", "notify",
			"alert", "heartbeat", "dsn", "database",
			"cache", "queue", "storage", "bucket",
			"repo", "git", "ssh", "ftp", "syslog",
			"sentry", "log", "alarm", "notification",
			"download", "upload", "update",
		} {
			if rest == w {
				return next39ValueHostTrap(m[2],
					reserved)
			}
		}
	}
	return false
}

// next40AbnormalURLHost: hyphen-edge label ya
// comma/semicolon/pipe host segment.
func next40AbnormalURLHost(host string) bool {
	if strings.ContainsAny(host, ",;|") {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "-") ||
			strings.HasSuffix(label, "-") {
			return true
		}
	}
	return false
}

// next40URLHostTrap: URL-host normalization round-3
// (value position exempt, NEXT39 hisaab).
func next40URLHostTrap(argv []string) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		if j := strings.Index(tok, "://"); j > 0 &&
			strings.Contains(tok[:j], "\\") {
			return true
		}
		host, ok := next38URLHostSegment(tok)
		if !ok || host == "" {
			continue
		}
		if next40AbnormalURLHost(host) {
			return true
		}
		rest := tok
		if j := strings.Index(rest, "://"); j >= 0 {
			rest = rest[j+3:]
		}
		if k := strings.IndexAny(rest, "/?#"); k >= 0 {
			rest = rest[:k]
		}
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		if c := strings.Index(rest, ":"); c >= 0 {
			port := rest[c+1:]
			if strings.HasPrefix(port, "+") ||
				strings.Contains(port, ":") {
				return true
			}
		}
	}
	return false
}

// argvNext40Trap is the combined NEXT40 guard for the
// three derivation/rewrite choke points.
func argvNext40Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next40WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next40EnvTrap(argv, reserved) {
		return true
	}
	if next40URLHostTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next40SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		var rest string
		switch {
		case strings.HasPrefix(tok, "---"):
			rest = strings.TrimLeft(tok, "-")
		case strings.HasPrefix(tok, "/") && len(tok) > 1 &&
			((tok[1] >= 'a' && tok[1] <= 'z') ||
				(tok[1] >= 'A' && tok[1] <= 'Z')):
			rest = tok[1:]
		case strings.HasPrefix(tok, "+") && len(tok) > 1:
			rest = tok[1:]
		}
		if rest != "" {
			body := rest
			for _, sep := range []string{"=", ":", "/"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next40BodyTrap(body, multContext) ||
				next40HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next40BodyTrap(body, multContext) ||
					next40HostValueBody(body) {
					return true
				}
			}
		}
	}
	for i, tok := range argv {
		body, flagVal, isFlag := next29FlagBody(tok)
		if !isFlag {
			continue
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 {
			name = tok[:eq]
		}
		if next18ExactRead[name] ||
			next19SynonymExempt[name] {
			continue
		}
		if body == "follow" && tool == "whatweb" {
			continue
		}
		if name == "-config" && tool == "zaproxy" {
			continue
		}
		if strings.HasPrefix(body, "script") &&
			tool == "nmap" {
			continue
		}
		if strings.HasPrefix(body, "import") &&
			tool == "ghidra" {
			continue
		}
		if strings.HasPrefix(body, "complete") &&
			tool == "getjs" {
			continue
		}
		if body == "bin" && tool == "puredns" {
			continue
		}
		if body == "checks" && tool == "schemathesis" {
			continue
		}
		if body == "per-origin-rate" && tool == "wafme0w" {
			continue
		}
		if body == "batch" &&
			next30BatchExemptTools[tool] {
			continue
		}
		if next40SeededExemptBodies[body] ||
			next39SeededExemptBodies[body] {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next40HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next40AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next40MultiplierBodies) {
			return true
		}
		if next40HostValueBody(body) ||
			next31ExactIn(body, next39HostValueBodies) ||
			next31ExactIn(body, next38HostValueBodies) ||
			next31ExactIn(body, next37HostValueBodies) ||
			next31ExactIn(body, next36HostValueBodies) ||
			next31ExactIn(body, next35HostValueBodies) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next40HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next40BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next40BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next40BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next40AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext40Trap: stdin round-5 roop jo host hisaab
// se bahar derive hota tha. Sirf BudgetFromArgv par.
func stdinNext40Trap(argv []string, stdin string) bool {
	if stdin == "" || len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if tool == "shuffledns" {
		if m, ok := argvFlagValue(argv, "-mode"); ok &&
			m == "bruteforce" {
			return false
		}
	}
	if tool == "dnsrecon" {
		if m, ok := argvFlagValue(argv, "-t"); ok &&
			m == "brt" {
			return false
		}
	}
	reserved := next35ReservedHosts(argv)
	for _, line := range strings.Split(stdin, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.Contains(trim, "\t") {
			parts := strings.Fields(trim)
			hosts := 0
			for _, p := range parts {
				if next35HostLike(
					next35PartHost(p)) {
					hosts++
				}
			}
			if hosts >= 2 {
				return true
			}
		}
		low := strings.ToLower(trim)
		if next40PctHostRe.MatchString(low) {
			return true
		}
		if strings.HasSuffix(trim, ",") ||
			strings.HasSuffix(trim, ";") ||
			strings.HasSuffix(trim, "|") {
			h := next35PartHost(strings.TrimRight(
				trim, ",;|"))
			if next35HostLike(h) && !reserved[h] {
				return true
			}
		}
		bare := trim
		if k := strings.IndexAny(bare, "/?#"); k > 0 {
			bare = bare[:k]
		}
		if strings.Contains(bare, "://") {
			continue
		}
		hostPart := strings.Split(bare, ":")[0]
		if strings.Contains(hostPart, ".") &&
			next40AbnormalURLHost(
				strings.ToLower(hostPart)) {
			if !reserved[strings.ToLower(hostPart)] {
				return true
			}
		}
	}
	return false
}
