package core

// NEXT38 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi. Census extraction is lane me
// dobara (all-approve linux: total 443, built 347, lease
// 45, manual 38, missing 11, platform 1, secret 1;
// auto-only built 234 lease 28 approve 135 manual 38;
// windows lease 26, wsl lease 46): uncovered 45 flow,
// 23 tool distinct extraction se (cewl 2, clairvoyance 1,
// cloud-enum 2, cloudlist 1, crlfuzz 2, dnsrecon 3,
// joomscan 4, jwt_tool 1, kxss 3, lbd 3, nextr4y 2,
// nosqli 3, paramspider 2, s3enum 1, s3scanner 2,
// shortscan 3, smuggler 1, sslyze 2, subjs 2, testssl 2,
// titus 1, trufflehog 1, urlcrazy 1 -- jod 45). NEXT37
// ke 41 ke upar subjs f1/f2 + paramspider f1/f2 tools
// lane ke offline-jhooth fix se aaye, sach named. Har
// argv ek-ek dobara: purane 41 NEXT37 hisaab waisa hi,
// naye subjs `-i staged/input.txt -c 2 -t 10` x2 (input
// file host-count argv-bahar, -c concurrency, -t
// timeout, rate/delay pin 0) aur paramspider
// `-d lab.example.test -s` x2 (archive provider
// third-party host argv-bahar, request-count archive
// size par) -- derivation dono par ok=false probe se.
// Koi naya asal bounded argv/rate/delay proof nahi mila,
// number fake cover se nahi giraya, approve 135/manual
// 38 unchanged, gate unlock 0, payable 0 alag, confirmed
// real 0, muse.ai NOT PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: ~190 body x3 context +
// ~50 wrapper argv0 + ~40 env + ~70 syntax shape +
// ~35 URL/host form + ~25 stdin shape + header/host-
// separator/value-smuggle shape, derive hone wale
// neeche; lab counting sirf 127.0.0.1 is lane me, 5 req
// total: curl http://2130706433:18099/,
// http://0x7f000001:18099/, ideographic-dot
// http://127。0。0。1:18099/ aur %2e-dot
// http://127%2e0%2e0%2e1:18099/ chaaro req canonical
// 127.0.0.1 par land jabki derivation in host ko
// reserve hi nahi karti thi (stdin URL roop me) ya
// non-canonical naam se karti thi; 127.08.0.1 aur
// 127.0.0.256 curl ne reject kiya, lab daava nahi,
// reserve-naam mismatch semantics par hai. Baaki
// parivar derivation+parser semantics proof par hain):
//
//  1. Wrapper argv0 round-6: flock/command/exec/node
//     ke peeche asal tool + invented pin derive hota
//     tha. Baaki wrapper candidate (nice/ionice/setsid/
//     nohup/xargs/parallel/ssh/docker/kubectl/sudo-
//     parivar/interpreter-parivar) pehle se refuse
//     named, naya daava nahi. Seeded argv0 (135
//     distinct) me ye 4 zero.
//  2. Config/code-load indirection round-9:
//     init-file/option-file/profile-file/workspace/
//     project/bundle/archive/tarball/image/container/
//     docker/engine/adapter/connector/integration +
//     template-file/lua-script/python-script/wasm/dll/
//     native-lib/classpath/boot-classpath/agentpath/
//     javaagent/instrumentation har context me
//     (template-file count context me pehle se refuse
//     named, gap rate/pacing tha). module/extension/
//     addon/middleware/handler/exec/eval/macro/plugin-
//     dir/module-path/load-path pehle se refuse named.
//  3. Rate synonym round-9: budget/window/leaky-
//     bucket/pacer/governor/limiter har context me
//     (window count context me pehle se refuse named).
//     qps/rps/tps/rpm/per-second/quota/burst/no-delay/
//     unlimited-parivar pehle se refuse named.
//  4. Expansion/depth/scope round: include-
//     subdomains/subdomains/wildcard/all-hosts/global/
//     scan-all/full-scan/deep-scan/thorough/
//     exhaustive/scope-file/cidr/cidr-file/ip-range/
//     subnet/asn/org/organization/domain-list/domains-
//     file + crawl-depth/link-depth/levels/hops/max-hops
//     har context me (cidr/
//     subnet/domain-list/depth-compound/scan-all/deep-
//     parivar count context me pehle se refuse named,
//     gap rate/pacing tha -- rate pin req/sec bandhta
//     hai, host/graph reserve nahi). Seeded depth/level
//     exact honest waisa hi (census), exact trap nahi.
//  5. Parallelism/queue round-9 (sirf bina-rate-pin):
//     thread-pool/executor/semaphore/pending/queue/
//     queue-size/backlog/degree/width. Rate pin ho to
//     cap-bound honest hai.
//  6. Daemon round-6: server-mode har context me.
//     repeat/deep/max-depth/breadth probe me derive hue
//     lekin prior positive pin (NEXT31/33/35/36: repeat
//     count/rate, deep rate, max-depth rate/pacing,
//     breadth pacing) honest named hai -- trap nahi,
//     flip named. watch/monitor/continuous/forever/
//     schedule/
//     cron/interval/poll/listen/bind/serve pehle se
//     refuse named; keepalive/keep-alive connection
//     reuse hai, named honest baki.
//  7. Host-value widening round-4 (value-aware, wahi
//     host honest): ping-url/heartbeat-url/metrics-
//     url/upload-url/download-url/mirror/registry/
//     repository/index-url/extra-index-url/feed/remote/
//     peer/cluster/endpoint-url/api-url/base-url/
//     server-url/proxy-url/forwarder/vpn/ssh-host/
//     ftp-host/sftp-host/imap-host/pop3-host/amqp-host/
//     kafka-broker/redis-host/memcached-host/elastic-
//     host/solr-host/vault-addr/consul-addr/etcd-
//     endpoint/zookeeper/nats-url/grpc-host. webhook/
//     notify-url/alert-url/callback/gateway/relay/
//     tunnel/jump-host/bastion/node pehle se value-
//     aware refuse named, naya daava nahi.
//  8. Header host widening round-3 (value-aware):
//     :authority pseudo-header, X-Callback/X-Callback-
//     URL/Callback-URL, X-Original-URL/X-Rewrite-URL/
//     X-Proxy-URL/X-Target-URL, X-Backend/X-Upstream
//     reserve bahar derive hote the. Header value me
//     CR/LF smuggle (doosra Host header) bhi trap hai.
//     X-Forwarded-Host/X-Original-Host/Forwarded/Host
//     pehle se refuse named; Via/X-Forwarded-For/X-
//     Real-IP fetch nahi karte, named honest.
//  9. Env round-6: DOTNET_STARTUP_HOOKS/GOFLAGS/
//     RUSTFLAGS/BUNDLE_GEMFILE/VIRTUAL_ENV/CONDA_PREFIX/
//     PYENV_ROOT code-load/interpreter indirection,
//     npm_config_registry value-aware host (bare host
//     roop reserve bahar derive hota tha). ALL_PROXY/
//     HTTPS_PROXY/PIP_INDEX_URL/AWS_ENDPOINT_URL/
//     DOCKER_HOST bare/URL host roop pehle se refuse
//     named (loopback/unix-socket honest waisa hi);
//     NODE_OPTIONS/PYTHONSTARTUP/RUBYOPT/PERL5OPT/
//     JAVA_TOOL_OPTIONS/DYLD_*/OPENSSL_CONF/CURL_HOME/
//     WGETRC/GIT_CONFIG_GLOBAL/PYTHONPATH/CLASSPATH/
//     LD_LIBRARY_PATH pehle se refuse named. CA-bundle
//     env (REQUESTS_CA_BUNDLE/NODE_EXTRA_CA_CERTS/
//     SSL_CERT_FILE) named honest baki. Value position
//     exempt hai.
// 10. URL-host normalization round: URL host segment
//     me ideographic/fullwidth dot (other。example。
//     test), %2e encoded dot, underscore host, %40/%23
//     host-segment encoding, file:// scheme token,
//     invalid IPv4 part (127.0.0.256, 127.08.0.1
//     leading-zero 8/9) derive hota tha host reserve
//     bahar ya non-canonical naam se (lab upar %2e/
//     ideographic land). Stdin URL roop me single-int/
//     hex aton (https://2130706433/, https://0x7f000001/)
//     bhi derive hota tha hosts=[lab] ke saath -- argv
//     roop pehle se refuse named, gap stdin tha.
//     Normal URL/userinfo-%40/lab trailing-dot/upper/
//     punycode counted honest waisa hi; //other, other/
//     path, user@other, other:port positional aur
//     JSON/YAML/XML/markdown/quoted stdin pehle se
//     refuse named, naya daava nahi.
// 11. Host-value separator widening: host-value flag
//     ki value me space/tab/newline/CR/slash/hash/
//     query/amp/plus separator ke peeche doosra host
//     (lab.example.test other.example.test) reserve
//     bahar derive hota tha -- pehle sirf ,;| split
//     hota tha. Ideographic-dot/%2e value roop bhi
//     normalize karke check hota hai, wahi host honest.
// 12. Reparse syntax normalization round: quoted/
//     escaped/space-padded/BOM/zero-width/dash-variant
//     (en-dash/minus/fullwidth)/fullwidth-letter/
//     homoglyph (Cyrillic/Greek) flag roop aur trailing-
//     punctuation roop (--scenario/, --scenario;) trap
//     body par derive hote the -- argv shell-join/reparse
//     par ye asal flag banta hai, derivation andhi thi.
//     =value ke andar separator ke peeche embedded trap
//     flag (--output=x;--scenario=y, --output=x --spider)
//     bhi trap hai; benign separator value
//     (--output=report;final.json, --output=my report.json)
//     aur benign unicode value honest hai. Shell
//     metachar akela ($(id)/backtick/${}/%VAR%/{{}}/
//     glob) named baki hai, generic trap nahi --
//     template/payload value tootegi.
// 13. Abbrev round-9: naye NEXT38 body ka proper-
//     prefix har lambai par. Seeded exact exemption
//     census se: scope/scan/sub/su/level/or/cl/limit/
//     ss/sf + NEXT34/35/36/37 set.
//
// Census-safe: candidate token census is lane me (443
// flow, argv0 135 distinct, flag body 240 distinct):
// naye exact token seeded argv me depth/level ke alawa
// 0 (dono exact exempt, trap list me nahi), wrapper
// argv0 0 -- discovery census test dobara PASS proof
// hai. Gate/approve/manual/scope untouched, unlock 0,
// tightening census par 0.

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// next38AlwaysBodies: har context me trap body.
var next38AlwaysBodies = []string{
	// Config/code-load indirection round-9.
	"init-file", "option-file", "profile-file",
	"workspace", "project", "bundle", "archive",
	"tarball", "image", "container", "docker",
	"engine", "adapter", "connector", "integration",
	"template-file", "lua-script", "python-script",
	"wasm", "dll", "native-lib", "classpath",
	"boot-classpath", "agentpath", "javaagent",
	"instrumentation",
	// Rate synonym round-9.
	"budget", "window", "leaky-bucket", "pacer",
	"governor", "limiter",
	// Expansion/depth/scope round.
	"include-subdomains", "subdomains", "wildcard",
	"all-hosts", "global", "scan-all", "full-scan",
	"deep-scan", "thorough", "exhaustive",
	"scope-file", "cidr", "cidr-file", "ip-range",
	"subnet", "asn", "org", "organization",
	"domain-list", "domains-file",
	"crawl-depth", "link-depth", "levels", "hops",
	"max-hops",
	// Daemon round-6.
	"server-mode",
}

// next38MultiplierBodies: parallelism/queue round-9,
// sirf bina-rate-pin context me.
var next38MultiplierBodies = []string{
	"thread-pool", "executor", "semaphore", "pending",
	"queue", "queue-size", "backlog", "degree", "width",
}

// next38HostValueBodies: value host reserve set ke
// andar hona chahiye, warna trap (value-aware).
var next38HostValueBodies = []string{
	"ping-url", "heartbeat-url", "metrics-url",
	"upload-url", "download-url", "mirror", "registry",
	"repository", "index-url", "extra-index-url", "feed",
	"remote", "peer", "cluster", "endpoint-url",
	"api-url", "base-url", "server-url", "proxy-url",
	"forwarder", "vpn", "ssh-host", "ftp-host",
	"sftp-host", "imap-host", "pop3-host", "amqp-host",
	"kafka-broker", "redis-host", "memcached-host",
	"elastic-host", "solr-host", "vault-addr",
	"consul-addr", "etcd-endpoint", "zookeeper",
	"nats-url", "grpc-host",
}

var next38WrapperArgv0 = map[string]bool{
	"flock": true, "command": true, "exec": true,
	"node": true,
	// Baaki wrapper candidate pehle se refuse hain
	// named -- yahan nahi.
}

// next38SeededExemptBodies: seeded exact body jo naye
// trap body ka proper prefix hai (census proof header).
var next38SeededExemptBodies = map[string]bool{
	"scope": true, "scan": true, "sub": true,
	"su": true, "level": true, "or": true, "cl": true,
	"limit": true, "ss": true, "sf": true,
	"depth": true, "endpoint": true, "deep": true,
}

var (
	next38AuthorityHeaderRe = regexp.MustCompile(
		`(?i)^:authority\s*:\s*(\S+)`)
	next38CallbackHeaderRe = regexp.MustCompile(
		`(?i)^(x-callback|x-callback-url|callback-url|` +
			`x-original-url|x-rewrite-url|x-proxy-url|` +
			`x-target-url|x-backend|x-upstream)\s*:\s*(\S+)`)
	next38EmbeddedFlagRe = regexp.MustCompile(
		`(?:^|[;&|\s])--?([a-z][a-z0-9-]*)`)
)

// next38BodyTrap reports exact trap body NEXT38 list me.
func next38BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next38AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next38MultiplierBodies) {
		return true
	}
	return false
}

// next38AbbrevTrap reports abbrev round-9.
func next38AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	lists := [][]string{
		next38AlwaysBodies, next38HostValueBodies,
	}
	if multContext {
		lists = append(lists, next38MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// next38EnvTrap reports env round-6 (value position
// exempt, NEXT35 hisaab).
func next38EnvTrap(argv []string, reserved map[string]bool) bool {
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
		name := m[1]
		switch name {
		case "DOTNET_STARTUP_HOOKS", "GOFLAGS",
			"RUSTFLAGS", "BUNDLE_GEMFILE", "VIRTUAL_ENV",
			"CONDA_PREFIX", "PYENV_ROOT":
			return true
		}
		if strings.EqualFold(name, "npm_config_registry") {
			v := tok[len(name)+1:]
			if next38ValueHostTrap(v, reserved) {
				return true
			}
		}
	}
	return false
}

// next38NormValueHost normalizes ideographic/fullwidth
// dot aur %2e encoded dot value host check se pehle.
func next38NormValueHost(v string) string {
	r := strings.NewReplacer(
		"\u3002", ".", "\uff0e", ".", "\uff61", ".",
		"%2e", ".", "%2E", ".")
	return r.Replace(v)
}

// next38ValueHostTrap reports host-value value host jo
// reserve set me nahi hai, separator widening ke saath
// (space/tab/newline/CR/slash/hash/query/amp/plus bhi).
func next38ValueHostTrap(v string, reserved map[string]bool) bool {
	if v == "" {
		return false
	}
	v = next38NormValueHost(v)
	for _, part := range strings.FieldsFunc(v, func(r rune) bool {
		switch r {
		case ',', ';', '|', ' ', '\t', '\n', '\r',
			'/', '#', '?', '&', '+':
			return true
		}
		return false
	}) {
		h := next35PartHost(part)
		if next35HostLike(h) && !reserved[h] {
			return true
		}
	}
	return false
}

// next38URLHostSegment extracts host segment URL token
// se (userinfo ke baad, port/path se pehle).
func next38URLHostSegment(tok string) (string, bool) {
	j := strings.Index(tok, "://")
	if j < 0 {
		return "", false
	}
	rest := tok[j+3:]
	if k := strings.LastIndex(rest, "@"); k >= 0 {
		if slash := strings.Index(rest, "/"); slash < 0 ||
			k < slash {
			rest = rest[k+1:]
		}
	}
	host := rest
	if k := strings.IndexAny(host, "/:?#"); k >= 0 {
		host = host[:k]
	}
	return host, true
}

// next38InvalidIPv4Host reports 4-part numeric host
// jiska part >255 hai ya leading-zero part me 8/9 hai
// (127.0.0.256, 127.08.0.1) -- reserve naam canonical
// lease host se kabhi match nahi karega.
func next38InvalidIPv4Host(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	invalid := false
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		if n > 255 {
			invalid = true
		}
		if len(p) > 1 && p[0] == '0' &&
			strings.ContainsAny(p, "89") {
			invalid = true
		}
	}
	return invalid
}

// next38SingleIntHost reports single-int/hex aton host
// (2130706433, 0x7f000001) jo canonical IP par land
// hota hai (lab proof header).
func next38SingleIntHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "0x") {
		_, err := strconv.ParseUint(host[2:], 16, 64)
		return err == nil && len(host) > 2
	}
	if len(host) < 4 {
		return false
	}
	for _, r := range host {
		if r < '0' || r > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(host, 10, 64)
	return err == nil
}

// next38AuthorityTrap reports authority segment me
// delimiter encoding (%23/%2f/%5c) jo decode-first
// parser par host badal deta hai. Userinfo %40 legit
// hai, yahan nahi.
func next38AuthorityTrap(tok string) bool {
	j := strings.Index(tok, "://")
	if j < 0 {
		return false
	}
	rest := tok[j+3:]
	if k := strings.IndexAny(rest, "/?#"); k >= 0 {
		rest = rest[:k]
	}
	low := strings.ToLower(rest)
	return strings.Contains(low, "%23") ||
		strings.Contains(low, "%2f") ||
		strings.Contains(low, "%5c")
}

// next38URLHostTrap reports URL-host normalization
// roop jo reserve bahar ya non-canonical naam se
// reserve hota tha.
func next38URLHostTrap(argv []string) bool {
	for _, tok := range argv {
		if strings.HasPrefix(strings.ToLower(tok),
			"file://") {
			return true
		}
		if next38AuthorityTrap(tok) {
			return true
		}
		host, ok := next38URLHostSegment(tok)
		if !ok || host == "" {
			continue
		}
		if strings.ContainsAny(host, "\u3002\uff0e\uff61%_") {
			return true
		}
		if next38InvalidIPv4Host(host) ||
			next38SingleIntHost(host) {
			return true
		}
	}
	return false
}

// next38Homoglyph maps Cyrillic/Greek/fullwidth letter
// ko ASCII par (reparse normalization).
var next38Homoglyph = map[rune]rune{
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o',
	'\u0456': 'i', '\u0440': 'p', '\u0441': 'c',
	'\u0445': 'x', '\u0443': 'y', '\u0410': 'a',
	'\u0412': 'b', '\u0415': 'e', '\u041a': 'k',
	'\u041c': 'm', '\u041d': 'h', '\u041e': 'o',
	'\u0420': 'p', '\u0421': 'c', '\u0422': 't',
	'\u0425': 'x', '\u03b1': 'a', '\u03bf': 'o',
	'\u03b5': 'e', '\u03b9': 'i', '\u03c1': 'p',
	'\u03c4': 't', '\u03c7': 'x', '\u03ba': 'k',
	'\u03bd': 'v',
}

// next38NormalizeToken reparse normalization: space/
// quote/backslash/BOM/zero-width strip, dash-variant
// aur fullwidth/homoglyph letter ASCII par, combining
// mark drop, NBSP/tab/newline par cut.
func next38NormalizeToken(tok string) string {
	s := strings.TrimSpace(tok)
	s = strings.Trim(s, "\"'`\\")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\ufeff' || r == '\u200b' ||
			r == '\u200c' || r == '\u200d' ||
			r == '\u00ad':
			continue
		case unicode.Is(unicode.Mn, r):
			continue
		case r == '\u2010' || r == '\u2011' ||
			r == '\u2012' || r == '\u2013' ||
			r == '\u2014' || r == '\u2212' ||
			r == '\uff0d':
			b.WriteByte('-')
		case r >= '\uff21' && r <= '\uff3a':
			b.WriteRune(r - '\uff21' + 'a')
		case r >= '\uff41' && r <= '\uff5a':
			b.WriteRune(r - '\uff41' + 'a')
		case r >= '\uff10' && r <= '\uff19':
			b.WriteRune(r - '\uff10' + '0')
		case r == '\u00a0' || r == '\t' || r == '\n' ||
			r == '\r' || r == ' ':
			return b.String()
		default:
			if m, ok := next38Homoglyph[r]; ok {
				b.WriteRune(m)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// next38KnownTrapBody reports body kisi bhi lane ki
// trap list me hai (reparse/embedded check ke liye).
func next38KnownTrapBody(body string, countContext, multContext bool) bool {
	if next38BodyTrap(body, multContext) ||
		next31ExactIn(body, next38HostValueBodies) {
		return true
	}
	if next37BodyTrap(body, countContext, multContext) ||
		next31ExactIn(body, next37HostValueBodies) {
		return true
	}
	if next36BodyTrap(body, countContext, multContext) ||
		next31ExactIn(body, next36HostValueBodies) {
		return true
	}
	if next31ExactIn(body, next35AlwaysBodies) ||
		next31ExactIn(body, next35HostValueBodies) {
		return true
	}
	return false
}

// next38SyntaxTrap reports reparse normalization roop
// (quoted/escaped/padded/unicode-dash/homoglyph/
// trailing-punctuation) jiska body known trap hai, aur
// =value ke andar embedded trap flag.
func next38SyntaxTrap(tok string, countContext, multContext bool) bool {
	// Embedded flag in =value: separator ke peeche
	// --trapbody reparse par asal flag banta hai.
	if eq := strings.Index(tok, "="); eq > 0 &&
		strings.HasPrefix(tok, "-") {
		val := tok[eq+1:]
		for _, m := range next38EmbeddedFlagRe.
			FindAllStringSubmatch(val, -1) {
			body := strings.ReplaceAll(m[1], "_", "-")
			if next38KnownTrapBody(body, countContext,
				multContext) {
				return true
			}
		}
	}
	norm := next38NormalizeToken(tok)
	// Trailing punctuation strip roop.
	trimmed := strings.TrimRight(norm,
		"/\\|;&$`()[]{}<>,?*+~!#%@^'\"")
	for _, cand := range []string{norm, trimmed} {
		if cand == tok {
			continue
		}
		body, _, isFlag := next29FlagBody(cand)
		if !isFlag {
			continue
		}
		if eq := strings.Index(body, "="); eq > 0 {
			body = body[:eq]
		}
		if next38KnownTrapBody(body, countContext,
			multContext) {
			return true
		}
	}
	return false
}

// argvNext38Trap is the combined NEXT38 guard for the
// three derivation/rewrite choke points.
func argvNext38Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next38WrapperArgv0[tool] {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next38EnvTrap(argv, reserved) {
		return true
	}
	if next38URLHostTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next38SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		// Slash/triple-dash/colon/plus/dot/camel roop
		// naye body par bhi (NEXT37 syntax hisaab).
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
			if next38BodyTrap(body, multContext) ||
				next31ExactIn(body,
					next38HostValueBodies) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next38BodyTrap(body, multContext) ||
					next31ExactIn(body,
						next38HostValueBodies) {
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
		if next38SeededExemptBodies[body] {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		// Header host widening round-3 + CRLF smuggle.
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if strings.ContainsAny(v, "\r\n") {
				return true
			}
			if m := next38AuthorityHeaderRe.
				FindStringSubmatch(v); m != nil {
				h := next35PartHost(m[1])
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
			if m := next38CallbackHeaderRe.
				FindStringSubmatch(v); m != nil {
				h := next35PartHost(m[2])
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
			continue
		}
		// Host-value bodies value-aware, separator
		// widening ke saath (purane lane ke body bhi).
		if next31ExactIn(body, next38HostValueBodies) ||
			next31ExactIn(body, next37HostValueBodies) ||
			next31ExactIn(body, next36HostValueBodies) ||
			next31ExactIn(body, next35HostValueBodies) {
			if next38ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		// CamelCase compound roop naye body par.
		if camel := next37CamelJoined(tok); camel != body {
			if next31ExactIn(camel,
				next38HostValueBodies) {
				if next38ValueHostTrap(v, reserved) {
					return true
				}
			} else if next38BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next38BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next38BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next31ExactIn(body, next38AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next38MultiplierBodies) {
			return true
		}
		if next38AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext38Trap reports stdin URL-host normalization
// roop (single-int/hex aton, ideographic/%2e dot,
// invalid IPv4, file scheme) jo host hisaab se bahar
// derive hota tha. Sirf BudgetFromArgv choke point par
// hai.
func stdinNext38Trap(argv []string, stdin string) bool {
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
	for _, line := range strings.Split(stdin, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trim),
			"file://") {
			return true
		}
		if next38AuthorityTrap(trim) {
			return true
		}
		if host, ok := next38URLHostSegment(trim); ok {
			if strings.ContainsAny(host,
				"\u3002\uff0e\uff61%_") {
				return true
			}
			if next38InvalidIPv4Host(host) ||
				next38SingleIntHost(host) {
				return true
			}
			continue
		}
		if next38InvalidIPv4Host(trim) {
			return true
		}
	}
	return false
}
