package core

// NEXT41 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT40
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: body/wrapper/header/env/
// URL/syntax/stdin shape derive-check, 1786 derive shape
// mile jinme counted-host honest + flip alag kiye gaye.
// Lab: node WHATWG URL parser me host-char ~ ` { } '
// $ & = + ! * ( ) " host accept hote hain jabki
// derivation hostnameRe se in host ko reserve hi nahi
// karti thi; ^ [ ] < > WHATWG reject karta hai --
// wahan daava sirf reserve-naam mismatch/fail-closed
// hai, lab fetch daava nahi. Baaki parivar derivation+
// parser semantics proof par hain):
//
//  1. Wrapper argv0 round-9: terminal/package-manager/
//     interpreter argv0 ke peeche invented -rl pin derive
//     hota tha. task/gap seeded body naam flip named,
//     trap nahi banaya.
//  2. Config/code-load round-12, rate round-12,
//     expansion round-4, daemon round-9, negation
//     round-6, list round-5, fuzz round-3, proxy/VPN
//     round-3, UA/auth/API round-3: har context me exact
//     body. children/agents/mutant(s) mult/count trap
//     pehle se, rate-pin par honest -- flip named.
//     dump-all/seeds/input-file/samples/user-list/
//     cookie-file/token-file/fingerprint/wordlist seeded/prior
//     positive pin exact -- flip named honest, trap nahi.
//  3. Parallelism round-12: sirf bina-rate-pin (pacing
//     context derive proof); rate pin ho to cap-bound
//     honest hai. width/degree/thread-pool/worker-pool
//     pehle se mult/count, breadth/scan-count pacing
//     positive pin -- flip named honest, trap nahi.
//  4. Host-value round-7 (custom-vault/store/service/
//     api/domain/target/proxy/webhook/callback + suffix
//     -vault/-store/-service/-api/-domain/-target/
//     -proxy/-webhook/-callback, value-aware, wahi host/
//     loopback honest; whitelist-domain/auto-domain/
//     chrome-proxy seeded exact exempt), header round-6
//     (collector/sink/registry/repository/vault/store/
//     service/cluster/node/peer/remote/vpn/dns/smtp/
//     mail/ldap/kerberos/radius/snmp/ntp/dhcp/telnet +
//     glued *url/proxyserver suffix, value-aware), env
//     round-9 (code-load suffix _DIR/_PATH/_ROOT/_PREFIX/
//     _BASE/_WORKSPACE/_PROJECT/_CODE/_APP/_BIN/_LIB/
//     _INCLUDE/_SHARE/_DATA/_CACHE/_LOG/_TMP/_TEMP/_VAR/
//     _OPT/_ETC/_USR/_LOCAL/_SYSTEM/_KERNEL/_DRIVER/
//     _FIRMWARE/_BOOTLOADER/_INIT/_SYSTEMD/_UNIT/_TIMER/
//     _SOCKET/_MOUNT/_AUTOMOUNT/_SLICE/_SCOPE/_DEVICE/
//     _SWAP har value par; host suffix _REPOSITORY/
//     _VAULT/_STORE/_SERVICE/_API/_DOMAIN/_TUNNEL/_VPN/
//     _DNS/_SMTP/_MAIL/_LDAP/_KERBEROS/_RADIUS/_SNMP/
//     _NTP/_DHCP/_FTP/_SSH/_TELNET/_RELAY/_QUEUE/
//     _DATABASE/_DB/_SEARCH/_ANALYTICS/_METRICS/
//     _TELEMETRY/_LOGGING/_MONITORING/_ALERTING/
//     _NOTIFICATION value-aware). *_REPO/*_SOURCE/
//     *_INDEX named baki/honest waisa hi. Value position
//     exempt hai.
//  5. URL-host normalization round-4: host segment me
//     ~ ` { } ' $ & = + ! * ( ) " ^ [ ] < > char.
//     Counted host/trailing-dot/empty-port/ws/ftp scheme
//     reserve honest hai, flip nahi; port leading-zero
//     named baki waisa hi.
//  6. Syntax round-3: bare positional known-trap /
//     KNOWNTRAP, knowntrap:1 colon assignment,
//     --knowntrap[]/[0] bracket, --no-/enable-/with-/
//     use-knowntrap prefix, --knowntrap_suffix underscore
//     widening, aur --knowntrap<shell-sep> attached
//     (; | & && || $() `` > < >> <<) NEXT40 body samet.
//     Benign positional/assignment honest hai.
//  7. Stdin round-6: %2e host, ideographic-full-stop
//     host, slash-joined do host, host:port/path,
//     #host comment roop. Counted host/CRLF/trim/
//     trailing-dot/upper stdin honest waisa hi; stdin
//     comment line pehle named baki tha, ab #host exact
//     roop band hai.
//  8. Abbrev round-12: naye body ka proper-prefix,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strings"
)

var next41AlwaysBodies = []string{
	// Config/code-load round-12.
	"colab", "kaggle", "binder", "mybinder",
	"devbox", "devshell", "devenv", "direnv",
	"addon-system", "interceptor", "decorator", "annotation",
	"preprocessor", "init-script", "startup-script", "secrets-file",
	"vault-file", "keyring", "credential-store", "token-store",
	"session-store", "cookie-store", "workspace-file", "project-file",
	"preferences-file", "parameters-file", "variables-file", "vars-file",
	"constants-file", "globals-file", "locals-file", "manifest-file",
	"index-file", "ledger",
	// Rate synonym round-12.
	"rps-cap", "qps-cap", "tps-cap", "ops-cap",
	"req-cap", "request-cap", "hit-cap", "traffic-cap",
	"bandwidth-cap", "byte-cap", "data-cap", "volume-cap",
	"quota-cap", "budget-cap", "spend-cap", "cost-cap",
	"spike-cap", "surge-cap", "peak-cap", "ceiling-cap",
	"hourly-cap", "daily-cap", "monthly-cap", "weekly-cap",
	"rate-ceiling", "rate-floor", "rate-budget", "rate-allowance",
	"rate-quota", "pacing-cap", "pacing-limit", "period-cap",
	"frequency-cap", "cadence-cap", "tempo-cap", "speed-cap",
	"velocity-cap", "pace-cap",
	// Expansion round-4 (children/dump-all flip named).
	"siblings", "parents", "ancestors", "cousins",
	"relatives", "related", "similar", "lookalikes",
	"mirrors", "backups", "archives", "snapshots",
	"nearby", "surrounding", "peripheral", "fringe",
	"outskirts", "satellite", "companion", "adjunct",
	"auxiliary", "supplementary", "complementary", "spider-all",
	"harvest-all", "gather-all", "collect-all", "scrape-all",
	"extract-all", "export-all", "sync-all", "mirror-all",
	"backup-all", "archive-all", "snapshot-all", "index-all",
	"probe-all", "test-all", "check-all", "verify-all",
	"audit-all", "inspect-all", "analyze-all", "discover-all",
	"enumerate-all", "list-all", "show-all", "get-all",
	"find-all", "search-all", "query-all", "lookup-all",
	"expand-all", "widen", "broaden", "extend",
	"enlarge", "amplify", "magnify", "multiply",
	"escalate", "intensify",
	// Daemon round-9.
	"resident", "background-service", "foreground-service", "headless-service",
	"unattended", "autonomous", "self-running", "auto-run",
	"auto-start", "restart-loop", "reconnect-loop", "heartbeat-loop",
	"keepalive-loop", "watch-loop", "monitor-loop", "sentinel",
	"guardian", "keeper", "caretaker", "steward",
	"overseer", "controller", "orchestrator", "coordinator",
	"conductor", "resident-mode", "foreground-mode", "headless-mode",
	"unattended-mode", "autonomous-mode", "persistent-mode", "permanent-mode",
	"continuous-mode", "ongoing", "endless-mode", "infinite-mode",
	"forever-mode", "always-running", "never-stop", "stay-running",
	"keep-alive-mode",
	// Negation round-6.
	"no-backoff", "boundless", "unpaced", "unleashed",
	"rampage", "onslaught", "barrage", "deluge",
	"torrent", "avalanche", "tsunami", "storm",
	"hurricane", "cyclone", "tornado", "whirlwind",
	"vortex", "maelstrom", "chaos", "mayhem",
	"frenzy", "berserk", "savage", "brutal",
	"ruthless", "relentless", "merciless", "pitiless",
	"remorseless",
	// List-file round-5 (user-list flip named).
	"guest-list", "member-list", "account-list", "customer-list",
	"client-list", "subscriber-list", "follower-list", "friend-list",
	"contact-list", "email-list", "endpoint-list", "route-list",
	"path-list", "word-list", "password-list", "credential-list",
	"token-list", "key-list", "cert-list", "server-list",
	"service-list", "app-list", "site-list", "page-list",
	"link-list", "image-list", "video-list", "audio-list",
	"document-list", "record-list", "entry-list", "item-list",
	"object-list", "resource-list", "asset-list",
	// Fuzz/corpus round-3 (seeds/input-file/samples/mutant(s) flip).
	"seed-dir", "inputs-dir", "testcase-dir", "fuzz-corpus",
	"fuzz-dict", "fuzz-input", "mutation-file", "variant-file",
	"variants-dir", "grammar-dir", "model-file", "schema-dir",
	"proto-dir", "thrift-file", "avro-file", "openapi-file",
	"swagger-file", "postman-file", "pcap-file", "capture-file",
	"trace-file", "replay-file", "recording", "recordings",
	"sample-dir", "example-file", "examples", "example-dir",
	"fixtures", "fixture-dir", "mocks", "mock-dir",
	"stubs", "stub-dir",
	// Proxy/VPN/tunnel round-3.
	"vpn-proxy", "wireguard", "openvpn", "ipsec",
	"pptp", "l2tp", "sstp", "shadowsocks",
	"v2ray", "xray", "trojan", "hysteria",
	"tuic", "gost", "frp", "ngrok",
	"tailscale", "zerotier", "hamachi", "teamviewer",
	"anydesk", "rustdesk", "tunnel-proxy", "socks5-proxy",
	"dns-proxy", "dnscrypt", "dnsmasq", "pihole",
	"adguard", "relay-proxy", "gateway-proxy", "bridge-proxy",
	// UA/header/auth-file + API-schema round-3 (cookie-file/token-file/fingerprint/agents flip).
	"useragent-file", "agent-file", "browser-file", "fingerprint-file",
	"device-file", "browser-profile", "chrome-profile", "firefox-profile",
	"session-file", "session-dir", "cookies-file", "tokens-file",
	"key-file", "keys-file", "cert-file", "certs-file",
	"ca-file", "ca-bundle", "collection-file", "environment-file",
	"variable-file", "identity-file", "account-file", "user-file",
	"identity", "identities", "accounts", "profiles",
	"devices", "browsers", "fingerprints",
}

var next41MultiplierBodies = []string{
	"parallelism-level", "task-count", "process-count",
	"child-count", "fork-count", "spawn-count", "clone-count",
	"copy-count", "replica-count", "shard-count", "partition-count",
	"bucket-count", "slot-count", "lane-count", "channel-count",
	"stream-count", "connection-count", "socket-count", "session-count",
	"request-count", "hit-count", "call-count", "query-count",
	"lookup-count", "probe-count", "test-count",
	"check-count",
}

var next41HostValueBodies = []string{
	"custom-vault", "custom-store", "custom-service", "custom-api",
	"custom-domain", "custom-target", "custom-proxy", "custom-webhook",
	"custom-callback",
}

var next41WrapperArgv0 = []string{
	"bubblewrap", "fish", "wscript", "cscript",
	"mshta", "rundll32", "regsvr32", "installutil",
	"msbuild", "forfiles", "pcalua", "conhost",
	"wt", "alacritty", "kitty", "wezterm",
	"xterm", "konsole", "tilix", "terminator",
	"guake", "yakuake", "urxvt", "rxvt",
	"putty", "plink", "flatpak", "snap",
	"nix", "nix-shell", "guix", "conda",
	"mamba", "micromamba", "pipx", "uv",
	"poetry", "pdm", "hatch", "rye",
	"pyenv", "rbenv", "nvm", "fnm",
	"volta", "asdf", "mise", "sdkman",
	"jenv", "just", "mage", "invoke",
	"fab", "capistrano", "octave", "julia",
	"crystal", "nim", "zig", "erlang",
	"elixir", "gleam", "ocaml", "racket",
	"scheme", "guile", "clojure", "babashka",
	"janet", "fennel", "hy", "idris",
	"agda", "coq", "lean", "dafny",
	"gfortran", "cobol", "pascal", "delphi",
	"ada", "fortran", "scilab", "maxima",
	"sage", "pari", "wolfram", "mathematica",
	"matlab",
}

// next41SeededExemptBodies: seeded/pinned exact body jo
// naye trap body ka proper prefix hai, plus flip named
// exact body (children/agents/dump-all/seeds/input-file/
// samples/user-list/cookie-file/token-file/fingerprint).
var next41SeededExemptBodies = map[string]bool{
	"children": true, "agents": true, "mutant": true, "mutants": true,
	"seeds": true, "input-file": true, "samples": true, "user-list": true,
	"cookie-file": true, "token-file": true, "fingerprint": true, "dump-all": true,
	"task": true, "gap": true, "account": true, "identity": true,
	"profile": true, "device": true, "browser": true, "agent": true,
	"session": true, "cookie": true, "token": true, "key": true,
	"cert": true, "ca": true, "collection": true, "environment": true,
	"variable": true, "user": true, "guest": true, "member": true,
	"customer": true, "client": true, "subscriber": true, "follower": true,
	"friend": true, "contact": true, "email": true, "endpoint": true,
	"route": true, "path": true, "word": true, "password": true,
	"credential": true, "server": true, "service": true, "app": true,
	"site": true, "page": true, "link": true, "image": true,
	"video": true, "audio": true, "document": true, "record": true,
	"entry": true, "item": true, "object": true, "resource": true,
	"asset": true, "sibling": true, "parent": true, "ancestor": true,
	"cousin": true, "relative": true, "related": true, "similar": true,
	"mirror": true, "backup": true, "archive": true, "snapshot": true,
	"seed": true, "input": true, "variant": true, "grammar": true,
	"model": true, "schema": true, "proto": true, "capture": true,
	"trace": true, "replay": true, "recording": true, "sample": true,
	"example": true, "fixture": true, "mock": true, "stub": true,
	"resident": true, "sentinel": true, "guardian": true, "keeper": true,
	"controller": true, "orchestrator": true, "coordinator": true, "conductor": true,
	"storm": true, "torrent": true, "chaos": true, "ledger": true,
	"keyring": true, "binder": true, "colab": true, "kaggle": true,
	"width": true, "breadth": true, "degree": true, "thread": true,
	"worker": true, "pool": true, "keepalive": true, "cap": true, "wordlist": true, "headless": true,
}

var (
	next41AttachedSepRe = regexp.MustCompile(
		"^--?([a-z][a-z0-9-]*)(;|\\||&|\\$\\(|`|>|<)")
	next41ColonAssignRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9_-]*):`)
	next41BracketRe = regexp.MustCompile(
		`^--?([a-z][a-z0-9-]*)\[[0-9]*\]`)
	next41PctDotHostRe = regexp.MustCompile(
		`(?i)^[a-z0-9-]+%2e[a-z0-9-]+(\.[a-z0-9-]+)*$`)
)

func next41BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next41AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next41MultiplierBodies) {
		return true
	}
	return false
}

func next41HostValueBody(body string) bool {
	if next31ExactIn(body, next41HostValueBodies) {
		return true
	}
	for _, suf := range []string{
		"-vault", "-store", "-service", "-api",
		"-domain", "-target", "-proxy", "-webhook",
		"-callback",
	} {
		if strings.HasSuffix(body, suf) &&
			len(body) > len(suf) {
			return true
		}
	}
	return false
}

func next41AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] ||
		next41SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next41MultiplierBodies) {
		return false
	}
	lists := [][]string{
		next41AlwaysBodies, next41HostValueBodies,
	}
	if multContext {
		lists = append(lists, next41MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next41KnownTrapBody(body string, countContext, multContext bool) bool {
	if next41BodyTrap(body, multContext) ||
		next41HostValueBody(body) {
		return true
	}
	return next40KnownTrapBody(body, countContext,
		multContext)
}

// next41SyntaxTrap: bare positional / colon assignment /
// bracket / prefix / underscore-suffix / shell-attached
// widening, core exact known trap body (NEXT41+40 samet).
func next41SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next41KnownTrapBody(body, countContext,
			multContext)
	}
	// Bare positional exact always body (assets/ASSETS).
	if !strings.ContainsAny(tok, "-_=:./\\") {
		body := strings.ToLower(tok)
		if next31ExactIn(body, next41AlwaysBodies) {
			return true
		}
	}
	if m := next41ColonAssignRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		body := strings.ToLower(m[1])
		for _, list := range [][]string{
			next41AlwaysBodies, next40AlwaysBodies,
		} {
			if next31ExactIn(body, list) {
				return true
			}
		}
	}
	if m := next41BracketRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if m := next41AttachedSepRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if strings.HasPrefix(tok, "--") {
		rest := tok[2:]
		if eq := strings.Index(rest, "="); eq >= 0 {
			rest = rest[:eq]
		}
		body := strings.ReplaceAll(
			strings.ToLower(rest), "_", "-")
		for _, pre := range []string{
			"no-", "enable-", "with-", "use-",
		} {
			if strings.HasPrefix(body, pre) &&
				known(body[len(pre):]) {
				return true
			}
		}
		// Underscore-suffix: --assets_list roop me pehla
		// segment known trap hai (probe derive proof).
		if strings.Contains(rest, "_") {
			first := strings.ToLower(
				strings.Split(rest, "_")[0])
			for _, list := range [][]string{
				next41AlwaysBodies,
				next40AlwaysBodies,
			} {
				if next31ExactIn(first, list) {
					return true
				}
			}
		}
	}
	// Bare assignment NEXT41 body (NEXT40 syntax NEXT40/
	// NEXT39 body dekhta tha).
	if m := next40AssignTrapRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		if next31ExactIn(strings.ToLower(m[1]),
			next41AlwaysBodies) {
			return true
		}
	}
	return false
}

// next41EnvTrap: env round-9 (value position exempt).
func next41EnvTrap(argv []string, reserved map[string]bool) bool {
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
		if upper == "SSL_CERT_DIR" {
			continue
		}
		for _, suf := range []string{
			"_DIR", "_PATH", "_ROOT", "_PREFIX",
			"_BASE", "_WORKSPACE", "_PROJECT", "_CODE",
			"_APP", "_BIN", "_LIB", "_INCLUDE",
			"_SHARE", "_DATA", "_CACHE", "_LOG",
			"_TMP", "_TEMP", "_VAR", "_OPT",
			"_ETC", "_USR", "_LOCAL", "_SYSTEM",
			"_KERNEL", "_DRIVER", "_FIRMWARE", "_BOOTLOADER",
			"_INIT", "_SYSTEMD", "_UNIT", "_TIMER",
			"_SOCKET", "_MOUNT", "_AUTOMOUNT", "_SLICE",
			"_SCOPE", "_DEVICE", "_SWAP",
		} {
			if strings.HasSuffix(upper, suf) &&
				len(upper) > len(suf) {
				return true
			}
		}
		hostEnv := false
		for _, suf := range []string{
			"_REPOSITORY", "_VAULT", "_STORE", "_SERVICE",
			"_API", "_DOMAIN", "_TUNNEL", "_VPN",
			"_DNS", "_SMTP", "_MAIL", "_LDAP",
			"_KERBEROS", "_RADIUS", "_SNMP", "_NTP",
			"_DHCP", "_FTP", "_SSH", "_TELNET",
			"_RELAY", "_QUEUE", "_DATABASE", "_DB",
			"_SEARCH", "_ANALYTICS", "_METRICS", "_TELEMETRY",
			"_LOGGING", "_MONITORING", "_ALERTING", "_NOTIFICATION",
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

// next41HeaderTrap: header round-6 suffix widening.
func next41HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"collector", "sink", "registry", "repository",
		"vault", "store", "service", "cluster",
		"node", "peer", "remote", "vpn",
		"dns", "smtp", "mail", "ldap",
		"kerberos", "radius", "snmp", "ntp",
		"dhcp", "telnet", "proxyserver", "webhookurl",
		"callbackurl", "relayurl", "gatewayurl", "upstreamurl",
		"backendurl", "originurl", "destinationurl", "collectorurl",
		"sinkurl", "registryurl", "repositoryurl", "vaulturl",
		"storeurl", "endpointurl", "serviceurl", "clusterurl",
	} {
		if strings.HasSuffix(name, "-"+w) &&
			len(name) > len(w)+1 {
			return next39ValueHostTrap(m[2], reserved)
		}
		if name == "x-"+w {
			return next39ValueHostTrap(m[2], reserved)
		}
	}
	return false
}

// next41URLHostTrap: URL-host normalization round-4
// (value position exempt, NEXT39 hisaab).
func next41URLHostTrap(argv []string) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		host, ok := next38URLHostSegment(tok)
		if !ok || host == "" {
			continue
		}
		if strings.ContainsAny(host,
			"~`{}'$&=+!*()\"^[]<>") {
			return true
		}
	}
	return false
}

// argvNext41Trap is the combined NEXT41 guard for the
// three derivation/rewrite choke points.
func argvNext41Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next41WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next41EnvTrap(argv, reserved) {
		return true
	}
	if next41URLHostTrap(argv) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next41SyntaxTrap(tok, countContext,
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
			if next41BodyTrap(body, multContext) ||
				next41HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next41BodyTrap(body, multContext) ||
					next41HostValueBody(body) {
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
		switch body {
		case "whitelist-domain", "auto-domain",
			"chrome-proxy", "children", "agents",
			"mutant", "mutants", "seeds", "input-file",
			"samples", "user-list", "cookie-file",
			"token-file", "fingerprint", "dump-all",
			"wordlist", "cap":
			continue
		}
		if next41SeededExemptBodies[body] &&
			!next31ExactIn(body, next41AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next41MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next41HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next41AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next41MultiplierBodies) {
			return true
		}
		if next41HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next41HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next41BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next41BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next41BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next41AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext41Trap: stdin round-6 roop jo host hisaab se
// bahar derive hota tha. Sirf BudgetFromArgv par.
func stdinNext41Trap(argv []string, stdin string) bool {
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
		low := strings.ToLower(trim)
		if next41PctDotHostRe.MatchString(low) {
			return true
		}
		if strings.Contains(trim, "\u3002") {
			h := next35PartHost(strings.ReplaceAll(
				low, "\u3002", "."))
			if next35HostLike(h) && !reserved[h] {
				return true
			}
		}
		if strings.HasPrefix(trim, "#") {
			h := next35PartHost(strings.TrimSpace(
				trim[1:]))
			if next35HostLike(h) && !reserved[h] {
				return true
			}
			continue
		}
		if strings.Contains(trim, "/") &&
			!strings.Contains(trim, "://") {
			parts := strings.Split(trim, "/")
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
			// host:port/path roop: path host hisaab se
			// bahar hai, host reserve nahi hota tha.
			if len(parts) >= 2 {
				h := next35PartHost(parts[0])
				if next35HostLike(h) &&
					strings.Contains(parts[0], ":") &&
					!reserved[h] {
					return true
				}
			}
		}
	}
	return false
}
