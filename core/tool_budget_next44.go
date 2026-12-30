package core

// NEXT44 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT43
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: pehle probe 330 shape me
// 231 derive / 99 already-refuse, dusra probe 83 shape;
// pehle se band shape -- dotenv-file/load-cap/parallel-
// mode/residential-proxy, foo-gateway/relay/node/
// service/api/site/domain/endpoint/upstream/backend/
// server/location host-value, https backslash/tab-in-
// host/U+FF61/U+2024/int-IP URL, --target/--host glued,
// host-flag semicolon/pipe/space/user@/BOM-stdin --
// repeat nahi kiye, already-band named. Lab: node
// WHATWG parser me fullwidth-colon URL, redis:host aur
// backslash-slash host teeno invalid/empty-host hain --
// wahan daava sirf parser-differential/reserve-mismatch
// fail-closed hai, lab fetch daava nahi. Baaki parivar
// derivation+parser semantics proof par hain. Flip
// named: https://other:0443, trailing-dot aur uppercase
// URL host counted honest; --host 127.1 aur
// other:99999 counted-form named baki/honest):
//
//  1. Wrapper argv0 round-12: build/IaC/container argv0
//     ke peeche invented -rl pin derive hota tha.
//     bash/sh/python/php/wsl/curl seeded flip waisa hi.
//  2. Config round-15, rate round-15, expansion
//     round-7, daemon round-12, negation round-9,
//     list round-8, proxy round-6, auth-file round-6:
//     har context me exact body.
//  3. Parallelism round-15: lane/channel/stream/pipe/
//     chunk/group/set/bundle/pack/crate size+count
//     sirf bina-rate-pin; rate pin ho to honest.
//  4. Host-value round-10 (suffix -bridge/-web/
//     -downstream/-instance/-machine/-device/
//     -platform/-environment/-stage/-deployment/
//     -workspace/-project/-team/-group/-unit/
//     -division/-department/-branch/-office/
//     -datacenter, value-aware), header round-9
//     (suffix -bridge/-api/-web/-site/-domain/
//     -downstream/-instance/-machine/-device/
//     -platform/-environment/-stage/-deployment/
//     -workspace/-project/-team/-group/-unit/
//     -division/-department/-branch/-office/
//     -datacenter, value-aware), env round-12
//     (suffix _BRIDGE/_WEB/_DOWNSTREAM/_INSTANCE/
//     _MACHINE/_PLATFORM/_ENVIRONMENT/_STAGE/
//     _DEPLOYMENT/_TEAM/_GROUP/_DIVISION/
//     _DEPARTMENT/_BRANCH/_OFFICE/_DATACENTER,
//     value-aware). Wahi host/loopback honest,
//     value position exempt.
//  5. URL-host normalization round-7: backslash-slash
//     prefix, fullwidth colon/slash scheme, BOM/ZWSP
//     scheme prefix/infix, bina-slash non-special
//     scheme (redis/mongodb/postgres/mysql/amqp/
//     mqtt/coap/rtsp/sip/telnet/smb/nfs/file) host
//     roop. Wahi host/loopback honest.
//  6. Glued-long round-3: --link/--dest/--destination/
//     --upstream/--gateway/--backend/--portal/
//     --landing glued host roop.
//  7. Host-flag round-3: backslash separator list,
//     U+FF61/U+2024 host, octal-IP, BOM/ZWSP host,
//     double-dot host, fullwidth URL value
//     (value-aware, wahi host honest).
//  8. Syntax round-6: disable/without/skip/force/
//     allow/deny/prevent/block/never/only/just prefix
//     + known body, known body + -mode/-list/-file/
//     -dir/-count/-size suffix, leading punct
//     #!~$%^*.=: + known body, bare/camel/uppercase/
//     underscore NEXT44 body. Benign positional honest.
//  9. Stdin round-9: bina-slash scheme line,
//     backslash-slash line. Counted host stdin honest.
// 10. Abbrev round-15: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strings"
)

var next44AlwaysBodies = []string{
	"policy-file", "preset-file", "override-file", "settings-dir",
	"solution-file", "pressure-cap", "allowance-cap", "flow-window",
	"traffic-window", "all-sites", "all-pages", "all-services",
	"all-protocols", "all-methods", "all-headers", "all-cookies",
	"all-params", "all-files", "all-directories", "grand-scan",
	"supreme-scan", "ultimate-scan", "global-scan", "universal-scan",
	"worldwide-scan", "planet-scan", "galaxy-scan", "infinite-scan",
	"endless-scan", "boundless-scan", "scheduler-mode", "cron-mode",
	"timer-mode", "watcher-mode", "poller-mode", "prober-mode",
	"checker-mode", "tester-mode", "runner-mode", "launcher-mode",
	"spawner-mode", "forker-mode", "threader-mode", "async-mode",
	"concurrent-mode", "distributed-mode", "clustered-mode", "swarm-mode",
	"fleet-mode", "zero-throttle", "zero-limit", "zero-cap",
	"top-speed", "superspeed", "god-mode", "nitro-mode",
	"insane-mode", "extreme-mode", "brutal-mode", "sites-file",
	"pages-file", "paths-file", "params-file", "services-file",
	"protocols-file", "methods-file", "directories-file", "folders-file",
	"buckets-file", "tables-file", "columns-file", "fields-file",
	"values-file", "sessions-file", "registry-list", "catalog-list",
	"directory-list", "index-list", "manifest-list", "socks-chain",
	"gateway-pool", "darknet-routing", "tor-network", "i2p-network",
	"zeronet", "mesh-routing", "p2p-network", "peer-network",
	"auth-dir", "login-file", "bearer-file", "jwt-file",
	"oauth-file", "saml-file", "sso-file", "kerberos-file",
	"ldap-file", "radius-file", "certificate-dir", "cert-dir",
	"key-dir", "keys-dir", "private-key-file", "public-key-file",
	"signing-key-file", "encryption-key-file", "master-key-file", "root-key-file",
	"admin-key-file", "service-key-file", "access-key-file", "id-token",
	"session-token", "refresh-token-file", "access-token-file", "session-token-file",
	"bearer-token-file",
}

var next44MultiplierBodies = []string{
	"lane-size", "channel-size", "stream-size", "pipe-size",
	"pipe-count", "chunk-count", "group-count", "set-size",
	"set-count", "bundle-size", "pack-size", "crate-size",
}

var next44HostValueSuffixes = []string{
	"bridge", "web", "downstream", "instance",
	"machine", "device", "platform", "environment",
	"stage", "deployment", "workspace", "project",
	"team", "group", "unit", "division",
	"department", "branch", "office", "datacenter",
}

var next44WrapperArgv0 = []string{
	"lein", "mix", "rebar3", "rscript",
	"mawk", "pulumi", "packer", "consul",
	"nomad", "kustomize", "minikube", "kind",
	"k3d",
}

var next44SeededExemptBodies = map[string]bool{
	"access": true, "access-key": true, "access-token": true,
	"admin": true, "admin-account": true, "admin-key": true,
	"ai-base": true, "ai-provider": true, "all": true,
	"all-ports": true, "allowance": true, "api": true,
	"async": true, "auth": true, "backend": true,
	"bearer": true, "bearer-token": true, "boundless": true,
	"branch": true, "bridge": true, "brutal": true,
	"buckets": true, "bundle": true, "cap": true,
	"catalog": true, "cert": true, "certificate": true,
	"chain": true, "channel": true, "checker": true,
	"checks": true, "chunk": true, "clustered": true,
	"columns": true, "concurrent": true, "cookies": true,
	"count": true, "crate": true, "cron": true,
	"custom": true, "custom-host": true, "darknet": true,
	"datacenter": true, "department": true, "deployment": true,
	"device": true, "dir": true, "directories": true,
	"directory": true, "distributed": true, "division": true,
	"domain": true, "downstream": true, "encryption": true,
	"encryption-key": true, "endless": true, "environment": true,
	"every": true, "everything": true, "executor": true,
	"extreme": true, "fields": true, "file": true,
	"file-dest": true, "files": true, "fleet": true,
	"flow": true, "folders": true, "forker": true,
	"galaxy": true, "gateway": true, "global": true,
	"god": true, "grand": true, "group": true,
	"headers": true, "i2p": true, "id": true,
	"index": true, "infinite": true, "insane": true,
	"instance": true, "interface": true, "jwt": true,
	"kerberos": true, "key": true, "keys": true,
	"keystore": true, "landing": true, "lane": true,
	"launcher": true, "ldap": true, "limit": true,
	"list": true, "login": true, "machine": true,
	"manifest": true, "master": true, "master-key": true,
	"mesh": true, "methods": true, "mode": true,
	"network": true, "nitro": true, "oauth": true,
	"office": true, "override": true, "own-account": true,
	"p2p": true, "pack": true, "pages": true,
	"params": true, "paths": true, "payloads": true,
	"peer": true, "pipe": true, "planet": true,
	"platform": true, "policy": true, "poller": true,
	"pool": true, "portal": true, "preset": true,
	"pressure": true, "private": true, "private-key": true,
	"prober": true, "project": true, "protocols": true,
	"public": true, "public-key": true, "radius": true,
	"refresh": true, "refresh-token": true, "registry": true,
	"root": true, "root-key": true, "routing": true,
	"runner": true, "saml": true, "scan": true,
	"scheduler": true, "service": true, "service-key": true,
	"services": true, "session": true, "sessions": true,
	"set": true, "settings": true, "signing": true,
	"signing-key": true, "site": true, "sites": true,
	"size": true, "socks": true, "solution": true,
	"spawner": true, "speed": true, "sso": true,
	"stage": true, "stream": true, "supreme": true,
	"swarm": true, "tables": true, "team": true,
	"template-dir": true, "tester": true, "threader": true,
	"throttle": true, "timer": true, "token": true,
	"top": true, "tor": true, "traffic": true,
	"truststore": true, "ultimate": true, "unit": true,
	"universal": true, "upstream": true, "values": true,
	"watcher": true, "web": true, "window": true,
	"workspace": true, "worldwide": true, "zero": true,
}

var (
	next44GluedLongRe = regexp.MustCompile(
		`^--(link|dest|destination|upstream|gateway|backend|portal|landing)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next44SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(redis|mongodb|postgres|mysql|amqp|mqtt|coap|rtsp|sip|telnet|smb|nfs|file):([^/\\].*)?$`)
	next44LeadPunctRe = regexp.MustCompile(
		`^[#!~$%^*.=:]([A-Za-z][A-Za-z0-9-]*)$`)
)

func next44BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next44AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next44MultiplierBodies)
}

func next44HostValueBody(body string) bool {
	for _, suf := range next44HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next44KnownTrapBody(body string, countContext, multContext bool) bool {
	if next44BodyTrap(body, multContext) ||
		next44HostValueBody(body) {
		return true
	}
	return next43KnownTrapBody(body, countContext,
		multContext)
}

func next44AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] ||
		next41SeededExemptBodies[body] ||
		next42SeededExemptBodies[body] ||
		next43SeededExemptBodies[body] ||
		next44SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next44MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"gateway", "bridge", "upstream",
				"backend", "portal", "landing",
				"downstream", "datacenter",
				"workspace", "deployment",
				"environment", "platform",
			} {
				if rest != w &&
					strings.HasPrefix(w, rest) &&
					len(rest) >= 2 {
					return true
				}
			}
		}
	}
	// Suffix abbrev: --foo-bridg roop.
	if j := strings.LastIndex(body, "-"); j > 0 {
		tail := body[j+1:]
		if len(tail) >= 3 {
			for _, suf := range next44HostValueSuffixes {
				if tail != suf &&
					strings.HasPrefix(suf, tail) {
					return true
				}
			}
		}
	}
	lists := [][]string{
		next44AlwaysBodies, next43AlwaysBodies,
		next43HostValueBodies,
	}
	if multContext {
		lists = append(lists, next44MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next44SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next44KnownTrapBody(body, countContext,
			multContext)
	}
	if !strings.HasPrefix(tok, "-") &&
		!strings.ContainsAny(tok, "_=:./\\") {
		body := strings.ToLower(tok)
		if next31ExactIn(body, next44AlwaysBodies) {
			return true
		}
		if camel := next37CamelJoined(tok); camel != body &&
			next31ExactIn(camel, next44AlwaysBodies) {
			return true
		}
	}
	if m := next44LeadPunctRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ToLower(m[1])) {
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
			"disable-", "without-", "skip-",
			"force-", "allow-", "deny-",
			"prevent-", "block-", "never-",
			"only-", "just-",
		} {
			if strings.HasPrefix(body, pre) &&
				known(body[len(pre):]) {
				return true
			}
		}
		for _, suf := range []string{
			"-mode", "-list", "-file", "-dir",
			"-count", "-size",
		} {
			if strings.HasSuffix(body, suf) &&
				known(body[:len(body)-len(suf)]) {
				return true
			}
		}
		if rest != strings.ToLower(rest) &&
			next31ExactIn(body, next44AlwaysBodies) {
			return true
		}
		if camel := next37CamelJoined(tok); camel != body &&
			next31ExactIn(camel, next44AlwaysBodies) {
			return true
		}
		if strings.Contains(rest, "_") &&
			next31ExactIn(body, next44AlwaysBodies) {
			return true
		}
	}
	if m := next40AssignTrapRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		if next31ExactIn(strings.ToLower(m[1]),
			next44AlwaysBodies) {
			return true
		}
	}
	return false
}

func next44EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_BRIDGE", "_WEB", "_DOWNSTREAM", "_INSTANCE",
			"_MACHINE", "_PLATFORM", "_ENVIRONMENT", "_STAGE",
			"_DEPLOYMENT", "_TEAM", "_GROUP", "_DIVISION",
			"_DEPARTMENT", "_BRANCH", "_OFFICE", "_DATACENTER",
		} {
			if strings.HasSuffix(upper, suf) &&
				len(upper) > len(suf) {
				v := tok[len(m[1])+1:]
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			}
		}
	}
	return false
}

func next44HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"bridge", "api", "web", "site",
		"domain", "downstream", "instance", "machine",
		"device", "platform", "environment", "stage",
		"deployment", "workspace", "project", "team",
		"group", "unit", "division", "department",
		"branch", "office", "datacenter",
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

// next44URLHostTrap: URL normalization round-7
// (value position exempt, wahi host/loopback honest).
func next44URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		shape := false
		rest := tok
		switch {
		case strings.HasPrefix(tok, `\/\/`):
			shape, rest = true, tok[4:]
		case strings.Contains(tok, "\uff1a"):
			shape = true
			rest = tok[strings.Index(tok, "\uff1a")+len("\uff1a"):]
			rest = strings.TrimLeft(rest, "\uff0f/\\")
		case strings.HasPrefix(tok, "\ufeff") &&
			strings.Contains(tok, "://"):
			shape, rest = true, tok[len("\ufeff"):]
			if j := strings.Index(rest, "://"); j >= 0 {
				rest = rest[j+3:]
			}
		case strings.Contains(tok, "\u200b") &&
			strings.Contains(tok, "://"):
			shape = true
			rest = strings.ReplaceAll(tok, "\u200b", "")
			if j := strings.Index(rest, "://"); j >= 0 {
				rest = rest[j+3:]
			}
		case next44SchemeNoSlashRe.MatchString(tok):
			shape = true
			if j := strings.Index(tok, ":"); j >= 0 {
				rest = tok[j+1:]
			}
		}
		if !shape {
			continue
		}
		h := next35PartHost(rest)
		if next35HostLike(h) && !reserved[h] &&
			!next39LoopbackHost(h) {
			return true
		}
		if h == "" {
			return true
		}
	}
	return false
}

func next44HostFlagTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		name, val := tok, ""
		if eq := strings.Index(tok, "="); eq > 0 {
			name, val = tok[:eq], tok[eq+1:]
		}
		if !hostFlagNames[name] {
			continue
		}
		if val == "" && i+1 < len(argv) {
			val = argv[i+1]
		}
		v := strings.TrimSpace(val)
		for _, part := range strings.Split(v, `\`) {
			if part == v {
				continue
			}
			h := next35PartHost(part)
			if next35HostLike(h) && !reserved[h] &&
				!next39LoopbackHost(h) {
				return true
			}
		}
		norm := v
		norm = strings.ReplaceAll(norm, "\uff61", ".")
		norm = strings.ReplaceAll(norm, "\u2024", ".")
		norm = strings.ReplaceAll(norm, "\ufeff", "")
		norm = strings.ReplaceAll(norm, "\u200b", "")
		if strings.Contains(norm, "\uff1a") {
			rest := norm[strings.Index(norm, "\uff1a")+len("\uff1a"):]
			norm = strings.TrimLeft(rest, "\uff0f/\\")
		}
		octal := false
		if parts := strings.Split(norm, "."); len(parts) == 4 {
			octal = true
			for _, p := range parts {
				if len(p) < 2 || p[0] != '0' {
					octal = false
				}
				for _, c := range p {
					if c < '0' || c > '7' {
						octal = false
					}
				}
			}
		}
		doubleDot := strings.Contains(norm, "..")
		if octal {
			// Octal-IP digit roop hostlike nahi
			// banta -- phir bhi reserve se bahar hai.
			return true
		}
		if norm != v || doubleDot {
			h := next35PartHost(
				strings.ReplaceAll(norm, "..", "."))
			if next35HostLike(h) && !reserved[h] &&
				!next39LoopbackHost(h) {
				return true
			}
		}
	}
	return false
}

// argvNext44Trap is the combined NEXT44 guard for the
// three derivation/rewrite choke points.
func argvNext44Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next44WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next44EnvTrap(argv, reserved) {
		return true
	}
	if next44URLHostTrap(argv, reserved) {
		return true
	}
	if next44HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next44SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next44GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next44KnownTrapBody(body, countContext,
				multContext) {
				return true
			}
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
			if next44BodyTrap(body, multContext) ||
				next44HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next44BodyTrap(body, multContext) ||
					next44HostValueBody(body) {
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
			"wordlist", "cap", "everything",
			"all-ports", "payloads", "executor",
			"template-dir", "keystore", "truststore",
			"file-dest", "own-account", "ai-provider",
			"ai-base", "admin-account":
			continue
		}
		if next44SeededExemptBodies[body] &&
			!next31ExactIn(body, next44AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next44MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next44HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next44AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next44MultiplierBodies) {
			return true
		}
		if next44HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next44HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next44BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next44BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next44AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext44Trap: stdin round-9 roop. Sirf
// BudgetFromArgv par.
func stdinNext44Trap(argv []string, stdin string) bool {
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
		if strings.HasPrefix(trim, `\/\/`) ||
			next44SchemeNoSlashRe.MatchString(trim) {
			return true
		}
	}
	return false
}
