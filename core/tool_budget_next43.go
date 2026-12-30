package core

// NEXT43 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT42
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: 619+90 argv/stdin shape
// me derive mile; pehle se band shape -- module-dir/
// throttle-cap/every-host/no-budget/check-list/
// bridge-node/cascade-proxy, https:/// https:/ https:
// percent-host/U+3002/int-IP URL, stdin list/BOM/ZW --
// repeat nahi kiye, already-band named. Lab: node
// WHATWG URL parser me htt<TAB>ps://other ka host
// other hai (tab strip), \x01https://other ka host
// other hai (leading C0 strip), ftp:/other, ftp:other,
// ws:other, wss:///other ka host other hai (special
// scheme slash-count), https://*.other ka host
// *.other hai (wildcard expansion). git:///other ka
// WHATWG host khaali hai -- wahan daava sirf parser-
// differential/reserve-mismatch fail-closed hai, lab
// fetch daava nahi. Baaki parivar derivation+parser
// semantics proof par hain):
//
//  1. Wrapper argv0 round-11: interpreter/build-tool/
//     config-mgmt/container-runtime argv0 ke peeche
//     invented -rl pin derive hota tha. bash/sh/python/
//     php/wsl/curl/wget/ncat/socat/ssh/go seeded/
//     catalog/named flip hai, trap nahi banaya.
//  2. Config round-14, rate round-14, expansion
//     round-6, daemon round-11, negation round-8,
//     list round-7, proxy round-5, auth-file round-5:
//     har context me exact body. everything/all-ports/
//     payloads count-context trap pehle se, rate-pin
//     par honest -- flip named. executor multiplier
//     pehle se, template-dir positive pin, keystore/
//     truststore/checks/custom-host/file-dest named --
//     flip named honest, trap nahi.
//  3. Parallelism round-14: shard/slice/segment/pool/
//     queue/buffer/window/frame/page/block/cluster/
//     fleet/swarm/squad/team/crew size+count sirf
//     bina-rate-pin; rate pin ho to cap-bound honest.
//  4. Host-value round-9 (custom-base/root/home/
//     landing/portal/replica/failover + suffix -base/
//     -root/-home/-landing/-portal/-replica/-standby/
//     -failover/-backup/-alternate/-canonical/
//     -frontend/-partner/-vendor/-provider/-client/
//     -customer/-tenant/-account/-org/-namespace/
//     -region/-zone, value-aware, wahi host/loopback
//     honest; own-account/ai-provider/ai-base/
//     admin-account seeded exact exempt), header
//     round-8 (suffix -mirror/-replica/-standby/
//     -failover/-backup/-alternate/-canonical/
//     -landing/-portal/-home/-root/-base/-partner/
//     -vendor/-provider/-client/-customer, value-
//     aware; Referer/Origin/Location/X-Tenant/X-Org
//     named honest waisa hi), env round-11 (suffix
//     _LANDING/_PORTAL/_REPLICA/_STANDBY/_FAILOVER/
//     _BACKUP/_ALTERNATE/_CANONICAL/_PARTNER/_VENDOR/
//     _PROVIDER/_CLIENT/_CUSTOMER/_TENANT/_ACCOUNT/
//     _ORG/_NAMESPACE/_REGION/_ZONE/_FRONTEND value-
//     aware; DEBIAN_FRONTEND=noninteractive value
//     hostlike nahi, honest). Value position exempt.
//  5. URL-host normalization round-6: scheme ke andar
//     tab/CR/LF, leading C0 control, ftp/ws/wss
//     slash-count roop (///, /, bina slash), git/ssh/
//     gopher/dict/ldap triple-slash, wildcard host
//     *./https://*. roop. Leading tab/LF/CR/space URL
//     counted host honest flip hai; https/http slash-
//     count, percent-host, U+3002/U+FF0E, int-IP URL
//     pehle se band, repeat nahi.
//  6. Attached-short/glued-long round-2: naye short
//     letter -t/-s/-x/-a/-b/-c/-e/-f/-g/-j/-k/-m/-n/
//     -o/-p/-q/-r/-v/-y/-z ke saath chipka URL/host,
//     --endpoint/--server/--site/--address/--origin/
//     --base/--mirror glued roop host reserve ke
//     bahar derive hota tha.
//  7. Host-flag round-2: wildcard *. value, &/+/~
//     separator list, percent-host, U+3002/U+FF0E
//     host, quoted/angle/underscore host, IPv6-mapped
//     [::ffff:other] roop (value-aware, wahi host/
//     loopback/mapped-loopback honest). Comma-list
//     counted, [::1] loopback honest waisa hi.
//  8. Syntax round-5: bare positional (camel samet)
//     NEXT43 known-trap, colon/bracket/prefix/
//     underscore/assign widening, trailing --/-/-
//     underscore, separator-joined --all/assets roop,
//     -- separator ke baad trap body, - ke baad bare
//     unreserved host. Benign positional/assignment/
//     -- ke baad benign, - ke baad URL counted honest.
//  9. Stdin round-8: wildcard *. line (reserved base
//     samet -- expansion reserve se bahar), ftp/ws/
//     wss slash-count line, leading C0 URL line,
//     https://*. line. Counted host/:443/CRLF/trim/
//     trailing-dot/xn--/8.8.8.8 stdin honest waisa hi.
// 10. Abbrev round-14: naye body ka proper-prefix,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strconv"
	"strings"
)

var next43AlwaysBodies = []string{
	// Config/code-load round-14.
	"notebook-file", "playbook-file", "recipe-file", "formula-file",
	"blueprint-file", "scaffold-dir", "migration-dir", "snapshot-dir",
	"bundle-file", "package-file", "addon-dir", "macro-file",
	"snippet-dir", "alias-file", "function-dir",
	// Rate synonym round-14.
	"flow-cap", "requests-cap", "hits-cap", "calls-cap",
	"queries-cap", "probes-cap", "scans-cap", "checks-cap",
	"attempts-cap", "tries-cap", "events-cap", "messages-cap",
	"packets-cap", "cap-window", "budget-window", "allowance-window",
	"ceiling-window", "max-window", "peak-window",
	// Expansion round-6 (everything/all-ports flip named).
	"all-assets", "all-records", "all-entries", "all-items",
	"all-nodes", "all-servers", "all-machines", "all-devices",
	"all-interfaces", "all-networks", "all-subnets", "all-routes",
	"all-zones", "all-regions", "all-clusters", "all-namespaces",
	"all-tenants", "all-accounts", "all-users", "all-clients",
	"all-customers", "all-orgs", "full-inventory", "total-inventory",
	"complete-inventory", "exhaustive-scan", "mega-scan", "omni-scan",
	"pan-scan", "hyper-scan", "super-scan", "ultra-scan",
	"max-scan", "total-scan", "full-sweep", "wide-sweep",
	"broad-sweep", "complete-sweep", "exhaustive-sweep",
	// Daemon round-11.
	"detached-mode", "listener-mode", "acceptor-mode", "worker-mode",
	"agent-mode", "helper-mode", "sidecar-mode", "supervisor-mode",
	"monitor-mode", "sentinel-mode", "guardian-mode", "keeper-mode",
	"janitor-mode", "reaper-mode", "sweeper-mode", "collector-mode",
	"harvester-mode", "crawler-mode", "spider-mode", "bot-mode",
	"robot-mode", "automaton-mode", "perpetual-mode", "nonstop-mode",
	"evergreen-mode",
	// Negation round-8.
	"no-quota", "zero-pause", "zero-sleep", "immediate-mode",
	"realtime-mode", "live-mode", "overdrive-mode", "warpspeed",
	"ludicrous-speed", "breakneck", "lightning-mode", "thunder-mode",
	"storm-mode", "hurricane-mode", "tornado-mode", "rocket-mode",
	"bullet-mode", "ungoverned", "unrestrained", "unbridled",
	"unchained", "unfettered",
	// List-file round-7.
	"assets-file", "records-file", "entries-file", "items-file",
	"nodes-file", "servers-file", "machines-file", "devices-file",
	"interfaces-file", "networks-file", "subnets-file", "routes-file",
	"zones-file", "regions-file", "clusters-file", "namespaces-file",
	"tenants-file", "accounts-file", "users-file", "clients-file",
	"customers-file", "orgs-file", "roster-file", "census-file",
	"survey-file", "audit-list", "task-list", "job-list",
	"work-list", "queue-list", "backlog-list", "pending-list",
	"todo-list",
	// Proxy/VPN/tunnel round-5.
	"onion-routing", "garlic-routing", "mixnet", "anonymizer",
	"anonymiser", "relay-chain", "relay-network", "bridge-nodes",
	"rendezvous-point", "eepsite", "i2p-router", "tor-bridge",
	"vpn-chain", "multi-hop", "single-hop", "double-hop",
	"triple-hop",
	// Auth-file round-5.
	"vault-token", "secret-token", "master-token", "root-token",
	"admin-token", "service-token", "system-token", "machine-token",
	"device-token", "user-token", "account-token", "tenant-token",
	"org-token", "server-token", "host-token", "node-token",
	"cluster-token", "namespace-token", "api-key-file", "secret-file",
	"token-dir", "credential-dir", "credentials-dir", "password-dir",
	"passphrase-file", "pin-file", "otp-file", "totp-file",
	"mfa-file", "biometric-file", "retina-file", "iris-file",
	"face-file", "voice-file",
}

var next43MultiplierBodies = []string{
	"shard-size", "slice-size", "slice-count",
	"segment-size", "segment-count", "pool-count",
	"queue-count", "buffer-count", "window-count",
	"frame-size", "frame-count", "page-count",
	"block-size", "block-count", "cluster-size",
	"cluster-count", "fleet-size", "fleet-count",
	"swarm-size", "swarm-count", "squad-size",
	"team-size", "crew-size",
}

var next43HostValueBodies = []string{
	"custom-base", "custom-root", "custom-home",
	"custom-landing", "custom-portal", "custom-replica",
	"custom-failover",
}

var next43WrapperArgv0 = []string{
	"haskell", "ghci", "irb", "pry",
	"sbcl", "chez", "mit-scheme", "scons",
	"doit", "fabric", "salt", "puppet",
	"chef", "cfengine", "lxc", "incus",
	"multipass", "lima", "colima", "finch",
	"nerdctl", "buildah", "skopeo", "crun",
	"runc", "youki", "gvisor", "kata",
	"firecracker",
}

// next43SeededExemptBodies: seeded/pinned exact body jo
// naye trap body ka proper prefix hai, plus flip named
// exact body.
var next43SeededExemptBodies = map[string]bool{
	"everything": true, "all-ports": true, "payloads": true,
	"executor": true, "template-dir": true, "templates-dir": true,
	"nuclei-templates": true, "keystore": true, "truststore": true,
	"checks": true, "custom-host": true, "file-dest": true,
	"own-account": true, "ai-provider": true, "ai-base": true,
	"admin-account": true,
	"notebook":      true, "playbook": true, "recipe": true,
	"formula": true, "blueprint": true, "scaffold": true,
	"migration": true, "snapshot": true, "bundle": true,
	"package": true, "addon": true, "macro": true,
	"snippet": true, "alias": true, "function": true,
	"flow": true, "requests": true, "hits": true, "calls": true,
	"queries": true, "probes": true, "scans": true,
	"attempts": true, "tries": true, "events": true,
	"messages": true, "packets": true, "cap": true,
	"budget": true, "allowance": true, "ceiling": true,
	"max": true, "peak": true, "all": true, "full": true,
	"total": true, "complete": true, "exhaustive": true,
	"mega": true, "omni": true, "pan": true, "hyper": true,
	"super": true, "ultra": true, "wide": true, "broad": true,
	"detached": true, "listener": true, "acceptor": true,
	"worker": true, "agent": true, "helper": true,
	"sidecar": true, "supervisor": true, "monitor": true,
	"sentinel": true, "guardian": true, "keeper": true,
	"janitor": true, "reaper": true, "sweeper": true,
	"collector": true, "harvester": true, "crawler": true,
	"spider": true, "bot": true, "robot": true,
	"automaton": true, "perpetual": true, "nonstop": true,
	"evergreen": true, "no": true, "zero": true,
	"immediate": true, "realtime": true, "live": true,
	"overdrive": true, "ludicrous": true, "break": true,
	"lightning": true, "thunder": true, "storm": true,
	"hurricane": true, "tornado": true, "rocket": true,
	"bullet": true, "roster": true, "census": true,
	"survey": true, "audit": true, "task": true, "job": true,
	"work": true, "queue": true, "backlog": true,
	"pending": true, "todo": true, "onion": true,
	"garlic": true, "relay": true, "bridge": true,
	"rendezvous": true, "i2p": true, "tor": true, "vpn": true,
	"multi": true, "single": true, "double": true,
	"triple": true, "vault": true, "secret": true,
	"master": true, "root": true, "admin": true,
	"service": true, "system": true, "machine": true,
	"device": true, "user": true, "account": true,
	"tenant": true, "org": true, "server": true, "host": true,
	"node": true, "cluster": true, "namespace": true,
	"api": true, "token": true, "credential": true,
	"credentials": true, "password": true, "passphrase": true,
	"pin": true, "otp": true, "totp": true, "mfa": true,
	"biometric": true, "retina": true, "iris": true,
	"face": true, "voice": true, "custom": true,
	"shard": true, "slice": true, "segment": true,
	"pool": true, "buffer": true, "window": true,
	"frame": true, "page": true, "block": true, "fleet": true,
	"swarm": true, "squad": true, "team": true, "crew": true,
	"base": true, "home": true, "landing": true,
	"portal": true, "replica": true, "standby": true,
	"failover": true, "backup": true, "alternate": true,
	"canonical": true, "frontend": true, "partner": true,
	"vendor": true, "provider": true, "client": true,
	"customer": true, "region": true, "zone": true,
	"file": true, "dir": true, "list": true, "mode": true,
	"inventory": true, "scan": true, "sweep": true,
	"routing": true, "chain": true, "network": true,
	"nodes": true, "point": true, "router": true,
	"hop": true, "key": true, "assets": true,
	"records": true, "entries": true, "items": true,
	"servers": true, "machines": true, "devices": true,
	"interfaces": true, "networks": true, "subnets": true,
	"routes": true, "zones": true, "regions": true,
	"clusters": true, "namespaces": true, "tenants": true,
	"accounts": true, "users": true, "clients": true,
	"customers": true, "orgs": true, "speed": true,
	"size": true, "count": true, "interface": true,
	"entry": true, "item": true, "record": true,
	"asset": true, "subnet": true, "route": true,
}

var (
	next43AttachedSepRe = regexp.MustCompile(
		"^--?([a-z][a-z0-9-]*)(;|\\||&|\\$\\(|`|>|<)")
	next43ColonAssignRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9_-]*):`)
	next43BracketRe = regexp.MustCompile(
		`^--?([a-z][a-z0-9-]*)\[[0-9]*\]`)
	next43TrailPunctRe = regexp.MustCompile(
		`^--([a-z][a-z0-9-]*)([.:/?#@~+%])`)
	next43BareTrailRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9-]*)([./#])`)
	next43ShortAttachedRe = regexp.MustCompile(
		`^-[tsxabcefgjkmnopqrvyz](https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next43GluedLongRe = regexp.MustCompile(
		`^--(endpoint|server|site|address|origin|base|mirror)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next43SchemeTabRe = regexp.MustCompile(
		"^[A-Za-z][A-Za-z0-9+.-]*[\t\r\n][A-Za-z0-9+.\t\r\n-]*:")
	next43SpecialSlashRe = regexp.MustCompile(
		`(?i)^(ftp|ws|wss):(/{3}|/[^/]|[^/\\])`)
	next43TripleSlashRe = regexp.MustCompile(
		`(?i)^(git|ssh|gopher|dict|ldap):///`)
	next43PercentRe = regexp.MustCompile(`%([0-9a-fA-F]{2})`)
)

func next43BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next43AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next43MultiplierBodies) {
		return true
	}
	return false
}

func next43HostValueBody(body string) bool {
	if next43SeededExemptBodies[body] {
		switch body {
		case "own-account", "ai-provider", "ai-base",
			"admin-account":
			return false
		}
	}
	if next31ExactIn(body, next43HostValueBodies) {
		return true
	}
	for _, suf := range []string{
		"-base", "-root", "-home", "-landing",
		"-portal", "-replica", "-standby", "-failover",
		"-backup", "-alternate", "-canonical",
		"-frontend", "-partner", "-vendor",
		"-provider", "-client", "-customer",
		"-tenant", "-account", "-org", "-namespace",
		"-region", "-zone",
	} {
		if strings.HasSuffix(body, suf) &&
			len(body) > len(suf) {
			return true
		}
	}
	return false
}

func next43AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] ||
		next41SeededExemptBodies[body] ||
		next42SeededExemptBodies[body] ||
		next43SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next43MultiplierBodies) {
		return false
	}
	// custom-/every- prefix abbrev: custom-origi,
	// every-hos roop prior host-value/expansion body
	// ka proper prefix hai.
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"origin", "location", "referer",
				"site", "dest", "link", "hostname",
				"address", "base", "root", "home",
				"landing", "portal", "replica",
				"failover", "host", "domain", "url",
				"endpoint",
			} {
				if rest != w &&
					strings.HasPrefix(w, rest) &&
					len(rest) >= 2 {
					return true
				}
			}
		}
	}
	lists := [][]string{
		next43AlwaysBodies, next43HostValueBodies,
		next42AlwaysBodies, next42HostValueBodies,
	}
	if multContext {
		lists = append(lists, next43MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next43KnownTrapBody(body string, countContext, multContext bool) bool {
	if next43BodyTrap(body, multContext) ||
		next43HostValueBody(body) {
		return true
	}
	return next42KnownTrapBody(body, countContext,
		multContext)
}

// next43SyntaxTrap: bare positional / colon assignment /
// bracket / prefix / underscore-suffix / shell-attached /
// trailing-punctuation / trailing-dash-underscore /
// separator-joined widening, core exact known trap body
// (NEXT43+42 samet).
func next43SyntaxTrap(tok string, countContext, multContext bool, nextVal string, reserved map[string]bool) bool {
	known := func(body string) bool {
		return next43KnownTrapBody(body, countContext,
			multContext)
	}
	if !strings.HasPrefix(tok, "-") &&
		!strings.ContainsAny(tok, "_=:./\\") {
		body := strings.ToLower(tok)
		if next31ExactIn(body, next43AlwaysBodies) {
			return true
		}
		if camel := next37CamelJoined(tok); camel != body &&
			next31ExactIn(camel, next43AlwaysBodies) {
			return true
		}
	}
	if m := next43ColonAssignRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		body := strings.ToLower(m[1])
		for _, list := range [][]string{
			next43AlwaysBodies, next42AlwaysBodies,
		} {
			if next31ExactIn(body, list) {
				return true
			}
		}
	}
	if m := next43BracketRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if m := next43AttachedSepRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if m := next43TrailPunctRe.FindStringSubmatch(tok); m != nil {
		if known(m[1]) {
			return true
		}
	}
	if m := next43BareTrailRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(tok, "://") {
		if next31ExactIn(strings.ToLower(m[1]),
			next43AlwaysBodies) {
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
		if strings.Contains(rest, "_") {
			first := strings.ToLower(
				strings.Split(rest, "_")[0])
			for _, list := range [][]string{
				next43AlwaysBodies,
				next42AlwaysBodies,
			} {
				if next31ExactIn(first, list) {
					return true
				}
			}
		}
		// Trailing --/-/underscore roop.
		trimmed := strings.TrimRight(body, "-")
		if trimmed != body && known(trimmed) {
			return true
		}
		rawTrim := strings.TrimRight(
			strings.ToLower(rest), "_-")
		if rawTrim != strings.ToLower(rest) &&
			known(strings.ReplaceAll(rawTrim, "_", "-")) {
			return true
		}
		if j := strings.Index(rest, "__"); j > 0 {
			if known(strings.ReplaceAll(
				strings.ToLower(rest[:j]), "_", "-")) {
				return true
			}
		}
		// Uppercase/camel/dot roop known body ka
		// (value-aware: wahi host/loopback/gair-host
		// value honest, --extraHost lab flip named).
		valTrap := nextVal == "" ||
			next39ValueHostTrap(nextVal, reserved)
		if valTrap && rest != strings.ToLower(rest) &&
			known(body) {
			return true
		}
		if camel := next37CamelJoined(tok); valTrap &&
			camel != body && known(camel) {
			return true
		}
		if valTrap && strings.Contains(body, ".") &&
			known(strings.ReplaceAll(body, ".", "-")) {
			return true
		}
		// Separator-joined --all/assets roop.
		joined := strings.NewReplacer(
			"/", "-", ":", "-", "@", "-", "#", "-",
			"?", "-", "~", "-", "%", "-", "+", "-",
		).Replace(body)
		if joined != body && known(joined) {
			return true
		}
	}
	if m := next40AssignTrapRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		if next31ExactIn(strings.ToLower(m[1]),
			next43AlwaysBodies) {
			return true
		}
	}
	return false
}

// next43EnvTrap: env round-11 (value position exempt).
func next43EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_LANDING", "_PORTAL", "_REPLICA",
			"_STANDBY", "_FAILOVER", "_BACKUP",
			"_ALTERNATE", "_CANONICAL", "_PARTNER",
			"_VENDOR", "_PROVIDER", "_CLIENT",
			"_CUSTOMER", "_TENANT", "_ACCOUNT",
			"_ORG", "_NAMESPACE", "_REGION",
			"_ZONE", "_FRONTEND",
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

// next43HeaderTrap: header round-8 suffix widening.
func next43HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"mirror", "replica", "standby", "failover",
		"backup", "alternate", "canonical", "landing",
		"portal", "home", "root", "base", "partner",
		"vendor", "provider", "client", "customer",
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

// next43URLHostTrap: URL-host normalization round-6
// (value position exempt). Value-aware: wahi host/
// loopback honest, wildcard expansion hamesha refuse.
func next43URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		if strings.Contains(tok, "://*.") ||
			strings.HasPrefix(tok, "*.") {
			return true
		}
		shape := false
		if len(tok) > 1 && tok[0] < 0x20 &&
			tok[0] != '\t' && tok[0] != '\n' &&
			tok[0] != '\r' && strings.Contains(tok, "://") {
			shape = true
		}
		if next43SchemeTabRe.MatchString(tok) {
			shape = true
		}
		if next43SpecialSlashRe.MatchString(tok) ||
			next43TripleSlashRe.MatchString(tok) {
			shape = true
		}
		if !shape {
			continue
		}
		h := next35PartHost(tok)
		if !next35HostLike(h) {
			// Scheme-tab/C0 roop me part-host khaali
			// ho sakta hai -- colon ke baad ka host
			// haath se nikaalo.
			rest := tok
			if j := strings.Index(rest, ":"); j >= 0 {
				rest = rest[j+1:]
			}
			rest = strings.TrimLeft(rest, "/\\")
			h = next35PartHost(rest)
		}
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

// next43HostFlagTrap: host-flag wildcard / &+~ list /
// percent / U+3002-U+FF0E / quoted-angle-underscore /
// IPv6-mapped roop (value-aware).
func next43HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		if strings.HasPrefix(v, "*.") {
			return true
		}
		if strings.HasPrefix(v, "[::ffff:") &&
			strings.HasSuffix(v, "]") {
			inner := v[len("[::ffff:") : len(v)-1]
			if !next39LoopbackHost(inner) &&
				inner != "127.0.0.1" {
				return true
			}
			continue
		}
		for _, part := range strings.FieldsFunc(v,
			func(r rune) bool {
				return r == '&' || r == '+' || r == '~'
			}) {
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
		norm = strings.ReplaceAll(norm, "\u3002", ".")
		norm = strings.ReplaceAll(norm, "\uff0e", ".")
		norm = next43PercentRe.ReplaceAllStringFunc(norm,
			func(m string) string {
				n, err := strconv.ParseInt(m[1:], 16, 32)
				if err != nil {
					return m
				}
				return string(rune(n))
			})
		norm = strings.Trim(norm, "\"'<>")
		if strings.Contains(norm, "_") {
			norm = strings.ReplaceAll(norm, "_", ".")
		}
		if norm != v {
			h := next35PartHost(norm)
			if next35HostLike(h) && !reserved[h] &&
				!next39LoopbackHost(h) {
				return true
			}
		}
	}
	return false
}

// argvNext43Trap is the combined NEXT43 guard for the
// three derivation/rewrite choke points.
func argvNext43Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next43WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next43EnvTrap(argv, reserved) {
		return true
	}
	if next43URLHostTrap(argv, reserved) {
		return true
	}
	if next43HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		nextVal := ""
		if i+1 < len(argv) {
			nextVal = argv[i+1]
		}
		if i > 0 && next43SyntaxTrap(tok, countContext,
			multContext, nextVal, reserved) {
			return true
		}
		if i > 0 && (next43ShortAttachedRe.MatchString(tok) ||
			next43GluedLongRe.MatchString(tok)) {
			return true
		}
		// -- separator ke baad trap body.
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next43KnownTrapBody(body, countContext,
				multContext) {
				return true
			}
			if camel := next37CamelJoined(nxt); camel != body &&
				next31ExactIn(camel, next43AlwaysBodies) {
				return true
			}
		}
		// - ke baad bare unreserved host.
		if tok == "-" && i+1 < len(argv) {
			nxt := argv[i+1]
			if !strings.Contains(nxt, "://") {
				h := next35PartHost(nxt)
				if next35HostLike(h) && !reserved[h] &&
					!next39LoopbackHost(h) &&
					strings.Contains(h, ".") {
					return true
				}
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
			if next43BodyTrap(body, multContext) ||
				next43HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next43BodyTrap(body, multContext) ||
					next43HostValueBody(body) {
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
		if next43SeededExemptBodies[body] &&
			!next31ExactIn(body, next43AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next43MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next43HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next43AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next43MultiplierBodies) {
			return true
		}
		if next43HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next43HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next43BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next43BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next43BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next43AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext43Trap: stdin round-8 roop jo host hisaab se
// bahar derive hota tha. Sirf BudgetFromArgv par.
func stdinNext43Trap(argv []string, stdin string) bool {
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
		if strings.HasPrefix(trim, "*.") ||
			strings.Contains(trim, "://*.") {
			return true
		}
		if next43SpecialSlashRe.MatchString(trim) ||
			next43TripleSlashRe.MatchString(trim) {
			return true
		}
		if len(line) > 1 && line[0] < 0x20 &&
			line[0] != '\t' && line[0] != '\n' &&
			line[0] != '\r' &&
			strings.Contains(line, "://") {
			return true
		}
	}
	return false
}
