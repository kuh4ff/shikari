package core

import (
	"strings"
	"testing"
)

// NEXT43 lease lane: wrapper-r11/config-r14/rate-r14/
// expansion-r6/daemon-r11/negation-r8/list-r7/proxy-r5/
// auth-r5/parallelism-r14/host-value-r9/header-r8/
// env-r11/URL-normalization-r6/syntax-r5/attached-
// short-r2/host-flag-r2/stdin-r8/abbrev-r14 trap refuse
// proof, positive control ke saath (evidence next43
// header me).
func TestNext43TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies r14/r6/r11/r8/r7/r5 (204).
	for _, b := range []string{
		"notebook-file", "playbook-file", "recipe-file", "formula-file",
		"blueprint-file", "scaffold-dir", "migration-dir", "snapshot-dir",
		"bundle-file", "package-file", "addon-dir", "macro-file",
		"snippet-dir", "alias-file", "function-dir", "flow-cap",
		"requests-cap", "hits-cap", "calls-cap", "queries-cap",
		"probes-cap", "scans-cap", "checks-cap", "attempts-cap",
		"tries-cap", "events-cap", "messages-cap", "packets-cap",
		"cap-window", "budget-window", "allowance-window", "ceiling-window",
		"max-window", "peak-window", "all-assets", "all-records",
		"all-entries", "all-items", "all-nodes", "all-servers",
		"all-machines", "all-devices", "all-interfaces", "all-networks",
		"all-subnets", "all-routes", "all-zones", "all-regions",
		"all-clusters", "all-namespaces", "all-tenants", "all-accounts",
		"all-users", "all-clients", "all-customers", "all-orgs",
		"full-inventory", "total-inventory", "complete-inventory", "exhaustive-scan",
		"mega-scan", "omni-scan", "pan-scan", "hyper-scan",
		"super-scan", "ultra-scan", "max-scan", "total-scan",
		"full-sweep", "wide-sweep", "broad-sweep", "complete-sweep",
		"exhaustive-sweep", "detached-mode", "listener-mode", "acceptor-mode",
		"worker-mode", "agent-mode", "helper-mode", "sidecar-mode",
		"supervisor-mode", "monitor-mode", "sentinel-mode", "guardian-mode",
		"keeper-mode", "janitor-mode", "reaper-mode", "sweeper-mode",
		"collector-mode", "harvester-mode", "crawler-mode", "spider-mode",
		"bot-mode", "robot-mode", "automaton-mode", "perpetual-mode",
		"nonstop-mode", "evergreen-mode", "no-quota", "zero-pause",
		"zero-sleep", "immediate-mode", "realtime-mode", "live-mode",
		"overdrive-mode", "warpspeed", "ludicrous-speed", "breakneck",
		"lightning-mode", "thunder-mode", "storm-mode", "hurricane-mode",
		"tornado-mode", "rocket-mode", "bullet-mode", "ungoverned",
		"unrestrained", "unbridled", "unchained", "unfettered",
		"assets-file", "records-file", "entries-file", "items-file",
		"nodes-file", "servers-file", "machines-file", "devices-file",
		"interfaces-file", "networks-file", "subnets-file", "routes-file",
		"zones-file", "regions-file", "clusters-file", "namespaces-file",
		"tenants-file", "accounts-file", "users-file", "clients-file",
		"customers-file", "orgs-file", "roster-file", "census-file",
		"survey-file", "audit-list", "task-list", "job-list",
		"work-list", "queue-list", "backlog-list", "pending-list",
		"todo-list", "onion-routing", "garlic-routing", "mixnet",
		"anonymizer", "anonymiser", "relay-chain", "relay-network",
		"bridge-nodes", "rendezvous-point", "eepsite", "i2p-router",
		"tor-bridge", "vpn-chain", "multi-hop", "single-hop",
		"double-hop", "triple-hop", "vault-token", "secret-token",
		"master-token", "root-token", "admin-token", "service-token",
		"system-token", "machine-token", "device-token", "user-token",
		"account-token", "tenant-token", "org-token", "server-token",
		"host-token", "node-token", "cluster-token", "namespace-token",
		"api-key-file", "secret-file", "token-dir", "credential-dir",
		"credentials-dir", "password-dir", "passphrase-file", "pin-file",
		"otp-file", "totp-file", "mfa-file", "biometric-file",
		"retina-file", "iris-file", "face-file", "voice-file",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--notebook-file", "/tmp/x"),
		add(count, "--all-assets"),
		add(pacing, "--no-quota"),
		add(rate, "all-assets"),
		add(rate, "ALL-ASSETS"),
		add(rate, "allAssets"))
	// Parallelism round-14: bina rate pin.
	for _, b := range []string{
		"shard-size", "slice-size", "slice-count", "segment-size",
		"segment-count", "pool-count", "queue-count", "buffer-count",
		"window-count", "frame-size", "frame-count", "page-count",
		"block-size", "block-count", "cluster-size", "cluster-count",
		"fleet-size", "fleet-count", "swarm-size", "swarm-count",
		"squad-size", "team-size", "crew-size",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--shard-size", "100"))
	// Wrapper argv0 round-11.
	for _, w := range []string{
		"haskell", "ghci", "irb", "pry",
		"sbcl", "chez", "mit-scheme", "scons",
		"doit", "fabric", "salt", "puppet",
		"chef", "cfengine", "lxc", "incus",
		"multipass", "lima", "colima", "finch",
		"nerdctl", "buildah", "skopeo", "crun",
		"runc", "youki", "gvisor", "kata",
		"firecracker",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-9 value-aware.
	for _, b := range []string{
		"custom-base", "custom-root", "custom-home", "custom-landing",
		"custom-portal", "custom-replica", "custom-failover", "foo-base",
		"foo-root", "foo-home", "foo-landing", "foo-portal",
		"foo-replica", "foo-standby", "foo-failover", "foo-backup",
		"foo-alternate", "foo-canonical", "foo-frontend", "foo-partner",
		"foo-vendor", "foo-provider", "foo-client", "foo-customer",
		"foo-tenant", "foo-account", "foo-org", "foo-namespace",
		"foo-region", "foo-zone",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Header round-8 value-aware.
	for _, h := range []string{
		"Mirror", "Replica", "Standby", "Failover",
		"Backup", "Alternate", "Canonical", "Landing",
		"Portal", "Home", "Root", "Base",
		"Partner", "Vendor", "Provider", "Client",
		"Customer",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-11.
	for _, e := range []string{
		"LANDING", "PORTAL", "REPLICA", "STANDBY",
		"FAILOVER", "BACKUP", "ALTERNATE", "CANONICAL",
		"PARTNER", "VENDOR", "PROVIDER", "CLIENT",
		"CUSTOMER", "TENANT", "ACCOUNT", "ORG",
		"NAMESPACE", "REGION", "ZONE", "FRONTEND",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-6.
	for _, u := range []string{
		"htt\tps://other.example.test/",
		"htt\nps://other.example.test/",
		"htt\rps://other.example.test/",
		"https\t://other.example.test/",
		"\x01https://other.example.test/",
		"\x00https://other.example.test/",
		"\x1fhttps://other.example.test/",
		"ftp:///other.example.test/",
		"ftp:/other.example.test/",
		"ftp:other.example.test",
		"ws:///other.example.test/",
		"ws:/other.example.test/",
		"ws:other.example.test",
		"wss:///other.example.test/",
		"wss:/other.example.test/",
		"git:///other.example.test/repo",
		"ssh:///other.example.test/",
		"gopher:///other.example.test/",
		"dict:///other.example.test/",
		"ldap:///other.example.test/",
		"https://*.other.example.test/",
		"*.other.example.test",
		"*.lab.example.test",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Attached-short round-2 / glued-long.
	for _, tok := range []string{
		"-thttps://other.example.test/",
		"-shttps://other.example.test/",
		"-xhttps://other.example.test/",
		"-ahttps://other.example.test/",
		"-bhttps://other.example.test/",
		"-chttps://other.example.test/",
		"-ehttps://other.example.test/",
		"-fhttps://other.example.test/",
		"-ghttps://other.example.test/",
		"-jhttps://other.example.test/",
		"-khttps://other.example.test/",
		"-mhttps://other.example.test/",
		"-nhttps://other.example.test/",
		"-ohttps://other.example.test/",
		"-phttps://other.example.test/",
		"-qhttps://other.example.test/",
		"-rhttps://other.example.test/",
		"-vhttps://other.example.test/",
		"-yhttps://other.example.test/",
		"-zhttps://other.example.test/",
		"-tother.example.test",
		"-xother.example.test",
		"--endpointother.example.test",
		"--serverother.example.test",
		"--siteother.example.test",
		"--addressother.example.test",
		"--originother.example.test",
		"--baseother.example.test",
		"--mirrorother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-2.
	for _, v := range []string{
		"*.other.example.test", "*.example.test",
		"*.lab.example.test",
		"other.example.test&lab.example.test",
		"other.example.test+lab.example.test",
		"other.example.test~lab.example.test",
		"%6fther.example.test",
		"other\u3002example.test",
		"other\uff0eexample.test",
		"\"other.example.test\"",
		"'other.example.test'",
		"<other.example.test>",
		"other_example.test",
		"[::ffff:8.8.8.8]",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-5.
	for _, s := range []string{
		"all-assets:1", "--all-assets[]",
		"--all-assets[0]", "--no-all-assets",
		"--enable-all-assets", "--with-all-assets",
		"--use-all-assets", "--all-assets_list",
		"--all-assets;other", "--all-assets|other",
		"--all-assets&other", "--all-assets$(other)",
		"--all-assets>other", "all-assets=1",
		"--all-assets.", "--all-assets/",
		"all-assets.", "all-assets/",
		"--all-assets--", "--all-assets-",
		"--all-assets_", "--all-assets__x",
		"--all/assets", "--all:assets",
		"--all@assets", "--all#assets",
		"--all?assets", "--all~assets",
		"--all%assets", "--all+assets",
		"--ALL-ASSETS", "--All-Assets",
		"--allAssets", "--all_assets",
		"--EVERY-HOST", "--Every-Host",
		"--everyHost", "--every.host",
	} {
		refuse = append(refuse, add(rate, s))
	}
	refuse = append(refuse,
		add(rate, "--", "--all-assets"),
		add(rate, "--", "all-assets"),
		add(rate, "-", "other.example.test"))
	// Abbrev round-14 (proper prefix namune).
	for _, s := range []string{
		"--notebook-fil", "--flow-ca", "--all-asset",
		"--detached-mod", "--no-quot", "--assets-fil",
		"--onion-routin", "--vault-toke", "--custom-bas",
		"--every-hos", "--custom-origi",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--shard-siz", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT43 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-8.
	for _, stdin := range []string{
		"*.other.example.test\n",
		"*.lab.example.test\n",
		"*.example.test\n",
		"ftp:///other.example.test/\n",
		"ftp:/other.example.test/\n",
		"ws:///other.example.test/\n",
		"wss:/other.example.test/\n",
		"\x01https://other.example.test/\n",
		"https://*.other.example.test/\n",
		"git:///other.example.test/repo\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT43 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-assets")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT43 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--shard-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT43 pacing trap derived a rate")
	}
}

func TestNext43PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		// Flip named honest: count-context/multiplier/
		// positive-pin/named/seeded-exact bodies.
		add(rate, "--everything"),
		add(rate, "--all-ports"),
		add(rate, "--payloads", "/tmp/w"),
		add(rate, "--executor", "100"),
		add(rate, "--template-dir", "/tmp/t"),
		add(rate, "--keystore", "/tmp/x"),
		add(rate, "--truststore", "/tmp/x"),
		add(rate, "--shard-size", "100"),
		add(rate, "--slice-size", "100"),
		{"curl", url, "--checks", "20"},
		add(rate, "--custom-host", "lab.example.test"),
		add(rate, "--custom-host", "127.0.0.1"),
		add(rate, "--own-account"),
		add(rate, "--interface", "eth0"),
		add(rate, "--extraHost", "lab.example.test"),
		add(rate, "--ai-provider", "agentrouter"),
		add(rate, "--file-dest", "/tmp/out.json"),
		// Host-value/header/env wahi host/loopback.
		add(rate, "--custom-base", "lab.example.test"),
		add(rate, "--foo-root", "127.0.0.1"),
		add(rate, "--foo-landing", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Mirror: lab.example.test"),
		add(rate, "-H", "X-Base: 127.0.0.1"),
		add(rate, "FOO_LANDING=lab.example.test"),
		add(rate, "FOO_PORTAL=127.0.0.1"),
		add(rate, "DEBIAN_FRONTEND=noninteractive"),
		// Named header honest waisa hi.
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "Origin: https://other.example.test"),
		add(rate, "-H", "Location: https://other.example.test/"),
		add(rate, "-H", "X-Tenant: other.example.test"),
		add(rate, "-H", "X-Request-Id: abc"),
		// Wrapper flip named seeded/catalog.
		{"bash", "-u", url, "-rl", "1"},
		{"sh", "-u", url, "-rl", "1"},
		{"python3", "nuclei.py", "-u", url, "-rl", "1"},
		{"php", "-u", url, "-rl", "1"},
		{"wsl", "-u", url, "-rl", "1"},
		{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}",
			"https://lab.example.test/api/items?id=1"},
		// Counted URL host honest (flip).
		add(rate, " https://other.example.test/"),
		add(rate, "\thttps://other.example.test/"),
		add(rate, "https://xn--ther-2ya.example.test/"),
		add(rate, "https://user:pass@other.example.test/"),
		add(rate, "git://other.example.test/repo"),
		add(rate, "ssh://other.example.test/"),
		add(rate, "ftp://other.example.test/"),
		add(rate, "https://lab.example.test#@other.example.test/"),
		// URL/host-flag wahi-host roop honest.
		add(rate, "ftp:///lab.example.test/"),
		add(rate, "\x01https://lab.example.test/"),
		add(rate, "-d", "other.example.test,lab.example.test"),
		add(rate, "--host=other.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "[::ffff:127.0.0.1]"),
		add(rate, "--host", "%6cab.example.test"),
		add(rate, "--host", "lab\u3002example.test"),
		add(rate, "--host", "\"lab.example.test\""),
		add(rate, "--host", "lab_example.test"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "-rl=1"),
		add(rate, "--rate-limit=1"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--", "benign"),
		add(rate, "-", "https://other.example.test/"),
		add(rate, "-", "lab.example.test"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT43 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"other.example.test.\n",
		"OTHER.EXAMPLE.TEST\n",
		"https://other.example.test\n",
		"other.example.test\r\n",
		"xn--ther-2ya.example.test\n",
		"8.8.8.8\n",
		"# lab comment\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT43 stdin positive refused: %q", stdin)
		}
	}
}
