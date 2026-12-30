package core

import (
	"strings"
	"testing"
)

// NEXT44 lease lane: wrapper-r12/config-r15/rate-r15/
// expansion-r7/daemon-r12/negation-r9/list-r8/proxy-r6/
// auth-r6/parallelism-r15/host-value-r10/header-r9/
// env-r12/URL-normalization-r7/syntax-r6/glued-long-r3/
// host-flag-r3/stdin-r9/abbrev-r15 trap refuse proof,
// positive control ke saath (evidence next44 header me).
func TestNext44TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies r15/r7/r12/r9/r8/r6 (117).
	for _, b := range []string{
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
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--policy-file", "/tmp/x"),
		add(count, "--all-sites"),
		add(pacing, "--zero-throttle"),
		add(rate, "all-sites"),
		add(rate, "ALL-SITES"),
		add(rate, "allSites"))
	// Parallelism round-15: bina rate pin.
	for _, b := range []string{
		"lane-size", "channel-size", "stream-size", "pipe-size",
		"pipe-count", "chunk-count", "group-count", "set-size",
		"set-count", "bundle-size", "pack-size", "crate-size",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--lane-size", "100"))
	// Wrapper argv0 round-12.
	for _, w := range []string{
		"lein", "mix", "rebar3", "rscript",
		"mawk", "pulumi", "packer", "consul",
		"nomad", "kustomize", "minikube", "kind",
		"k3d",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-10 value-aware.
	for _, b := range []string{
		"foo-bridge", "foo-web", "foo-downstream", "foo-instance",
		"foo-machine", "foo-device", "foo-platform", "foo-environment",
		"foo-stage", "foo-deployment", "foo-workspace", "foo-project",
		"foo-team", "foo-group", "foo-unit", "foo-division",
		"foo-department", "foo-branch", "foo-office", "foo-datacenter",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Header round-9 value-aware.
	for _, h := range []string{
		"Bridge", "Api", "Web", "Site",
		"Domain", "Downstream", "Instance", "Machine",
		"Device", "Platform", "Environment", "Stage",
		"Deployment", "Workspace", "Project", "Team",
		"Group", "Unit", "Division", "Department",
		"Branch", "Office", "Datacenter",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-12.
	for _, e := range []string{
		"BRIDGE", "WEB", "DOWNSTREAM", "INSTANCE",
		"MACHINE", "PLATFORM", "ENVIRONMENT", "STAGE",
		"DEPLOYMENT", "TEAM", "GROUP", "DIVISION",
		"DEPARTMENT", "BRANCH", "OFFICE", "DATACENTER",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-7.
	for _, u := range []string{
		"\\/\\/other.example.test/",
		"https\uff1a\uff0f\uff0fother.example.test/",
		"\ufeffhttps://other.example.test/",
		"ht\u200btps://other.example.test/",
		"redis:other.example.test",
		"mongodb:other.example.test",
		"postgres:other.example.test",
		"mysql:other.example.test",
		"amqp:other.example.test",
		"mqtt:other.example.test",
		"coap:other.example.test",
		"rtsp:other.example.test",
		"sip:other.example.test",
		"telnet:other.example.test",
		"smb:other.example.test",
		"nfs:other.example.test",
		"file:other.example.test/share",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-3.
	for _, tok := range []string{
		"--linkother.example.test",
		"--destother.example.test",
		"--destinationother.example.test",
		"--upstreamother.example.test",
		"--gatewayother.example.test",
		"--backendother.example.test",
		"--portalother.example.test",
		"--landingother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-3.
	for _, v := range []string{
		"other.example.test\\lab.example.test",
		"other\uff61example.test",
		"other\u2024example.test",
		"010.010.010.010",
		"\ufeffother.example.test",
		"other\u200b.example.test",
		"other..example.test",
		"https\uff1a\uff0f\uff0fother.example.test/",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-6.
	for _, s := range []string{
		"--disable-all-assets", "--without-all-assets",
		"--skip-all-assets", "--force-all-assets",
		"--allow-all-assets", "--deny-all-assets",
		"--prevent-all-assets", "--block-all-assets",
		"--never-all-assets", "--only-all-assets",
		"--just-all-assets", "--all-assets-mode",
		"--all-assets-list", "--all-assets-file",
		"--all-assets-dir", "--all-assets-count",
		"--all-assets-size", "--all-sites-mode",
		"#all-assets", "!all-assets", "~all-assets",
		"$all-assets", "%all-assets", "^all-assets",
		"*all-assets", "=all-assets", ":all-assets",
		".all-assets", "--all_sites", "--ALL-SITES",
		"--allSites",
	} {
		refuse = append(refuse, add(rate, s))
	}
	refuse = append(refuse,
		add(rate, "--", "--all-sites"),
		add(rate, "--", "all-sites"))
	// Abbrev round-15 (proper prefix namune).
	for _, s := range []string{
		"--policy-fil", "--all-site", "--scheduler-mod",
		"--zero-throttl", "--sites-fil", "--socks-chai",
		"--auth-di", "--custom-gatewa", "--every-gatewa",
		"--foo-bridg",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--lane-siz", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT44 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-9.
	for _, stdin := range []string{
		"redis:other.example.test\n",
		"mongodb:other.example.test\n",
		"\\/\\/other.example.test/\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT44 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-sites")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT44 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--lane-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT44 pacing trap derived a rate")
	}
}

func TestNext44PositiveControls(t *testing.T) {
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
		// named/seeded-exact bodies.
		add(rate, "--everything"),
		add(rate, "--all-ports"),
		add(rate, "--payloads", "/tmp/w"),
		add(rate, "--executor", "100"),
		add(rate, "--template-dir", "/tmp/t"),
		add(rate, "--keystore", "/tmp/x"),
		add(rate, "--lane-size", "100"),
		add(rate, "--pipe-size", "100"),
		{"curl", url, "--checks", "20"},
		add(rate, "--custom-host", "lab.example.test"),
		add(rate, "--own-account"),
		add(rate, "--interface", "eth0"),
		add(rate, "--extraHost", "lab.example.test"),
		add(rate, "--ai-provider", "agentrouter"),
		add(rate, "--file-dest", "/tmp/out.json"),
		// Host-value/header/env wahi host/loopback.
		add(rate, "--foo-bridge", "lab.example.test"),
		add(rate, "--foo-web", "127.0.0.1"),
		add(rate, "--foo-stage", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Bridge: lab.example.test"),
		add(rate, "-H", "X-Api: 127.0.0.1"),
		add(rate, "FOO_BRIDGE=lab.example.test"),
		add(rate, "FOO_WEB=127.0.0.1"),
		add(rate, "DEBIAN_FRONTEND=noninteractive"),
		// Named header honest waisa hi.
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "Origin: https://other.example.test"),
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
		// Counted URL host honest (flip named).
		add(rate, "https://other.example.test:0443/"),
		add(rate, "https://other.example.test./"),
		add(rate, "https://OTHER.EXAMPLE.TEST/"),
		add(rate, "https://xn--ther-2ya.example.test/"),
		add(rate, "redis://other.example.test/"),
		add(rate, "redis:lab.example.test"),
		add(rate, "\\/\\/lab.example.test/"),
		add(rate, "\ufeffhttps://lab.example.test/"),
		// Host-flag counted/wahi-host honest.
		add(rate, "-d", "other.example.test,lab.example.test"),
		add(rate, "--host=other.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "lab\uff61example.test"),
		add(rate, "--host", "\ufefflab.example.test"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "-rl=1"),
		add(rate, "--rate-limit=1"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--", "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT44 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"redis://other.example.test\n",
		"8.8.8.8\n",
		"# lab comment\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT44 stdin positive refused: %q", stdin)
		}
	}
}
