package core

import (
	"strings"
	"testing"
)

// NEXT41 lease lane: wrapper-r9/config-r12/rate-r12/
// expansion-r4/daemon-r9/negation-r6/list-r5/fuzz-r3/
// proxy-r3/ua-schema-r3/parallelism-r12/host-value-r7/
// header-r6/env-r9/URL-normalization-r4/syntax-r3/
// stdin-r6/abbrev-r12 trap refuse proof, positive
// control ke saath (evidence next41 header me).
func TestNext41TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Config/code-load round-12.
	for _, b := range []string{
		"colab", "kaggle", "binder", "mybinder",
		"devbox", "devshell", "devenv", "direnv",
		"addon-system", "interceptor", "decorator", "annotation",
		"preprocessor", "init-script", "startup-script", "secrets-file",
		"vault-file", "keyring", "credential-store", "token-store",
		"session-store", "cookie-store", "workspace-file", "project-file",
		"preferences-file", "parameters-file", "variables-file", "vars-file",
		"constants-file", "globals-file", "locals-file", "manifest-file",
		"index-file", "ledger",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Rate synonym round-12.
	for _, b := range []string{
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
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Expansion round-4 (children/dump-all flip named).
	for _, b := range []string{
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
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Daemon round-9.
	for _, b := range []string{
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
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Negation round-6.
	for _, b := range []string{
		"no-backoff", "boundless", "unpaced", "unleashed",
		"rampage", "onslaught", "barrage", "deluge",
		"torrent", "avalanche", "tsunami", "storm",
		"hurricane", "cyclone", "tornado", "whirlwind",
		"vortex", "maelstrom", "chaos", "mayhem",
		"frenzy", "berserk", "savage", "brutal",
		"ruthless", "relentless", "merciless", "pitiless",
		"remorseless",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// List-file round-5 (user-list flip named).
	for _, b := range []string{
		"guest-list", "member-list", "account-list", "customer-list",
		"client-list", "subscriber-list", "follower-list", "friend-list",
		"contact-list", "email-list", "endpoint-list", "route-list",
		"path-list", "word-list", "password-list", "credential-list",
		"token-list", "key-list", "cert-list", "server-list",
		"service-list", "app-list", "site-list", "page-list",
		"link-list", "image-list", "video-list", "audio-list",
		"document-list", "record-list", "entry-list", "item-list",
		"object-list", "resource-list", "asset-list",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Fuzz/corpus round-3 (seeds/input-file/samples/mutant(s) flip).
	for _, b := range []string{
		"seed-dir", "inputs-dir", "testcase-dir", "fuzz-corpus",
		"fuzz-dict", "fuzz-input", "mutation-file", "variant-file",
		"variants-dir", "grammar-dir", "model-file", "schema-dir",
		"proto-dir", "thrift-file", "avro-file", "openapi-file",
		"swagger-file", "postman-file", "pcap-file", "capture-file",
		"trace-file", "replay-file", "recording", "recordings",
		"sample-dir", "example-file", "examples", "example-dir",
		"fixtures", "fixture-dir", "mocks", "mock-dir",
		"stubs", "stub-dir",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Proxy/VPN/tunnel round-3.
	for _, b := range []string{
		"vpn-proxy", "wireguard", "openvpn", "ipsec",
		"pptp", "l2tp", "sstp", "shadowsocks",
		"v2ray", "xray", "trojan", "hysteria",
		"tuic", "gost", "frp", "ngrok",
		"tailscale", "zerotier", "hamachi", "teamviewer",
		"anydesk", "rustdesk", "tunnel-proxy", "socks5-proxy",
		"dns-proxy", "dnscrypt", "dnsmasq", "pihole",
		"adguard", "relay-proxy", "gateway-proxy", "bridge-proxy",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// UA/header/auth-file + API-schema round-3 (cookie-file/token-file/fingerprint/agents flip).
	for _, b := range []string{
		"useragent-file", "agent-file", "browser-file", "fingerprint-file",
		"device-file", "browser-profile", "chrome-profile", "firefox-profile",
		"session-file", "session-dir", "cookies-file", "tokens-file",
		"key-file", "keys-file", "cert-file", "certs-file",
		"ca-file", "ca-bundle", "collection-file", "environment-file",
		"variable-file", "identity-file", "account-file", "user-file",
		"identity", "identities", "accounts", "profiles",
		"devices", "browsers", "fingerprints",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--colab", "/tmp/x"),
		add(count, "--siblings"),
		add(pacing, "--storm"))
	// Parallelism round-12: bina rate pin.
	for _, b := range []string{
		"parallelism-level", "task-count", "process-count",
		"child-count", "fork-count", "spawn-count", "clone-count",
		"copy-count", "replica-count", "shard-count", "partition-count",
		"bucket-count", "slot-count", "lane-count", "channel-count",
		"stream-count", "connection-count", "socket-count", "session-count",
		"request-count", "hit-count", "call-count", "query-count",
		"lookup-count", "probe-count", "test-count",
		"check-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--parallelism-level", "100"))
	// Wrapper argv0 round-9.
	for _, w := range []string{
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
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-7 value-aware.
	for _, b := range []string{
		"custom-vault", "custom-store", "custom-service", "custom-api",
		"custom-domain", "custom-target", "custom-proxy", "custom-webhook",
		"custom-callback", "foo-store", "foo-service", "foo-api",
		"foo-domain", "foo-target", "foo-proxy", "foo-webhook",
		"foo-callback",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Header round-6 value-aware.
	for _, h := range []string{
		"X-Collector", "X-Sink", "X-Registry",
		"X-Repository", "X-Vault", "X-Store",
		"X-Service", "X-Cluster", "X-Node", "X-Peer",
		"X-Remote", "X-VPN", "X-DNS", "X-SMTP",
		"X-Mail", "X-LDAP", "X-Kerberos", "X-Radius",
		"X-SNMP", "X-NTP", "X-DHCP", "X-Telnet",
		"X-ProxyServer", "X-WebhookUrl",
		"X-CallbackUrl", "X-RelayUrl", "X-GatewayUrl",
		"X-UpstreamUrl", "X-BackendUrl", "X-OriginUrl",
		"X-DestinationUrl", "X-CollectorUrl",
		"X-SinkUrl", "X-RegistryUrl", "X-RepositoryUrl",
		"X-VaultUrl", "X-StoreUrl", "X-EndpointUrl",
		"X-ServiceUrl", "X-ClusterUrl",
		"X-Custom-Collector", "X-Custom-Vault",
	} {
		refuse = append(refuse, add(rate, "-H",
			h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			h+": other.example.test"))
	}
	// Env round-9.
	for _, e := range []string{
		"FOO_DIR=/tmp/x", "FOO_PATH=/tmp/x", "FOO_ROOT=/tmp/x", "FOO_PREFIX=/tmp/x",
		"FOO_BASE=/tmp/x", "FOO_WORKSPACE=/tmp/x", "FOO_PROJECT=/tmp/x", "FOO_CODE=/tmp/x",
		"FOO_APP=/tmp/x", "FOO_BIN=/tmp/x", "FOO_LIB=/tmp/x", "FOO_INCLUDE=/tmp/x",
		"FOO_SHARE=/tmp/x", "FOO_DATA=/tmp/x", "FOO_CACHE=/tmp/x", "FOO_LOG=/tmp/x",
		"FOO_TMP=/tmp/x", "FOO_TEMP=/tmp/x", "FOO_VAR=/tmp/x", "FOO_OPT=/tmp/x",
		"FOO_ETC=/tmp/x", "FOO_USR=/tmp/x", "FOO_LOCAL=/tmp/x", "FOO_SYSTEM=/tmp/x",
		"FOO_KERNEL=/tmp/x", "FOO_DRIVER=/tmp/x", "FOO_FIRMWARE=/tmp/x", "FOO_BOOTLOADER=/tmp/x",
		"FOO_INIT=/tmp/x", "FOO_SYSTEMD=/tmp/x", "FOO_UNIT=/tmp/x", "FOO_TIMER=/tmp/x",
		"FOO_SOCKET=/tmp/x", "FOO_MOUNT=/tmp/x", "FOO_AUTOMOUNT=/tmp/x", "FOO_SLICE=/tmp/x",
		"FOO_SCOPE=/tmp/x", "FOO_DEVICE=/tmp/x", "FOO_SWAP=/tmp/x", "FOO_REPOSITORY=other.example.test",
		"FOO_VAULT=other.example.test", "FOO_STORE=other.example.test", "FOO_SERVICE=other.example.test", "FOO_API=other.example.test",
		"FOO_DOMAIN=other.example.test", "FOO_TUNNEL=other.example.test", "FOO_VPN=other.example.test", "FOO_DNS=other.example.test",
		"FOO_SMTP=other.example.test", "FOO_MAIL=other.example.test", "FOO_LDAP=other.example.test", "FOO_KERBEROS=other.example.test",
		"FOO_RADIUS=other.example.test", "FOO_SNMP=other.example.test", "FOO_NTP=other.example.test", "FOO_DHCP=other.example.test",
		"FOO_FTP=other.example.test", "FOO_SSH=other.example.test", "FOO_TELNET=other.example.test", "FOO_RELAY=other.example.test",
		"FOO_QUEUE=other.example.test", "FOO_DATABASE=other.example.test", "FOO_DB=other.example.test", "FOO_SEARCH=other.example.test",
		"FOO_ANALYTICS=other.example.test", "FOO_METRICS=other.example.test", "FOO_TELEMETRY=other.example.test", "FOO_LOGGING=other.example.test",
		"FOO_MONITORING=other.example.test", "FOO_ALERTING=other.example.test", "FOO_NOTIFICATION=other.example.test",
	} {
		refuse = append(refuse, add(rate, e))
	}
	// URL-host normalization round-4.
	for _, u := range []string{
		"https://other~example.test/",
		"https://other`example.test/",
		"https://other{example}.test/",
		"https://other'example.test/",
		"https://other$example.test/",
		"https://other&example.test/",
		"https://other=example.test/",
		"https://other+example.test/",
		"https://other!example.test/",
		"https://other*example.test/",
		"https://other(example).test/",
		"https://other^example.test/",
		"https://other[example].test/",
		"https://other<example>.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Syntax round-3.
	for _, s := range []string{
		"siblings", "SIBLINGS",
		"siblings:1", "assets:1",
		"--siblings[]", "--siblings[0]",
		"--assets[]", "--assets[0]",
		"--no-siblings", "--enable-siblings",
		"--with-siblings", "--use-siblings",
		"--no-assets", "--enable-assets",
		"--assets_list", "--siblings_list",
		"--assets;other", "--assets|other",
		"--assets&other", "--assets&&other",
		"--assets||other", "--assets$(other)",
		"--assets`other`", "--assets>other",
		"--assets<other", "--assets>>other",
		"--assets<<other", "siblings=1", "SIBLINGS=1",
	} {
		refuse = append(refuse, add(rate, s))
	}
	// Abbrev round-12 (proper prefix namune).
	for _, s := range []string{
		"--cola", "--rps-ca", "--lookalike",
		"--residen", "--no-backof", "--guest-lis",
		"--seed-di", "--vpn-prox", "--useragent-fil",
		"--custom-vaul",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--parallelism-leve", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT41 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-6.
	for _, stdin := range []string{
		"other%2eexample.test\n",
		"other\u3002example.test\n",
		"lab.example.test/other.example.test\n",
		"other.example.test:8080/path\n",
		"#other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT41 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--siblings")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT41 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--task-count", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT41 pacing trap derived a rate")
	}
}

func TestNext41PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--children", "100"),
		add(rate, "--agents", "100"),
		add(rate, "--mutants", "100"),
		add(rate, "--dump-all"),
		add(rate, "--seeds", "5"),
		add(count, "--seeds", "1"),
		add(rate, "--input-file", "staged/input.txt"),
		add(rate, "--samples", "100"),
		add(rate, "--user-list", "/tmp/w"),
		add(rate, "--cookie-file", "/tmp/x"),
		add(rate, "--token-file", "/tmp/x"),
		add(rate, "--fingerprint", "x"),
		add(rate, "--breadth", "100"),
		add(pacing, "--breadth", "10"),
		add(pacing, "--scan-count", "1000"),
		add(rate, "--wordlist", "/tmp/w"),
		add(rate, "--cap", "100"),
		add(rate, "SSL_CERT_DIR=/tmp/x"),
		add(rate, "--headless"),
		{"chaos", "-d", "lab.example.test", "-silent"},
		add(rate, "--task-count", "100"),
		add(rate, "--custom-vault", "lab.example.test"),
		add(rate, "--custom-vault", "127.0.0.1"),
		add(rate, "--custom-api", "https://lab.example.test/1"),
		add(rate, "--whitelist-domain", "lab.example.test"),
		add(rate, "-H", "X-Collector: lab.example.test"),
		add(rate, "-H", "X-Vault: 127.0.0.1"),
		add(rate, "FOO_VAULT=lab.example.test"),
		add(rate, "FOO_API=127.0.0.1"),
		add(rate, "FOO_REPO=/tmp/x"),
		add(rate, "FOO_SOURCE=/tmp/x"),
		add(rate, "FOO_INDEX=https://other.example.test"),
		{"task", "-u", url, "-rl", "1"},
		{"gap", "-u", url, "-rl", "1"},
		{"php", "-u", url, "-rl", "1"},
		{"python3", "nuclei.py", "-u", url, "-rl", "1"},
		add(rate, "https://other.example.test./"),
		add(rate, "https://other.example.test:/"),
		add(rate, "https://other.example.test:000443/"),
		add(rate, "ws://other.example.test/"),
		add(rate, "ftp://other.example.test/"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--output=$HOME/report.json"),
		add(rate, "-H", "X-Request-Id: abc"),
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "--proxy", "other.example.test:8080"),
		add(rate, "--keepalive"),
		{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}",
			"https://lab.example.test/api/items?id=1"},
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT41 positive control refused: %q",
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
		"other.example.test\r\n",
		"# lab comment\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT41 stdin positive refused: %q", stdin)
		}
	}
}
