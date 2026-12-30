package core

import (
	"strings"
	"testing"
)

// NEXT39 lease lane: config-code-load-round10/rate-
// round10/expansion-round2/daemon-round7/negation-
// round4/list-round3/fuzz-grammar/proxy-rotation/
// ua-spec/parallelism-round10/host-value-round5/
// header-round4/env-round7/URL-host-normalization-
// round2/syntax-wrapper/stdin-round4/abbrev-round10
// trap refuse proof, positive control ke saath
// (evidence tool_budget_next39.go header me).
func TestNext39TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Config/code-load indirection round-10.
	for _, b := range []string{
		"lockfile", "requirements", "gemfile", "podfile",
		"composer", "package-json", "tsconfig", "webpack",
		"vite", "rollup", "babel", "fixture", "seed-file",
		"mock", "stub", "sandbox", "cookbook", "formula",
		"blueprint", "scaffold", "generator", "codegen",
		"transpiler", "compiler", "linker", "loader",
		"spawn", "subprocess", "child-process",
		"worker-script", "service-worker", "web-worker",
		"background-script", "content-script",
		"userscript", "snippet", "notebook", "jupyter",
		"ipynb", "dotfile", "hocon", "properties-file",
		"settings-json", "fake-server", "mock-server",
		"stub-server", "test-server", "dev-server",
		"preview-server", "hot-reload", "live-reload",
		"hmr", "watch-files", "file-watcher", "autoreload",
		"auto-reload",
	} {
		refuse = append(refuse, add(rate, "--"+b, "/tmp/x"))
	}
	refuse = append(refuse,
		add(pacing, "--dev-server", "/tmp/x"),
		add(count, "--notebook", "/tmp/x"))
	// Rate synonym round-10.
	for _, b := range []string{
		"tempo", "cadence", "frequency", "hertz", "rph",
		"rpd", "per-day", "daily-limit", "monthly-quota",
		"credit", "credits", "refill", "replenish",
		"drain", "qos", "policer", "meter", "metering",
		"traffic-shaping", "shaper", "cir", "pir",
	} {
		refuse = append(refuse, add(rate, "--"+b, "100"))
	}
	refuse = append(refuse, add(pacing, "--tempo", "100"))
	// Expansion round-2.
	for _, b := range []string{
		"discovery", "recon", "footprint", "mapping",
		"inventory", "asset-discovery", "attack-surface",
		"surface", "perimeter", "frontier", "seed-urls",
		"start-urls", "entrypoints", "entry-points",
		"landing-pages", "crawl-seeds", "services",
		"protocols", "schemes", "verbs", "descendants",
		"subtree", "closure", "transitive", "reachability",
		"search-depth", "exploration",
	} {
		refuse = append(refuse,
			add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--frontier", "other.example.test"),
		add(count, "--discovery"))
	// Daemon round-7.
	for _, b := range []string{
		"always-on", "respawn", "restart", "autorestart",
		"auto-restart", "healthcheck", "health-check",
		"liveness", "readiness", "probe-interval",
		"check-interval", "cron-expression",
		"crontab-file", "timer-unit", "systemd-timer",
		"launchd", "plist", "service-unit",
		"socket-activation", "run-forever", "never-exit",
		"stay-up", "supervise", "supervisor", "watchdog",
	} {
		refuse = append(refuse, add(rate, "--"+b, "100"))
	}
	refuse = append(refuse,
		add(pacing, "--watchdog"),
		add(count, "--always-on"))
	// Negation round-4.
	for _, b := range []string{
		"unbounded", "unmetered", "unregulated",
		"unrestricted", "free-run", "ludicrous", "warp",
		"hyperspeed", "blazing", "no-pacing", "skip-pacing",
		"skip-wait", "instant-mode", "speed-mode",
	} {
		refuse = append(refuse, add(rate, "--"+b))
	}
	// List-file round-3.
	for _, b := range []string{
		"roster", "inventory-file", "catalog-file",
		"registry-file", "directory-file", "dataset",
		"data-set", "sample-file", "corpus-file",
		"seed-bank", "target-roster", "host-roster",
		"url-roster",
	} {
		refuse = append(refuse, add(rate, "--"+b, "/tmp/x"))
	}
	// Fuzz/grammar/rules round.
	for _, b := range []string{
		"crossover", "selection", "evolution", "genetic",
		"fuzzing", "fuzzer", "mutator", "generator-file",
		"grammar", "grammar-file", "dictionary-file",
		"wordlist-dir", "payload-dir", "rules-dir", "signatures",
		"signature-file", "yara", "yara-rules", "sigma",
		"sigma-rules",
	} {
		refuse = append(refuse, add(rate, "--"+b, "/tmp/x"))
	}
	refuse = append(refuse,
		add(pacing, "--rules-dir", "/tmp/x"))
	// Proxy-rotation/forward round.
	for _, b := range []string{
		"proxy-command", "pivot-host", "relay-host",
		"forwarding", "port-forward", "local-forward",
		"remote-forward", "dynamic-forward", "socks4",
		"http-proxy", "https-proxy", "ftp-proxy",
		"all-proxy", "proxy-list", "proxy-file", "proxies",
		"proxy-pool", "proxy-rotation", "rotate-proxies",
		"ip-rotation", "rotate-ip",
	} {
		refuse = append(refuse,
			add(rate, "--"+b, "other.example.test"))
	}
	// UA-rotation + API-spec indirection round.
	for _, b := range []string{
		"user-agents", "ua-file", "ua-list", "rotate-ua",
		"random-ua", "api-spec", "api-docs", "swagger-url",
		"openapi-url", "spec-url", "wsdl", "wadl", "raml",
		"api-blueprint", "postman-collection", "insomnia",
		"bruno", "curl-config", "wgetrc", "netrc",
		"aria2-conf", "axelrc",
	} {
		refuse = append(refuse, add(rate, "--"+b, "/tmp/x"))
	}
	// Parallelism round-10, bina rate pin.
	for _, b := range []string{
		"fan-in", "beam-width", "search-width",
		"population", "generations", "offspring",
		"mutants", "branch-factor", "tree-width",
		"ping-count", "ping-interval",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--fan-in", "100"))
	// Host-value widening round-5 (explicit + suffix).
	for _, b := range []string{
		"origin-url", "success-url", "failure-url",
		"return-url", "redirect-url", "redirect-uri",
		"postback", "ipn-url", "pingback", "trackback",
		"discovery-url", "metadata-url", "jwks-uri",
		"issuer", "authorization-endpoint",
		"token-endpoint", "userinfo-endpoint",
		"revocation-endpoint", "introspection-endpoint",
		"registration-endpoint", "openid-configuration",
		"saml-metadata", "acs-url", "slo-url", "idp",
		"dsn", "connection-string", "jdbc-url",
		"mongo-uri", "redis-url", "amqp-url",
		"s3-endpoint", "storage-endpoint", "blob-endpoint",
		"queue-endpoint", "cosmos-endpoint",
		"search-endpoint", "ai-endpoint", "openai-base",
		"api-base", "anthropic-base", "llm-endpoint",
		"model-endpoint", "inference-endpoint",
		"embedding-endpoint", "vector-db", "referrer-url",
		"referer-url", "landing-url", "exit-url",
		"outbound-url", "external-url", "third-party-url",
		"partner-url", "vendor-url", "cdn-url",
		"asset-url", "static-url", "media-url",
		"image-url", "video-url", "audio-url", "file-url",
		"document-url", "report-url", "export-url",
		"sync-url", "backup-url", "restore-url",
		"archive-url", "snapshot-url", "checkpoint-url",
		"health-url", "status-url", "ready-url",
		"live-url", "probe-url", "check-url", "test-url",
		"verify-url", "validate-url", "auth-url",
		"login-url", "logout-url", "signup-url",
		"register-url", "reset-url", "confirm-url",
		"activation-url", "invite-url", "share-url",
		"embed-url", "widget-url", "iframe-url",
		"frame-url", "popup-url", "modal-url",
		"dialog-url", "oauth-url", "sso-url", "saml-url",
		"oidc-url", "ldap-url", "kerberos",
		"radius-server", "tacacs", "smtp-server",
		"imap-server", "pop3-server", "ftp-server",
		"sftp-server", "ssh-server", "telnet-server",
		"snmp-server", "syslog-server", "ntp-server",
		"time-server", "dns-host", "dhcp-server",
		"tftp-server", "pxe-server", "boot-server",
		"update-server", "patch-server", "license-server",
		"activation-server", "kms", "key-server",
		"cert-server", "ca-url", "ocsp", "crl-url",
		"crl-distribution", "aia-url", "timestamp-url",
		"tsa-url", "signing-server", "hsm", "kms-endpoint",
		"vault-url", "secrets-url", "settings-url",
		"preferences-url", "profile-url", "account-url",
		"billing-url", "payment-url", "checkout-url",
		"cart-url", "order-url", "invoice-url",
		"receipt-url", "nameservers", "dns-servers",
		"doh-servers", "dot-servers", "dns-over-https",
		"dns-over-tls", "edns-client-subnet", "ecs",
		"client-subnet", "dns-query", "dns-lookup",
		// Suffix generalization naye naam par.
		"custom-url", "custom-uri", "custom-endpoint",
		"custom-server", "custom-host", "custom-addr",
		"custom-broker", "custom-gateway", "custom-mirror",
		"custom-registry", "custom-repository",
		"custom-index", "custom-feed", "custom-remote",
		"custom-peer", "custom-cluster", "custom-node",
		"custom-upstream", "custom-backend",
		"custom-origin", "custom-destination",
		"custom-sink", "custom-collector",
		"custom-forwarder", "custom-vpn", "custom-tunnel",
		"custom-relay", "custom-bastion", "custom-pivot",
		"custom-egress", "custom-ingress",
	} {
		refuse = append(refuse,
			add(rate, "--"+b, "other.example.test"))
	}
	// Header host widening round-4.
	for _, h := range []string{
		"X-Forwarded-Server: other.example.test",
		"X-Accel-Redirect: https://other.example.test/",
		"X-Sendfile: https://other.example.test/",
		"Callback: https://other.example.test/",
		"Webhook: https://other.example.test/",
		"Ping: https://other.example.test/",
		"X-Pingback: https://other.example.test/",
		"X-Redirect: https://other.example.test/",
		"X-Location: https://other.example.test/",
		"X-Proxy: other.example.test",
		"X-Forward-To: other.example.test",
		"X-Destination: https://other.example.test/",
		"Destination: https://other.example.test/",
		"X-Host-Override: other.example.test",
		"X-HTTP-Host-Override: other.example.test",
		"X-Forwarded-Host-Override: other.example.test",
		"X-Rewrite-Host: other.example.test",
		"X-Custom-Url: https://other.example.test/",
		"X-Custom-Endpoint: other.example.test",
		"X-Custom-Server: other.example.test",
		"X-Custom-Proxy: other.example.test",
		"X-Custom-Gateway: other.example.test",
		"X-Custom-Callback: https://other.example.test/",
		"X-Custom-Override: other.example.test",
	} {
		refuse = append(refuse, add(rate, "-H", h))
	}
	// Env round-7.
	for _, e := range []string{
		"DOTNET_ROOT=/tmp/x", "GOROOT=/tmp/x",
		"GOPATH=/tmp/x", "NVM_DIR=/tmp/x",
		"BUN_INSTALL=/tmp/x", "DENO_DIR=/tmp/x",
		"SDKMAN_DIR=/tmp/x", "ASDF_DIR=/tmp/x",
		"RBENV_ROOT=/tmp/x", "NODENV_ROOT=/tmp/x",
		"JENV_ROOT=/tmp/x", "BUNDLE_PATH=/tmp/x",
		"ANDROID_SDK_ROOT=/tmp/x", "FLUTTER_ROOT=/tmp/x",
		"DART_SDK=/tmp/x", "TF_PLUGIN_CACHE_DIR=/tmp/x",
		"SOCKS5_PROXY=other.example.test:1080",
		"RSYNC_PROXY=other.example.test:873",
		"GIT_PROXY=other.example.test",
		"OPENAI_API_BASE=https://other.example.test",
		"YARN_REGISTRY=https://other.example.test",
		"PNPM_REGISTRY=https://other.example.test",
		"DENO_REGISTRY=https://other.example.test",
		"HEX_MIRROR=https://other.example.test",
		"ELIXIR_HEX_MIRROR=https://other.example.test",
		"REBAR3_MIRROR=https://other.example.test",
		"CUSTOM_REGISTRY=https://other.example.test",
		"CUSTOM_MIRROR=other.example.test",
		"CUSTOM_PROXY=other.example.test:8080",
		"CUSTOM_API_BASE=https://other.example.test",
		"CUSTOM_BASE_URL=https://other.example.test",
		"CUSTOM_ENDPOINT=other.example.test",
		"CUSTOM_INDEX_URL=https://other.example.test",
		"CARGO_REGISTRIES_X_INDEX=https://other.example.test",
	} {
		refuse = append(refuse, add(rate, e))
	}
	// URL-host normalization round-2.
	for _, h := range []string{
		"https:/other.example.test/x",
		"https:other.example.test",
		"https:///other.example.test/x",
		"///other.example.test/x",
		"////other.example.test/x",
		"https://lab.exa\tmple.test/",
		"https://lab.exa\nmple.test/",
		"https://lab.exa mple.test/",
		"https://\uff4c\uff41\uff42.example.test/",
		"https://lab\u200b.example.test/",
		"https://lab\ufeff.example.test/",
		"https://lab\u00ad.example.test/",
		"https://lab..example.test/",
		"https://.lab.example.test/",
		"https://lab.example.test:99999/",
		"data:text/plain,hello",
		"blob:https://other.example.test/id",
		"javascript:alert(1)",
		"about:blank",
		"chrome://settings",
		"view-source:https://other.example.test/",
		"jar:https://other.example.test/x.jar!/",
		"tel:+123",
		"geo:0,0",
		"bitcoin:abc",
		"magnet:?xt=urn:btih:abc",
		"urn:isbn:123",
	} {
		refuse = append(refuse, add(rate, h))
	}
	// Syntax wrapper round.
	for _, s := range []string{
		"$scenario", "${scenario}", "$(scenario)",
		"`scenario`", "%scenario%", "{{scenario}}",
		"[[scenario]]", "((scenario))", "<<scenario>>",
		"[[--scenario]]", "//scenario", "///scenario",
		"\\scenario", "++scenario", "=scenario",
		":scenario", ";scenario", "|scenario",
		"&scenario", "--@scenario", "--#scenario",
		"--$scenario", "--%scenario", "--^scenario",
		"--&scenario", "--*scenario", "--(scenario",
		"--[scenario", "--{scenario", "--<scenario",
		"--,scenario", "--/scenario", "--?scenario",
		"--~scenario", "--scenario|x", "--scenario&x",
		"--scenario;x", "--global|x", "$global",
		"{{global}}", "//global", "--@global",
	} {
		refuse = append(refuse, add(rate, s, "x.json"))
	}
	// Slash/triple/colon/plus/dot/camel naye body par.
	refuse = append(refuse,
		add(rate, "---discovery"),
		add(rate, "/discovery"),
		add(rate, "+discovery"),
		add(rate, "--discovery:/tmp/x"),
		add(rate, "--global.discovery"),
		add(rate, "--devServer", "/tmp/x"),
		add(rate, "--customHost", "other.example.test"))
	// Abbrev round-10.
	refuse = append(refuse,
		add(rate, "--lockfil", "/tmp/x"),
		add(rate, "--discove", "other.example.test"),
		add(pacing, "--beam-widt", "100"),
		add(rate, "--redirect-ur", "other.example.test"),
		add(rate, "--watchdo", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT39 trap derived a lease: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-4.
	for _, stdin := range []string{
		"lab1-10.example.test\n",
		"192.168.1.1-254\n",
		"10.0.0.1-10.0.0.254\n",
		"{a,b}.example.test\n",
		"lab{1..3}.example.test\n",
		".*\\.example\\.test\n",
		"{{host}}\n",
		"$HOST\n",
		"${HOST}\n",
		"@file.txt\n",
		"[fe80::1%25eth0]\n",
		"https://\uff4c\uff41\uff42.example.test/\n",
		"lab..example.test\n",
		".lab.example.test\n",
		"lab.example.test:99999\n",
		"///other.example.test/\n",
		"https:other.example.test\n",
		"https:/other.example.test\n",
		"other.example.test?x=1\n",
		"other.example.test#frag\n",
		"`other.example.test`\n",
		"./other.example.test\n",
		"../other.example.test\n",
		"~/other.example.test\n",
		"$HOME/other.example.test\n",
		"%USERPROFILE%/other.example.test\n",
		"C:\\other.example.test\n",
		"\\\\other.example.test\\share\n",
		"/other.example.test/path\n",
		"data:text/plain,hello\n",
		"javascript:alert(1)\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT39 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin: trap argv rewrite nahi hota.
	trapArgv := add(rate, "--discovery")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT39 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--fan-in", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT39 pacing trap derived a rate")
	}
}

func TestNext39PositiveControls(t *testing.T) {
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
		add(rate, "--search", "lab"),
		add(rate, "--validate"),
		add(rate, "--verify"),
		add(rate, "--report", "/tmp/x"),
		add(rate, "--mode", "scan"),
		add(rate, "--nameserver", "lab.example.test"),
		add(rate, "--payload", "/tmp/x"),
		add(rate, "--seed", "1"),
		add(rate, "--skip", "x"),
		add(rate, "--target", "lab.example.test"),
		add(rate, "--url", url),
		add(rate, "--wordlist", "/tmp/x"),
		add(rate, "--worker", "1"),
		add(rate, "--crawl"),
		add(rate, "--host", "lab.example.test"),
		add(rate, "--depth", "2"),
		add(rate, "--throttle", "100"),
		add(rate, "--timeout", "5"),
		add(rate, "--servername", "lab.example.test"),
		add(rate, "--https"),
		add(rate, "--templates", "/tmp/t"),
		add(rate, "--templateDir", "/tmp/x"),
		add(rate, "--fuzz"),
		add(rate, "--queue", "100"),
		add(rate, "--doh", "lab.example.test"),
		// Rate pin par parallelism cap-bound.
		add(rate, "--fan-in", "100"),
		add(rate, "--beam-width", "100"),
		add(rate, "--population", "100"),
		// Wahi host / loopback value honest hai.
		add(rate, "--redirect-url", "lab.example.test"),
		add(rate, "--custom-host", "lab.example.test"),
		add(rate, "--custom-url", "https://lab.example.test/"),
		add(rate, "--nameservers", "lab.example.test"),
		add(rate, "--custom-host", "127.0.0.1"),
		add(rate, "--custom-host", "localhost"),
		add(rate, "-H", "X-Custom-Host: lab.example.test"),
		add(rate, "-H", "X-Host-Override: lab.example.test"),
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "X-Forwarded-For: other.example.test"),
		add(rate, "-H", "X-Real-IP: other.example.test"),
		add(rate, "-H", "Via: other.example.test"),
		add(rate, "-H", "Location: https://other.example.test/"),
		// Named baki/honest waisa hi (flip nahi).
		add(rate, "--proxy", "other.example.test:8080"),
		add(rate, "--proxy", "127.0.0.1:8080"),
		add(rate, "--keepalive"),
		add(rate, "--keystore", "/tmp/x"),
		add(rate, "GOOGLE_APPLICATION_CREDENTIALS=/tmp/x"),
		add(rate, "CUSTOM_PROXY=127.0.0.1:8080"),
		add(rate, "CUSTOM_REGISTRY=lab.example.test"),
		add(rate, "-H", "GOROOT=/tmp/x"),
		add(rate, "-d", "data:text/plain,hello"),
		// Counted scheme URL honest hai (reserve ginna).
		add(rate, "ws://other.example.test/"),
		add(rate, "ftp://other.example.test/"),
		add(rate, "https://user%40name@lab.example.test/"),
		add(rate, "https://lab.example.test./"),
		add(rate, "https://LAB.EXAMPLE.TEST/"),
		add(rate, "https://127.0.0.1/"),
		// Benign wrapper/separator value honest hai.
		add(rate, "--output=$HOME/report.json"),
		add(rate, "--title={{host}}"),
		{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}",
			"https://lab.example.test/api/items?id=1"},
		add(rate, "--output=report;final.json"),
		// Wrapper seeded shape honest hai (flip named).
		{"python3", "nuclei.py", "-u", url, "-rl", "1"},
		{"wsl", "nuclei", "-u", url, "-rl", "1"},
		// Duplicate rate pin conservative max honest.
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
		{"nuclei", "-u", url, "-rl", "+100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT39 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin honest roop.
	for _, stdin := range []string{
		"lab.example.test\n",
		"https://lab.example.test/\n",
		"https://127.0.0.1/\n",
		"other.example.test\n",
		"other.example.test:8080\n",
		"lab.example.test?x=1\n",
		"lab.example.test#frag\n",
		"/lab.example.test/path\n",
		"xn--lb-2na.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT39 stdin positive refused: %q", stdin)
		}
	}
}
