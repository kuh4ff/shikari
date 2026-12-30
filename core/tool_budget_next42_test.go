package core

import (
	"strings"
	"testing"
)

// NEXT42 lease lane: wrapper-r10/config-r13/rate-r13/
// expansion-r5/daemon-r10/negation-r7/list-r6/proxy-r4/
// auth-r4/parallelism-r13/host-value-r8/header-r7/
// env-r10/URL-normalization-r5/syntax-r4/attached-short/
// stdin-r7/abbrev-r13 trap refuse proof, positive
// control ke saath (evidence next42 header me).
func TestNext42TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies r13/r5/r10/r7/r6/r4 (110).
	for _, b := range []string{
		"ipython", "boilerplate", "conf-dir", "etc-dir",
		"dotfiles", "secrets-dir", "vault-dir", "wallet-file",
		"callback-file", "handler-file", "binary-file", "library-file",
		"bin-dir", "lib-dir", "checks-dir", "rule-file",
		"rules-file", "cap-limit", "limit-cap", "max-cap",
		"minute-cap", "second-cap", "rpm-cap", "rph-cap",
		"qpm-cap", "window-cap", "window-limit", "all-domains",
		"all-endpoints", "all-paths", "all-urls", "anything",
		"whatever", "domains-all", "endpoints-all", "hosts-all",
		"paths-all", "ports-all", "services-all", "subdomains-all",
		"urls-all", "broad-scan", "wide-scan", "complete-scan",
		"comprehensive", "universe", "galaxy", "world",
		"worldwide", "internet", "web-wide", "net-wide",
		"network-wide", "globs", "pattern-all", "asset-inventory",
		"candidate-list", "victim-list", "daemonise", "watcher",
		"observer", "manager", "loops", "looping",
		"repeating", "boundless-mode", "no-limits", "unconstrained",
		"zero-wait", "fastest", "maximum-speed", "ultra",
		"lightspeed", "unlimited", "endpoints-file", "lookup-list",
		"output-list", "probe-list", "query-list", "scan-list",
		"test-list", "darknet", "freenet", "i2p",
		"p2p", "peer-to-peer", "mesh-network", "exit-node",
		"exit-nodes", "rotating-proxy", "proxy-list", "access-token",
		"refresh-token", "bearer-token", "api-token", "api-secret",
		"client-secret", "auth-cookie", "session-cookie", "cookie-dir",
		"private-key", "public-key", "ssh-key", "gpg-key",
		"pgp-key", "signing-key", "encryption-key", "master-key",
		"root-key", "admin-key",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--ipython", "/tmp/x"),
		add(count, "--anything"),
		add(pacing, "--unlimited"),
		add(rate, "unlimited"),
		add(rate, "proxy-list"))
	// Parallelism round-13: bina rate pin.
	for _, b := range []string{
		"batch-size", "chunk-size", "group-size", "wave-size",
		"batch-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--batch-size", "100"))
	// Wrapper argv0 round-10.
	for _, w := range []string{
		"elvish", "zsh", "applescript", "sandbox",
		"tcsh", "at", "virsh", "aria2c",
		"vboxmanage", "osascript", "ksh", "gmake",
		"xonsh", "wish", "nu", "expect",
		"dash", "csh", "nushell", "qemu",
		"ash", "runas",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-8 value-aware.
	for _, b := range []string{
		"custom-location", "custom-referer", "custom-site", "custom-dest",
		"custom-link", "custom-hostname", "custom-address",
		"foo-location", "foo-referer", "foo-site",
		"foo-dest", "foo-link", "foo-hostname",
		"foo-address",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	// Header round-7 value-aware.
	for _, h := range []string{
		"X-Fetch", "X-Import", "X-Ping",
		"X-Foo-Fetch", "X-Foo-Import", "X-Foo-Ping",
	} {
		refuse = append(refuse, add(rate, "-H",
			h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			h+": other.example.test"))
	}
	// Env round-10.
	for _, e := range []string{
		"FOO_LOCATION=https://other.example.test/",
		"FOO_REFERER=https://other.example.test/",
		"FOO_SITE=other.example.test",
		"FOO_DEST=other.example.test",
		"FOO_LINK=https://other.example.test/",
		"FOO_REDIRECT=https://other.example.test/",
	} {
		refuse = append(refuse, add(rate, e))
	}
	// URL-host normalization round-5.
	for _, u := range []string{
		`https://other.example.test\@lab.example.test/`,
		`https://lab.example.test\@other.example.test/`,
		"https://lab.example.test\t@other.example.test/",
		"https://lab.example.test\r@other.example.test/",
		`https:\\other.example.test\path`,
		`//other.example.test\path`,
		`https://other.example.test\path`,
		"https://other\u2024example.test/",
		"https://other.example.test:-1/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Attached-short / glued-long.
	for _, tok := range []string{
		"-uhttps://other.example.test/",
		"-dother.example.test",
		"-lhttps://other.example.test/",
		"-ihttps://other.example.test/",
		"-whttps://other.example.test/",
		"--hostother.example.test",
		"--urlother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag space-list / integer-IP.
	refuse = append(refuse,
		add(rate, "--host", "other.example.test lab.example.test"),
		add(rate, "--host", "2130706433"),
		add(rate, "--host", "0x7f000001"))
	// Syntax round-4.
	for _, s := range []string{
		"anything", "ANYTHING",
		"anything:1", "siblings:1",
		"--anything[]", "--anything[0]",
		"--no-anything", "--enable-anything",
		"--with-anything", "--use-anything",
		"--anything_list", "--siblings_list",
		"--anything;other", "--anything|other",
		"--anything&other", "--anything&&other",
		"--anything||other", "--anything$(other)",
		"--anything`other`", "--anything>other",
		"--anything<other", "anything=1", "ANYTHING=1",
		"--anything.", "--anything:", "--anything/",
		"--anything#", "--anything?", "--anything@",
		"--anything~", "--anything+", "--anything%",
		"anything.", "anything/", "anything#x",
	} {
		refuse = append(refuse, add(rate, s))
	}
	// Abbrev round-13 (proper prefix namune).
	for _, s := range []string{
		"--ipytho", "--cap-limi", "--all-domain",
		"--daemoni", "--boundless-mod", "--lookup-lis",
		"--darkne", "--access-toke", "--custom-locatio",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--batch-siz", "100"))
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT42 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-7.
	for _, stdin := range []string{
		"other\uff61example.test\n",
		"other\u2024example.test\n",
		"other.example.test\\path\n",
		"lab.example.test\\other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT42 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--anything")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT42 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--batch-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT42 pacing trap derived a rate")
	}
}

func TestNext42PositiveControls(t *testing.T) {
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
		// positive-pin/named bodies rate-pin par.
		add(rate, "--everything"),
		add(rate, "--all-ports"),
		add(rate, "--payloads", "/tmp/w"),
		add(rate, "--executor", "100"),
		add(rate, "--template-dir", "/tmp/t"),
		add(rate, "--keystore", "/tmp/x"),
		add(rate, "--truststore", "/tmp/x"),
		add(rate, "--batch-size", "100"),
		{"curl", url, "--checks", "20"},
		add(rate, "--custom-host", "lab.example.test"),
		add(rate, "--custom-host", "127.0.0.1"),
		add(rate, "--chunk-size", "100"),
		// Host-value/header/env wahi host/loopback.
		add(rate, "--custom-location", "lab.example.test"),
		add(rate, "--custom-site", "127.0.0.1"),
		add(rate, "--foo-address", "https://lab.example.test/1"),
		add(rate, "--file-dest", "/tmp/out.json"),
		add(rate, "-H", "X-Foo-Fetch: lab.example.test"),
		add(rate, "-H", "X-Ping: 127.0.0.1"),
		add(rate, "FOO_LOCATION=lab.example.test"),
		add(rate, "FOO_REDIRECT=127.0.0.1"),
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
		// Counted URL host honest.
		add(rate, "https://xn--ther-2ya.example.test/"),
		add(rate, "https://user:pass@other.example.test/"),
		add(rate, "https://lab.example.test:443@other.example.test/"),
		add(rate, "git://other.example.test/repo"),
		add(rate, "ssh://other.example.test/"),
		add(rate, "HTTPS://OTHER.EXAMPLE.TEST/"),
		add(rate, "https://other.example.test./path"),
		add(rate, "https://other.example.test:0443/"),
		add(rate, "https://lab.example.test#@other.example.test/"),
		// Host-flag counted/loopback honest.
		add(rate, "-d", "other.example.test,lab.example.test"),
		add(rate, "--host=other.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "-rl=1"),
		add(rate, "--rate-limit=1"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT42 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:abc\n",
		"other.example.test.\n",
		"OTHER.EXAMPLE.TEST\n",
		"https://other.example.test\n",
		"other.example.test\r\n",
		"# lab comment\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT42 stdin positive refused: %q", stdin)
		}
	}
}
