package core

import (
	"strings"
	"testing"
)

// NEXT46 lease lane: wrapper-r14/config-r17/rate-r17/
// expansion-r9/daemon-r14/negation-r11/list-r10/
// proxy-r8/parallelism-r17/host-value-r12/header-r11/
// env-r14/URL-normalization-r9/syntax-r8/glued-long-r5/
// host-flag-r5/stdin-r11/abbrev-r17 trap refuse proof,
// positive control ke saath (evidence next46 header me).
func TestNext46TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies (30).
	for _, b := range []string{
		"plan-file", "flood-window", "request-ceiling",
		"spike-window", "flood-limit", "all-objects",
		"all-resources", "all-subdomains", "all-assets2",
		"all-secrets", "all-tokens", "all-sessions",
		"undying-mode", "sleepless-mode", "restless-mode",
		"tireless-mode", "crazy-mode", "wild-mode",
		"titan-mode", "dragon-mode", "hyper-mode",
		"mega-mode", "objects-file", "dark-routing",
		"shadow-routing", "phantom-routing", "veil-routing",
		"cloak-routing", "mask-routing", "relay-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--plan-file", "/tmp/x"),
		add(count, "--all-objects"),
		add(pacing, "--undying-mode"))
	// Parallelism round-17: bina rate pin (2+1).
	for _, b := range []string{
		"bucket-size", "stripe-size",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--bucket-size", "100"))
	// Wrapper argv0 round-14 (13; task NEXT41
	// positive named honest, trap nahi).
	for _, w := range []string{
		"buck2", "waf", "meson", "gem",
		"yarn", "pnpm", "composer", "cabal",
		"stack", "opam", "proto", "pip",
		"poetry2",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-12 value-aware (11).
	for _, s := range []string{
		"tier", "layer", "stack", "fleet",
		"grid", "mesh", "hub", "edge",
		"core", "sector", "segment",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-11 value-aware (9x2).
	for _, h := range []string{
		"Tier", "Layer", "Stack", "Fleet",
		"Grid", "Mesh", "Hub", "Edge",
		"Core",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-14 (9).
	for _, e := range []string{
		"TIER", "LAYER", "STACK", "FLEET",
		"GRID", "MESH", "HUB", "EDGE",
		"CORE",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-9 (16).
	for _, u := range []string{
		"memcached:other.example.test",
		"etcd:other.example.test",
		"tcp:other.example.test",
		"udp:other.example.test",
		"dns:other.example.test",
		"smtp:other.example.test",
		"imap:other.example.test",
		"rsync:other.example.test",
		"s3:other.example.test",
		"/\\other.example.test/",
		"\\/other.example.test/",
		"\u2044\u2044other.example.test/",
		"\u2571\u2571other.example.test/",
		"\u29f8\u29f8other.example.test/",
		"\u29f6\u29f6other.example.test",
		"\u29f7\u29f7other.example.test",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-5 (6).
	for _, tok := range []string{
		"--tenantother.example.test",
		"--accountother.example.test",
		"--workspaceother.example.test",
		"--projectother.example.test",
		"--teamother.example.test",
		"--groupother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-5 (4).
	for _, v := range []string{
		"oth\u200cer.example.test",
		"oth\u2063er.example.test",
		"oth\u180eer.example.test",
		"\u043ether.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-8 (23+1 separator).
	for _, s := range []string{
		"--per-all-documents", "--pre-all-documents",
		"--post-all-documents", "--multi-all-documents",
		"--mega-all-documents", "--ultra-all-documents",
		"--hyper-all-documents", "--super-all-documents",
		"--all-documents-mode", "--all-documents-flag",
		"--all-documents-toggle", "--all-documents-switch",
		"--all-documents-list",
		"--all-documents!", "--all-documents,",
		"--all-documents;", "--all-documents?",
		"--all-documents*", "--all-documents#",
		"--PLAN-FILE", "--plan_file",
		"---plan-file",
		"--plan-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "plan-file"))
	// Abbrev round-17 (10+1 pacing).
	for _, s := range []string{
		"--plan-fil", "--flood-windo",
		"--all-object", "--undying-mod",
		"--dark-routin", "--objects-fil",
		"--custom-tie", "--every-lay",
		"--foo-tie", "--foo-sta",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--bucket-siz", "100"))
	if len(refuse) != 148 {
		t.Fatalf("NEXT46 refuse shape count %d, want 148",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT46 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-11 (3).
	for _, stdin := range []string{
		"\u2044\u2044other.example.test/\n",
		"tcp:other.example.test\n",
		"https\t://other.example.test/\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT46 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-objects")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT46 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--bucket-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT46 pacing trap derived a rate")
	}
}

func TestNext46PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		// Rate pin par multiplier honest + named/
		// seeded-exact flip waisa hi.
		add(rate, "--bucket-size", "100"),
		add(rate, "--stripe-size", "100"),
		add(rate, "--everything"),
		add(rate, "--all-ports"),
		add(rate, "--payloads", "/tmp/w"),
		add(rate, "--executor", "100"),
		add(rate, "--template-dir", "/tmp/t"),
		add(rate, "--keystore", "/tmp/x"),
		{"curl", url, "--checks", "20"},
		add(rate, "--custom-host", "lab.example.test"),
		add(rate, "--own-account"),
		add(rate, "--interface", "eth0"),
		add(rate, "--extraHost", "lab.example.test"),
		add(rate, "--ai-provider", "agentrouter"),
		add(rate, "--file-dest", "/tmp/out.json"),
		// Host-value/header/env wahi host/loopback.
		add(rate, "--foo-tier", "lab.example.test"),
		add(rate, "--foo-core", "127.0.0.1"),
		add(rate, "--foo-segment", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Tier: lab.example.test"),
		add(rate, "-H", "X-Grid: 127.0.0.1"),
		add(rate, "FOO_TIER=lab.example.test"),
		add(rate, "FOO_CORE=127.0.0.1"),
		add(rate, "DEBIAN_FRONTEND=noninteractive"),
		// Named identity header honest waisa hi
		// (probe derive, trap nahi -- named flip).
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "Origin: https://other.example.test"),
		add(rate, "-H", "X-Tenant: other.example.test"),
		add(rate, "-H", "X-Account: other.example.test"),
		add(rate, "-H", "X-Foo-Tenant: other.example.test"),
		add(rate, "-H", "X-Request-Id: abc"),
		// Wrapper flip named seeded/catalog.
		{"bash", "-u", url, "-rl", "1"},
		{"sh", "-u", url, "-rl", "1"},
		{"python3", "nuclei.py", "-u", url, "-rl", "1"},
		{"php", "-u", url, "-rl", "1"},
		{"wsl", "-u", url, "-rl", "1"},
		{"task", "-u", url, "-rl", "1"},
		{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}",
			"https://lab.example.test/api/items?id=1"},
		// Counted URL host honest (flip named).
		add(rate, "https://other.example.test:0443/"),
		add(rate, "https://other.example.test./"),
		add(rate, "https://OTHER.EXAMPLE.TEST/"),
		add(rate, "https://lab.example.test@other.example.test/"),
		add(rate, "tcp:lab.example.test"),
		add(rate, "/\\lab.example.test/"),
		add(rate, "\u2044\u2044lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		// Host-flag counted/wahi-host honest.
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "other.example.test:00080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u200cb.example.test"),
		add(rate, "--host", "l\u0430b.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT46 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"tcp:lab.example.test\n",
		"\u2044\u2044lab.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT46 stdin positive refused: %q", stdin)
		}
	}
}
