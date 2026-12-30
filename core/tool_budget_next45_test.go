package core

import (
	"strings"
	"testing"
)

// NEXT45 lease lane: wrapper-r13/config-r16/rate-r16/
// expansion-r8/daemon-r13/negation-r10/list-r9/proxy-r7/
// auth-r7/parallelism-r16/host-value-r11/header-r10/
// env-r13/URL-normalization-r8/syntax-r7/glued-long-r4/
// host-flag-r4/stdin-r10/abbrev-r16 trap refuse proof,
// positive control ke saath (evidence next45 header me).
func TestNext45TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies (42).
	for _, b := range []string{
		"runbook-file", "campaign-file", "mission-file", "charter-file",
		"flood-cap", "velocity-window", "surge-window", "all-documents",
		"all-images", "all-videos", "all-archives", "all-backups",
		"all-snapshots", "all-articles", "all-posts", "all-comments",
		"all-messages", "comprehensive-scan", "autopilot-mode", "never-sleep",
		"always-awake", "wake-lock", "self-driving-mode", "plaid-mode",
		"beast-mode", "monster-mode", "demon-mode", "documents-file",
		"images-file", "videos-file", "articles-file", "posts-file",
		"comments-file", "messages-file", "emails-file", "hop-chain",
		"circuit-routing", "anonymity-network", "stealth-routing", "ghost-routing",
		"secret-dir", "keychain-file",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--runbook-file", "/tmp/x"),
		add(count, "--all-documents"),
		add(pacing, "--never-sleep"))
	// Parallelism round-16: bina rate pin (6+1).
	for _, b := range []string{
		"slab-size", "tile-size", "panel-size", "cell-size",
		"cell-count", "node-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--slab-size", "100"))
	// Wrapper argv0 round-13 (13).
	for _, w := range []string{
		"mill", "bloop", "nuget", "bundler",
		"rake", "thor", "spack", "pixi",
		"brew", "scoop", "choco", "winget",
		"please",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-11 value-aware (14).
	for _, s := range []string{
		"organization", "company", "enterprise", "corporation",
		"firm", "agency", "cell", "shard",
		"primary", "secondary", "shadow", "canary",
		"preview", "sandbox",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-10 value-aware (18x2).
	for _, h := range []string{
		"Org", "Organization", "Company", "Enterprise",
		"Corporation", "Firm", "Agency", "Namespace",
		"Region", "Zone", "Cell", "Shard",
		"Primary", "Secondary", "Shadow", "Canary",
		"Preview", "Sandbox",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-13 (13).
	for _, e := range []string{
		"ORGANIZATION", "COMPANY", "ENTERPRISE", "CORPORATION",
		"FIRM", "AGENCY", "CELL", "SHARD",
		"PRIMARY", "SECONDARY", "SHADOW", "CANARY",
		"PREVIEW",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-8 (17).
	for _, u := range []string{
		"ldap:other.example.test",
		"ldaps:other.example.test",
		"kafka:other.example.test",
		"nats:other.example.test",
		"grpc:other.example.test",
		"sftp:other.example.test",
		"ssh:other.example.test",
		"git:other.example.test",
		"jdbc:other.example.test",
		"cassandra:other.example.test",
		"bolt:other.example.test",
		"\uff0f\uff0fother.example.test/",
		"\u2215\u2215other.example.test/",
		"\u29f5\u29f5other.example.test",
		"\uff3c\uff3cother.example.test",
		"\uff48\uff54\uff54\uff50\uff53://other.example.test/",
		"https ://other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-4 (7).
	for _, tok := range []string{
		"--pageother.example.test",
		"--serviceother.example.test",
		"--nodeother.example.test",
		"--routeother.example.test",
		"--locationother.example.test",
		"--clusterother.example.test",
		"--regionother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-4 (4).
	for _, v := range []string{
		"\uff4fther.example.test",
		"oth\u200der.example.test",
		"oth\u2060er.example.test",
		"oth\u00ader.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-7 (25).
	for _, s := range []string{
		"--via-all-assets", "--using-all-assets",
		"--through-all-assets", "--anti-all-assets",
		"--non-all-assets", "--all-assets-config",
		"--all-assets-settings", "--all-assets-options",
		"--all-assets-params", "&all-assets",
		"|all-assets", ";all-assets", "<all-assets",
		">all-assets", "?all-assets", ",all-assets",
		"(all-assets", "--via-runbook-file",
		"--anti-all-documents", "--runbook-file-config",
		"--RUNBOOK-FILE", "--runbook_file",
		"---runbook-file",
		"--runbook-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "runbook-file"))
	// Abbrev round-16 (13+1 pacing).
	for _, s := range []string{
		"--runbook-fil", "--campaign-fi",
		"--all-document", "--autopilot-mod",
		"--documents-fi", "--hop-chai", "--secret-di",
		"--custom-organizatio",
		"--every-compan", "--foo-organizatio",
		"--foo-enterpris", "--foo-primar",
		"--foo-canar",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--slab-siz", "100"))
	if len(refuse) != 195 {
		t.Fatalf("NEXT45 refuse shape count %d, want 195",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT45 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-10 (6).
	for _, stdin := range []string{
		"ldap:other.example.test\n",
		"grpc:other.example.test\n",
		"\u2215\u2215other.example.test/\n",
		"\u29f5\u29f5other.example.test\n",
		"\uff48\uff54\uff54\uff50\uff53://other.example.test/\n",
		"https ://other.example.test/\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT45 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-documents")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT45 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--slab-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT45 pacing trap derived a rate")
	}
}

func TestNext45PositiveControls(t *testing.T) {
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
		add(rate, "--slab-size", "100"),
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
		add(rate, "--foo-organization", "lab.example.test"),
		add(rate, "--foo-company", "127.0.0.1"),
		add(rate, "--foo-sandbox", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Org: lab.example.test"),
		add(rate, "-H", "X-Region: 127.0.0.1"),
		add(rate, "FOO_ORGANIZATION=lab.example.test"),
		add(rate, "FOO_COMPANY=127.0.0.1"),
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
		add(rate, "https://lab.example.test@other.example.test/"),
		add(rate, "ldap:lab.example.test"),
		add(rate, "\u2215\u2215lab.example.test/"),
		add(rate, "\uff48\uff54\uff54\uff50\uff53://lab.example.test/"),
		add(rate, "https ://lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		// Host-flag counted/wahi-host honest.
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "\uff4cab.example.test"),
		add(rate, "--host", "la\u200db.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT45 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ldap:lab.example.test\n",
		"\u2215\u2215lab.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT45 stdin positive refused: %q", stdin)
		}
	}
}
