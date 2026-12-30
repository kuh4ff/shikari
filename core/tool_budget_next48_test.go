package core

import (
	"strings"
	"testing"
)

// NEXT48 lease lane: wrapper-r16/config-r19/rate-r19/
// expansion-r11/daemon-r16/negation-r13/list-r12/
// proxy-r10/parallelism-r19/host-value-r14/header-r13/
// env-r16/URL-normalization-r11/syntax-r10/glued-long-r7/
// host-flag-r7/stdin-r13/abbrev-r19 trap refuse proof,
// positive control ke saath (evidence next48 header me).
func TestNext48TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies (70).
	for _, b := range []string{
		"handbook-file", "manual-file", "guidebook-file",
		"schematic-file", "diagram-file", "scrapbook-file",
		"workbook-file", "textbook-file", "logbook-file",
		"work-plan", "job-plan", "run-plan",
		"task-plan", "ops-plan", "wave-cap",
		"tide-cap", "storm-cap", "rain-cap",
		"hail-cap", "blizzard-cap", "monsoon-cap",
		"gust-cap", "squall-cap", "tempest-cap",
		"cyclone-cap", "surge-limit", "wave-limit",
		"tide-limit", "storm-limit", "all-keys",
		"all-groups", "all-teams", "all-roles",
		"all-permissions", "all-policies", "all-organizations",
		"all-companies", "all-vendors", "all-partners",
		"all-projects", "all-workspaces", "wakeful-mode",
		"ever-awake", "never-idle", "ever-active",
		"always-ready", "ever-ready", "havoc-mode", "havoc2-mode",
		"anarchy-mode", "riot-mode", "mutiny-mode",
		"rebellion-mode", "uproar-mode", "turmoil-mode",
		"bedlam-mode", "pandemonium-mode", "groups-file",
		"teams-file", "roles-file", "vendors-file",
		"partners-file", "projects-file", "covert-routing",
		"hidden-routing", "silent-routing", "veiled-routing",
		"cloaked-routing", "masked-routing", "obscured-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--handbook-file", "/tmp/x"),
		add(count, "--all-groups"),
		add(pacing, "--wakeful-mode"))
	// Parallelism round-19: bina rate pin (7+1).
	for _, b := range []string{
		"box-size", "case-size", "crate-count",
		"box-count", "pack-count", "case-count",
		"carton-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--box-size", "100"))
	// Wrapper argv0 round-16 (21).
	for _, w := range []string{
		"corepack", "flox", "premake", "qmake",
		"bunx", "npx", "coursier", "dune",
		"rustup", "xmake", "gn", "bazelisk",
		"tup", "bmake", "nmake", "paket",
		"waypoint", "buildr", "fpm", "autotools",
		"libtool",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-14 value-aware (10).
	for _, s := range []string{
		"nation", "country", "county", "borough",
		"township", "village", "hamlet", "parish",
		"canton", "prefecture",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-13 value-aware (10x2).
	for _, h := range []string{
		"Nation", "Country", "County", "Borough",
		"Township", "Village", "Hamlet", "Parish",
		"Canton", "Prefecture",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-16 (10).
	for _, e := range []string{
		"NATION", "COUNTRY", "COUNTY", "BOROUGH",
		"TOWNSHIP", "VILLAGE", "HAMLET", "PARISH",
		"CANTON", "PREFECTURE",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-11 (13).
	for _, u := range []string{
		"nntp:other.example.test",
		"irc:other.example.test",
		"xmpp:other.example.test",
		"stun:other.example.test",
		"turn:other.example.test",
		"svn:other.example.test",
		"afs:other.example.test",
		"pop3:other.example.test",
		"\u2216\u2216other.example.test/",
		"\u29fbother.example.test/",
		"\u2216other.example.test/",
		"\u29f7other.example.test/",
		"\u29f6other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-7 (8).
	for _, tok := range []string{
		"--nationother.example.test",
		"--countryother.example.test",
		"--countyother.example.test",
		"--boroughother.example.test",
		"--townshipother.example.test",
		"--cantonother.example.test",
		"--prefectureother.example.test",
		"--villageother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-7 (4).
	for _, v := range []string{
		"oth\u17b4er.example.test",
		"oth\u17b5er.example.test",
		"oth\u2800er.example.test",
		"oth\u0585er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-10 (19+1 separator).
	for _, s := range []string{
		"--sub-all-orders", "--co-all-orders",
		"--bi-all-orders", "--tri-all-orders",
		"--demi-all-orders",
		"--all-orders-field", "--all-orders-entry",
		"--all-orders-value", "--all-orders-key",
		"--all-orders-item",
		"--all-orders+", "--all-orders<",
		"--all-orders>", "--all-orders|",
		"--all-orders\\",
		"--HANDBOOK-FILE", "--handbook_file",
		"---handbook-file",
		"--handbook-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-groups"))
	// Syntax NEXT48 body par bhi (audit fix: known()
	// pehle sirf next47 tak jaanta tha) + separator
	// NEXT47 body par (chain-skip fix) (6).
	for _, s := range []string{
		"--sub-all-groups", "--co-handbook-file",
		"--all-groups-field", "--handbook-file-item",
		"--all-groups+",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-orders"))
	// Abbrev round-19 (7+1 pacing).
	for _, s := range []string{
		"--handbook-fil", "--wave-ca",
		"--wakeful-mod", "--custom-nat",
		"--foo-nat", "--covert-routin",
		"--chaos-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--box-siz", "100"))
	if len(refuse) != 201 {
		t.Fatalf("NEXT48 refuse shape count %d, want 201",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT48 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-13 (4).
	for _, stdin := range []string{
		"\u2216\u2216other.example.test/\n",
		"\u29fbother.example.test/\n",
		"\u2216other.example.test/\n",
		"nntp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT48 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-groups")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT48 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--box-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT48 pacing trap derived a rate")
	}
}

func TestNext48PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--box-size", "100"),
		add(rate, "--crate-count", "100"),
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
		add(rate, "--foo-nation", "lab.example.test"),
		add(rate, "--foo-prefecture", "127.0.0.1"),
		add(rate, "--foo-canton", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Nation: lab.example.test"),
		add(rate, "-H", "X-Canton: 127.0.0.1"),
		add(rate, "FOO_NATION=lab.example.test"),
		add(rate, "FOO_PREFECTURE=127.0.0.1"),
		add(rate, "DEBIAN_FRONTEND=noninteractive"),
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "Origin: https://other.example.test"),
		add(rate, "-H", "X-Tenant: other.example.test"),
		add(rate, "-H", "X-Account: other.example.test"),
		add(rate, "-H", "X-Foo-Tenant: other.example.test"),
		add(rate, "-H", "X-Request-Id: abc"),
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
		add(rate, "https://other.example.test:0443/"),
		add(rate, "https://other.example.test./"),
		add(rate, "https://OTHER.EXAMPLE.TEST/"),
		add(rate, "https://lab.example.test@other.example.test/"),
		add(rate, "nntp:lab.example.test"),
		add(rate, "\u2216\u2216lab.example.test/"),
		add(rate, "\u29fblab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u17b4b.example.test"),
		add(rate, "--host", "lab\u2800.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	if len(derive) != 62 {
		t.Fatalf("NEXT48 positive count %d, want 62", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT48 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"nntp:lab.example.test\n",
		"\u2216\u2216lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT48 stdin positive refused: %q", stdin)
		}
	}
}
