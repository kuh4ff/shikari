package core

import (
	"strings"
	"testing"
)

// NEXT69 lease lane: wrapper-r37/config-r40/rate-r40/
// expansion-r32/daemon-r37/negation-r34/list-r33/
// proxy-r31/parallelism-r40/host-value-r35/header-r34/
// env-r37/URL-normalization-r32/syntax-r31/glued-long-r28/
// host-flag-r28/stdin-r34/abbrev-r40 trap refuse proof,
// positive control ke saath (evidence next69 header me).
func TestNext69TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies (74).
	for _, b := range []string{
		"collectarium-file", "capitularium-file", "cartularium-file",
		"diplomatarium-file", "chronicon-file", "annalium-file",
		"homiliarium-file", "scan-collectarium", "hunt-collectarium",
		"audit-collectarium", "sweep-collectarium", "probe-collectarium",
		"scan-capitularium", "hunt-capitularium", "beaufort-cap",
		"chukchi-cap", "laptev-cap", "barents-cap",
		"sargasso-cap", "tasman-cap", "arafura-cap",
		"celebes-cap", "tsugaru-limit", "soya-limit",
		"tartary-limit", "unimak-limit", "akutan-limit",
		"isanotski-limit", "amchitka-limit", "all-koraists",
		"all-ngoniists", "all-djembeists", "all-shekereists",
		"all-agogoists", "all-cabasaists", "all-guiroists",
		"all-maracaists", "all-clavesists", "all-castanetists",
		"all-berimbauists", "all-cuicaists", "never-bluing",
		"ever-browning", "always-blackening", "never-rustproofing",
		"ever-flameproofing", "always-waterproofing", "never-mothproofing",
		"ever-shrinkproofing", "flocking-mode", "laminating-mode",
		"quilting-mode", "pleating-mode", "smocking-mode",
		"shirring-mode", "gathering-mode", "tucking-mode",
		"pintucking-mode", "ruching-mode", "koraists-file",
		"ngoniists-file", "djembeists-file", "shekereists-file",
		"agogoists-file", "cabasaists-file", "guiroists-file",
		"maracaists-file", "twilightness-routing", "nightfallness-routing",
		"eventideness-routing", "gloamingness-routing", "vesperness-routing",
		"nocturneness-routing", "penumbralness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--collectarium-file", "/tmp/x"),
		add(count, "--all-koraists"),
		add(pacing, "--never-bluing"))
	// Parallelism round-40: bina rate pin (8+1).
	for _, b := range []string{
		"bushel-size", "peck-size", "bushel-count",
		"peck-count", "pennyweight-count", "carat-count",
		"grain-count", "dram-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--bushel-size", "100"))
	// Wrapper argv0 round-37 (22).
	for _, w := range []string{
		"razorpay", "attio", "cashfree",
		"juspay", "billdesk", "ccaavenue",
		"instamojo", "paypal", "adyen",
		"worldpay", "cybersource", "authorize",
		"braintree", "freshdesk", "hubspot",
		"salesforce", "zoho", "pipedrive",
		"copper", "insightly", "nimble",
		"streak",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-35 value-aware (10).
	for _, s := range []string{
		"triarchy", "pentarchy", "hexarchy",
		"octarchy", "ennearchy", "decarchy",
		"hendecarchy", "dodecarchy", "icosarchy",
		"triacontarchy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-34 value-aware (10x2).
	for _, h := range []string{
		"Triarchy", "Pentarchy", "Hexarchy",
		"Octarchy", "Ennearchy", "Decarchy",
		"Hendecarchy", "Dodecarchy", "Icosarchy",
		"Triacontarchy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-37 (10).
	for _, e := range []string{
		"TRIARCHY", "PENTARCHY", "HEXARCHY",
		"OCTARCHY", "ENNEARCHY", "DECARCHY",
		"HENDECARCHY", "DODECARCHY", "ICOSARCHY",
		"TRIACONTARCHY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-32 (15).
	for _, u := range []string{
		"mitra:other.example.test", "epicyon:other.example.test", "honk:other.example.test",
		"takahe:other.example.test", "snac:other.example.test", "hometown:other.example.test",
		"diaspora:other.example.test", "\u27ef\u27efother.example.test/", "\u27f0\u27f0other.example.test/",
		"\u27efother.example.test/", "\u27f0other.example.test/", "\u27f1other.example.test/",
		"\u27f2other.example.test/", "\u27f3other.example.test/", "\u27f4other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-28 (8).
	for _, tok := range []string{
		"--triarchyother.example.test", "--pentarchyother.example.test", "--hexarchyother.example.test",
		"--octarchyother.example.test", "--ennearchyother.example.test", "--decarchyother.example.test",
		"--hendecarchyother.example.test", "--dodecarchyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-28 (8).
	for _, v := range []string{
		"oth\u1ac0er.example.test", "oth\u1ac1er.example.test", "oth\u1ac2er.example.test",
		"oth\u1ac3er.example.test", "oth\u1ac4er.example.test", "oth\u1ac5er.example.test",
		"oth\u1ac6er.example.test", "oth\u1ac7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-31 (23+4 shape).
	for _, s := range []string{
		"--debili-all-koraists", "--amari-all-koraists", "--salsi-all-koraists",
		"--curti-all-koraists", "--grandis-all-koraists", "--debili-all-dulcimerists",
		"--all-koraists-beinn", "--all-koraists-brae", "--all-koraists-cairn",
		"--all-koraists-strath", "--all-koraists-corrie", "--all-koraists\u2037",
		"--all-koraists\u2038", "--all-koraists\u2039", "--all-koraists\u203a",
		"--all-koraists\u203c", "--all-koraists\u203d", "--all-koraists\u203e",
		"--all-koraists\u2037\u2037", "--all-koraists\u203d\u203d", "--all-dulcimerists-beinn", "--all-dulcimerists\u2037", "--all-dulcimerists\u203d",
		"--COLLECTARIUM-FILE", "--collectarium_file",
		"---collectarium-file", "--collectarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-koraists"))
	// Syntax purane NEXT68 body par bhi + separator
	// NEXT68 body par (chain next69->next68 pin) (7).
	for _, s := range []string{
		"--amari-all-dulcimerists", "--salsi-speculum-file", "--all-dulcimerists-strath",
		"--speculum-file-corrie", "--all-dulcimerists\u2038", "--all-dulcimerists\u2039",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dulcimerists"))
	// Abbrev round-40 (17+1 pacing; --all-dulcimerist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--collectarium-fil", "--beaufort-ca", "--all-koraist",
		"--all-dulcimerist", "--twilightness-routin", "--koraists-fil",
		"--custom-triarc", "--every-pentarc", "--foo-triarc",
		"--foo-hexarc", "--foo-triacontarc", "--foo-octarc",
		"--custom-ennearc", "--every-decarch", "--foo-hendecarc",
		"--foo-dodecarch", "--flocking-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--bushel-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT69 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT69 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-34 (4).
	for _, stdin := range []string{
		"\u27ef\u27efother.example.test/\n",
		"\u27f1other.example.test/\n",
		"mitra:other.example.test\n",
		"diaspora:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT69 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-koraists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT69 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--bushel-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT69 pacing trap derived a rate")
	}
}

func TestNext69PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--bushel-size", "100"),
		add(rate, "--dram-count", "100"),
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
		add(rate, "--foo-triarchy", "lab.example.test"),
		add(rate, "--foo-triacontarchy", "127.0.0.1"),
		add(rate, "--foo-dodecarchy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Triarchy: lab.example.test"),
		add(rate, "-H", "X-Triacontarchy: 127.0.0.1"),
		add(rate, "FOO_TRIARCHY=lab.example.test"),
		add(rate, "FOO_TRIACONTARCHY=127.0.0.1"),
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
		add(rate, "mitra:lab.example.test"),
		add(rate, "\u27ef\u27eflab.example.test/"),
		add(rate, "\u27f1lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ac0b.example.test"),
		add(rate, "--host", "lab\u1ac1.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"x8", "-u", url, "-w", "staged/words.txt",
			"--disable-colors", "--disable-progress-bar",
			"-c", "1", "-W", "1", "-d", "200",
			"--max", "64", "--timeout", "10", "--verify"},
		{"xsstrike", "-u", url, "--skip", "--skip-dom",
			"-t", "1", "-d", "1"},
		add(rate, "--scan-count", "5"),
		add(rate, "--shelf-count", "5"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	if len(derive) != 66 {
		t.Fatalf("NEXT69 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT69 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"mitra:lab.example.test\n",
		"\u27ef\u27eflab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT69 stdin positive refused: %q", stdin)
		}
	}
}
