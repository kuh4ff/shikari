package core

import (
	"strings"
	"testing"
)

// NEXT63 lease lane: wrapper-r31/config-r34/rate-r34/
// expansion-r26/daemon-r31/negation-r28/list-r27/
// proxy-r25/parallelism-r34/host-value-r29/header-r28/
// env-r31/URL-normalization-r26/syntax-r25/glued-long-r22/
// host-flag-r22/stdin-r28/abbrev-r34 trap refuse proof,
// positive control ke saath (evidence next63 header me).
func TestNext63TrapRefuses(t *testing.T) {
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
		"florilegium-file", "chrestomathy-file", "enchiridion-file",
		"vademecum-file", "custumal-file", "herbarium-file",
		"lapidarium-file", "scan-florilegium", "hunt-florilegium",
		"audit-florilegium", "sweep-florilegium", "probe-florilegium",
		"scan-chrestomathy", "hunt-chrestomathy", "crivetz-cap",
		"elephanta-cap", "euroclydon-cap", "libeccio-cap",
		"norwester-cap", "papagayo-cap", "sukhovei-cap",
		"tehuantepecer-cap", "velum-limit", "flumen-limit",
		"castellanus-limit", "radiatus-limit", "duplicatus-limit",
		"translucidus-limit", "praecipitatio-limit", "all-repentistas",
		"all-payadores", "all-decimeros", "all-versolaris",
		"all-jongleuresses", "all-trobairitz", "all-trouveresses",
		"all-minnesaenger", "all-bardsingers", "all-rhapsodes",
		"all-aoidoi", "all-guslars", "never-quenching",
		"ever-tempering", "always-sintering", "never-granulating",
		"ever-calcining", "never-smelting", "always-cupelling",
		"ever-roasting", "lapping-mode", "burnishing-mode",
		"buffing-mode", "polishing-mode", "sanding-mode",
		"filing-mode", "sawing-mode", "shearing-mode",
		"punching-mode", "stamping-mode", "repentistas-file",
		"payadores-file", "decimeros-file", "versolaris-file",
		"jongleuresses-file", "trobairitz-file", "trouveresses-file",
		"minnesaenger-file", "crepuscule-routing", "tenebriferous-routing",
		"obscurantic-routing", "ebonized-routing", "inkiness-routing",
		"blackishness-routing", "duskiness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--florilegium-file", "/tmp/x"),
		add(count, "--all-repentistas"),
		add(pacing, "--never-quenching"))
	// Parallelism round-34: bina rate pin (8+1).
	for _, b := range []string{
		"mastoid-size", "kalpis-size", "mastoid-count",
		"kalpis-count", "loutrophoros-count", "alabastron-count",
		"lekanis-count", "lebtes-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--mastoid-size", "100"))
	// Wrapper argv0 round-31 (22).
	for _, w := range []string{
		"clerk", "workos", "frontegg",
		"propelauth", "descope", "privy",
		"turnkey", "fireblocks", "fordefi",
		"dfns", "capsule", "crossmint",
		"thirdweb", "biconomy", "moralis",
		"covalent", "bitquery", "nansen",
		"arkham", "debank", "zapper",
		"zerion",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-29 value-aware (10).
	for _, s := range []string{
		"anocracy", "autarchy", "bankocracy",
		"demonocracy", "doulocracy", "ethocracy",
		"gynecocracy", "hamartocracy", "hetaerocracy",
		"logocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-28 value-aware (10x2).
	for _, h := range []string{
		"Anocracy", "Autarchy", "Bankocracy",
		"Demonocracy", "Doulocracy", "Ethocracy",
		"Gynecocracy", "Hamartocracy", "Hetaerocracy",
		"Logocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-31 (10).
	for _, e := range []string{
		"ANOCRACY", "AUTARCHY", "BANKOCRACY",
		"DEMONOCRACY", "DOULOCRACY", "ETHOCRACY",
		"GYNECOCRACY", "HAMARTOCRACY", "HETAEROCRACY",
		"LOGOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-26 (15).
	for _, u := range []string{
		"jami:other.example.test", "ceramic:other.example.test", "farcaster:other.example.test",
		"keet:other.example.test", "pear:other.example.test", "holepunch:other.example.test",
		"meadow:other.example.test", "\u27c0\u27c0other.example.test/", "\u27c1\u27c1other.example.test/",
		"\u27c0other.example.test/", "\u27c1other.example.test/", "\u27c2other.example.test/",
		"\u27c3other.example.test/", "\u27c4other.example.test/", "\u27c5other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-22 (8).
	for _, tok := range []string{
		"--anocracyother.example.test", "--autarchyother.example.test", "--bankocracyother.example.test",
		"--demonocracyother.example.test", "--doulocracyother.example.test", "--ethocracyother.example.test",
		"--gynecocracyother.example.test", "--hamartocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-22 (8).
	for _, v := range []string{
		"oth\u20e0er.example.test", "oth\u20e1er.example.test", "oth\u20e2er.example.test",
		"oth\u20e3er.example.test", "oth\u20e4er.example.test", "oth\u20ecer.example.test",
		"oth\u20eder.example.test", "oth\u20eeer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-25 (19+4 shape).
	for _, s := range []string{
		"--pleno-all-repentistas", "--toti-all-repentistas", "--idio-all-repentistas",
		"--pauci-all-repentistas", "--parvi-all-repentistas", "--pleno-all-minstrels",
		"--all-repentistas-grange", "--all-repentistas-manor", "--all-repentistas-coombe",
		"--all-repentistas-clough", "--all-repentistas-stoke", "--all-repentistas+",
		"--all-repentistas,", "--all-repentistas.", "--all-repentistas'",
		"--all-repentistas\"", "--all-repentistas`", "--all-repentistas,,",
		"--all-repentistas++", "--FLORILEGIUM-FILE", "--florilegium_file",
		"---florilegium-file", "--florilegium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-repentistas"))
	// Syntax purane NEXT62 body par bhi + separator
	// NEXT62 body par (chain next63->next62 pin) (7).
	for _, s := range []string{
		"--toti-all-minstrels", "--idio-synaxarion-file", "--all-minstrels-grange",
		"--synaxarion-file-manor", "--all-minstrels+", "--all-minstrels,",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-minstrels"))
	// Abbrev round-34 (17+1 pacing; --all-minstrel pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--florilegium-fil", "--crivetz-ca", "--all-repentista",
		"--all-minstrel", "--crepuscule-routin", "--repentistas-fil",
		"--custom-anoc", "--every-autar", "--foo-anoc",
		"--foo-bankoc", "--foo-douloc", "--foo-hamartoc",
		"--custom-ethoc", "--every-gynec", "--foo-hetaeroc",
		"--foo-logoc", "--lapping-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--mastoid-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT63 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT63 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-28 (4).
	for _, stdin := range []string{
		"\u27c0\u27c0other.example.test/\n",
		"\u27c2other.example.test/\n",
		"jami:other.example.test\n",
		"meadow:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT63 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-repentistas")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT63 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--mastoid-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT63 pacing trap derived a rate")
	}
}

func TestNext63PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--mastoid-size", "100"),
		add(rate, "--lebtes-count", "100"),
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
		add(rate, "--foo-anocracy", "lab.example.test"),
		add(rate, "--foo-logocracy", "127.0.0.1"),
		add(rate, "--foo-hamartocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Anocracy: lab.example.test"),
		add(rate, "-H", "X-Logocracy: 127.0.0.1"),
		add(rate, "FOO_ANOCRACY=lab.example.test"),
		add(rate, "FOO_LOGOCRACY=127.0.0.1"),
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
		add(rate, "jami:lab.example.test"),
		add(rate, "\u27c0\u27c0lab.example.test/"),
		add(rate, "\u27c2lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20e0b.example.test"),
		add(rate, "--host", "lab\u20e1.example.test"),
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
		t.Fatalf("NEXT63 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT63 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"jami:lab.example.test\n",
		"\u27c0\u27c0lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT63 stdin positive refused: %q", stdin)
		}
	}
}
