package core

import (
	"strings"
	"testing"
)

// NEXT64 lease lane: wrapper-r32/config-r35/rate-r35/
// expansion-r27/daemon-r32/negation-r29/list-r28/
// proxy-r26/parallelism-r35/host-value-r30/header-r29/
// env-r32/URL-normalization-r27/syntax-r26/glued-long-r23/
// host-flag-r23/stdin-r29/abbrev-r35 trap refuse proof,
// positive control ke saath (evidence next64 header me).
func TestNext64TrapRefuses(t *testing.T) {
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
		"spicilegium-file", "analecta-file", "collectanea-file",
		"excerpta-file", "adversaria-file", "promptuary-file",
		"portolan-file", "scan-spicilegium", "hunt-spicilegium",
		"audit-spicilegium", "sweep-spicilegium", "probe-spicilegium",
		"scan-analecta", "hunt-analecta", "burja-cap",
		"crachin-cap", "joran-cap", "karaburan-cap",
		"lodos-cap", "maestro-cap", "ostro-cap",
		"reshabar-cap", "opacus-limit", "murus-limit",
		"cauda-limit", "volutus-limit", "homogenitus-limit",
		"silvagenitus-limit", "cataractagenitus-limit", "all-kobzars",
		"all-lirnyks", "all-bandurists", "all-guslyars",
		"all-skomorokhs", "all-spielmanns", "all-menestrels",
		"all-ashughs", "all-aityshs", "all-bakhshis",
		"all-cantadores", "all-trovadores", "never-forging",
		"ever-casting", "always-welding", "never-brazing",
		"ever-soldering", "always-riveting", "never-extruding",
		"ever-rolling", "tapping-mode", "threading-mode",
		"knurling-mode", "chamfering-mode", "deburring-mode",
		"countersinking-mode", "counterboring-mode", "spotfacing-mode",
		"trepanning-mode", "planing-mode", "kobzars-file",
		"lirnyks-file", "bandurists-file", "guslyars-file",
		"skomorokhs-file", "spielmanns-file", "menestrels-file",
		"ashughs-file", "sableness-routing", "jetness-routing",
		"sootiness-routing", "smokiness-routing", "shadowiness-routing",
		"dimness-routing", "blackness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--spicilegium-file", "/tmp/x"),
		add(count, "--all-kobzars"),
		add(pacing, "--never-forging"))
	// Parallelism round-35: bina rate pin (8+1).
	for _, b := range []string{
		"mastos-size", "kothon-size", "mastos-count",
		"kothon-count", "depas-count", "kados-count",
		"kalathos-count", "krateriskos-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--mastos-size", "100"))
	// Wrapper argv0 round-32 (22).
	for _, w := range []string{
		"hanko", "passage", "magiclink",
		"dynamicxyz", "rainbowkit", "wagmi",
		"viem", "hardhat", "foundry",
		"brownie", "starknet", "zksync",
		"arbitrum", "optimism", "solana",
		"aptos", "metamask", "walletconnect",
		"coinbase", "binance", "kraken",
		"trezor",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-30 value-aware (10).
	for _, s := range []string{
		"synarchy", "heptarchy", "pantisocracy",
		"adhocracy", "sociocracy", "holacracy",
		"physiocracy", "polycracy", "corporatocracy",
		"mediocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-29 value-aware (10x2).
	for _, h := range []string{
		"Synarchy", "Heptarchy", "Pantisocracy",
		"Adhocracy", "Sociocracy", "Holacracy",
		"Physiocracy", "Polycracy", "Corporatocracy",
		"Mediocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-32 (10).
	for _, e := range []string{
		"SYNARCHY", "HEPTARCHY", "PANTISOCRACY",
		"ADHOCRACY", "SOCIOCRACY", "HOLACRACY",
		"PHYSIOCRACY", "POLYCRACY", "CORPORATOCRACY",
		"MEDIOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-27 (15).
	for _, u := range []string{
		"webfinger:other.example.test", "arweave:other.example.test", "filecoin:other.example.test",
		"storj:other.example.test", "waku:other.example.test", "deltachat:other.example.test",
		"onionshare:other.example.test", "\u27c6\u27c6other.example.test/", "\u27c7\u27c7other.example.test/",
		"\u27c6other.example.test/", "\u27c7other.example.test/", "\u27ccother.example.test/",
		"\u27ceother.example.test/", "\u27cfother.example.test/", "\u27d6other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-23 (8).
	for _, tok := range []string{
		"--synarchyother.example.test", "--heptarchyother.example.test", "--pantisocracyother.example.test",
		"--adhocracyother.example.test", "--sociocracyother.example.test", "--holacracyother.example.test",
		"--physiocracyother.example.test", "--polycracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-23 (8).
	for _, v := range []string{
		"oth\u20efer.example.test", "oth\u20f1er.example.test", "oth\u20f2er.example.test",
		"oth\u20f3er.example.test", "oth\u20f4er.example.test", "oth\u20f5er.example.test",
		"oth\u20f6er.example.test", "oth\u20f7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-26 (20+4 shape).
	for _, s := range []string{
		"--curvi-all-kobzars", "--flexi-all-kobzars", "--molli-all-kobzars",
		"--dulci-all-kobzars", "--forti-all-kobzars", "--curvi-all-repentistas",
		"--all-kobzars-firth", "--all-kobzars-ghyll", "--all-kobzars-moss",
		"--all-kobzars-sike", "--all-kobzars-wickham", "--all-kobzars!",
		"--all-kobzars#", "--all-kobzars%", "--all-kobzars&",
		"--all-kobzars*", "--all-kobzars?", "--all-kobzars@",
		"--all-kobzars!!", "--all-kobzars##", "--SPICILEGIUM-FILE", "--spicilegium_file",
		"---spicilegium-file", "--spicilegium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kobzars"))
	// Syntax purane NEXT63 body par bhi + separator
	// NEXT63 body par (chain next64->next63 pin) (7).
	for _, s := range []string{
		"--flexi-all-repentistas", "--molli-florilegium-file", "--all-repentistas-firth",
		"--florilegium-file-ghyll", "--all-repentistas!", "--all-repentistas#",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-repentistas"))
	// Abbrev round-35 (17+1 pacing; --all-repentista pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--spicilegium-fil", "--burja-ca", "--all-kobzar",
		"--all-repentista", "--sableness-routin", "--kobzars-fil",
		"--custom-synar", "--every-heptar", "--foo-synar",
		"--foo-polycr", "--foo-corporatoc", "--foo-medioc",
		"--custom-adhoc", "--every-socioc", "--foo-pantisoc",
		"--foo-holac", "--tapping-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--mastos-siz", "100"))
	if len(refuse) != 229 {
		t.Fatalf("NEXT64 refuse shape count %d, want 229",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT64 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-29 (4).
	for _, stdin := range []string{
		"\u27c6\u27c6other.example.test/\n",
		"\u27ccother.example.test/\n",
		"webfinger:other.example.test\n",
		"onionshare:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT64 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-kobzars")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT64 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--mastos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT64 pacing trap derived a rate")
	}
}

func TestNext64PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--mastos-size", "100"),
		add(rate, "--krateriskos-count", "100"),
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
		add(rate, "--foo-synarchy", "lab.example.test"),
		add(rate, "--foo-mediocracy", "127.0.0.1"),
		add(rate, "--foo-polycracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Synarchy: lab.example.test"),
		add(rate, "-H", "X-Mediocracy: 127.0.0.1"),
		add(rate, "FOO_SYNARCHY=lab.example.test"),
		add(rate, "FOO_MEDIOCRACY=127.0.0.1"),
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
		add(rate, "webfinger:lab.example.test"),
		add(rate, "\u27c6\u27c6lab.example.test/"),
		add(rate, "\u27cclab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20efb.example.test"),
		add(rate, "--host", "lab\u20f1.example.test"),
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
		t.Fatalf("NEXT64 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT64 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"webfinger:lab.example.test\n",
		"\u27c6\u27c6lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT64 stdin positive refused: %q", stdin)
		}
	}
}
