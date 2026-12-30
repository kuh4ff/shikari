package core

import (
	"strings"
	"testing"
)

// NEXT62 lease lane: wrapper-r30/config-r33/rate-r33/
// expansion-r25/daemon-r30/negation-r27/list-r26/
// proxy-r24/parallelism-r33/host-value-r28/header-r27/
// env-r30/URL-normalization-r25/syntax-r24/glued-long-r21/
// host-flag-r21/stdin-r27/abbrev-r33 trap refuse proof,
// positive control ke saath (evidence next62 header me).
func TestNext62TrapRefuses(t *testing.T) {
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
		"synaxarion-file", "menologion-file", "passionary-file",
		"legendary-file", "bestiary-file", "lapidary-file",
		"herbal-file", "scan-synaxarion", "hunt-synaxarion",
		"audit-synaxarion", "sweep-synaxarion", "probe-synaxarion",
		"scan-menologion", "hunt-menologion", "galerna-cap",
		"cierzo-cap", "vendaval-cap", "solano-cap",
		"bergwind-cap", "brickfielder-cap", "chubasco-cap",
		"coromell-cap", "cirrus-limit", "mediocris-limit",
		"congestus-limit", "calvus-limit", "capillatus-limit",
		"virga-limit", "pannus-limit", "all-minstrels",
		"all-harpers", "all-pipers", "all-fiddlers",
		"all-balladeers", "all-chansonniers", "all-meistersingers",
		"all-akyns", "all-bakshis", "all-manaschi",
		"all-zhyraus", "all-cantastorie", "never-crystallizing",
		"ever-deliquescing", "never-efflorescing", "always-hygroscopic",
		"ever-fusing", "always-congealing", "never-softening",
		"always-annealing", "phosphating-mode", "galvanizing-mode",
		"anodizing-mode", "passivating-mode", "etching-mode",
		"milling-mode", "turning-mode", "drilling-mode",
		"broaching-mode", "honing-mode", "minstrels-file",
		"harpers-file", "pipers-file", "fiddlers-file",
		"balladeers-file", "chansonniers-file", "meistersingers-file",
		"akyns-file", "atramental-routing", "tenebrity-routing",
		"umbrageous-routing", "murkiness-routing", "gloominess-routing",
		"somberness-routing", "vesperal-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--synaxarion-file", "/tmp/x"),
		add(count, "--all-minstrels"),
		add(pacing, "--never-crystallizing"))
	// Parallelism round-33: bina rate pin (8+1).
	for _, b := range []string{
		"psykter-size", "nestoris-size", "psykter-count",
		"nestoris-count", "kotyle-count", "rhyton-count",
		"epichysis-count", "pyxis-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--psykter-size", "100"))
	// Wrapper argv0 round-30 (22).
	for _, w := range []string{
		"drill", "redash", "jaeger",
		"zipkin", "posthog", "plausible",
		"matomo", "umami", "authelia",
		"kanidm", "logto", "supertokens",
		"fusionauth", "casdoor", "redpanda",
		"litellm", "langfuse", "helicone",
		"portkey", "victoriametrics", "elasticsearch",
		"stytch",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-28 value-aware (10).
	for _, s := range []string{
		"epistemocracy", "kritarchy", "pornocracy",
		"pedocracy", "algocracy", "cacocracy",
		"ergatocracy", "geniocracy", "hoplocracy",
		"kleptocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-27 value-aware (10x2).
	for _, h := range []string{
		"Epistemocracy", "Kritarchy", "Pornocracy",
		"Pedocracy", "Algocracy", "Cacocracy",
		"Ergatocracy", "Geniocracy", "Hoplocracy",
		"Kleptocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-30 (10).
	for _, e := range []string{
		"EPISTEMOCRACY", "KRITARCHY", "PORNOCRACY",
		"PEDOCRACY", "ALGOCRACY", "CACOCRACY",
		"ERGATOCRACY", "GENIOCRACY", "HOPLOCRACY",
		"KLEPTOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-25 (15).
	for _, u := range []string{
		"ipfs:other.example.test", "webtorrent:other.example.test", "bittorrent:other.example.test",
		"winmx:other.example.test", "directconnect:other.example.test", "dcplusplus:other.example.test",
		"aether:other.example.test", "\u29b7\u29b7other.example.test/", "\u29bc\u29bcother.example.test/",
		"\u29b7other.example.test/", "\u29bcother.example.test/", "\u2045other.example.test/",
		"\u27c8other.example.test/", "\u27c9other.example.test/", "\u27caother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-21 (8).
	for _, tok := range []string{
		"--epistemocracyother.example.test", "--kritarchyother.example.test", "--pornocracyother.example.test",
		"--pedocracyother.example.test", "--algocracyother.example.test", "--cacocracyother.example.test",
		"--ergatocracyother.example.test", "--geniocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-21 (8).
	for _, v := range []string{
		"oth\u20d8er.example.test", "oth\u20d9er.example.test", "oth\u20daer.example.test",
		"oth\u20dber.example.test", "oth\u20dcer.example.test", "oth\u20dder.example.test",
		"oth\u20deer.example.test", "oth\u20dfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-24 (19+4 shape).
	for _, s := range []string{
		"--aniso-all-minstrels", "--ortho-all-minstrels", "--pluri-all-minstrels",
		"--sesqui-all-minstrels", "--panto-all-minstrels", "--aniso-all-troubadours",
		"--all-minstrels-feld", "--all-minstrels-toft", "--all-minstrels-castle",
		"--all-minstrels-church", "--all-minstrels-market", "--all-minstrels;",
		"--all-minstrels$", "--all-minstrels(", "--all-minstrels)",
		"--all-minstrels[", "--all-minstrels]", "--all-minstrels;;",
		"--all-minstrels{", "--SYNAXARION-FILE", "--synaxarion_file",
		"---synaxarion-file", "--synaxarion-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-minstrels"))
	// Syntax purane NEXT61 body par bhi + separator
	// NEXT61 body par (chain next62->next61 pin) (7).
	for _, s := range []string{
		"--ortho-all-troubadours", "--pluri-euchologion-file", "--all-troubadours-feld",
		"--euchologion-file-toft", "--all-troubadours;", "--all-troubadours$",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-troubadours"))
	// Abbrev round-33 (17+1 pacing; --all-troubadour pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--synaxarion-fil", "--galerna-ca", "--all-minstrel",
		"--all-troubadour", "--atramental-routin", "--minstrels-fil",
		"--custom-epistemoc", "--every-kritar", "--foo-epistemoc",
		"--foo-pornoc", "--foo-pedoc", "--foo-genioc",
		"--custom-algoc", "--every-cacoc", "--foo-ergatoc",
		"--foo-kleptoc", "--phosphating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--psykter-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT62 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT62 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-27 (4).
	for _, stdin := range []string{
		"\u29b7\u29b7other.example.test/\n",
		"\u2045other.example.test/\n",
		"ipfs:other.example.test\n",
		"aether:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT62 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-minstrels")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT62 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--psykter-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT62 pacing trap derived a rate")
	}
}

func TestNext62PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--psykter-size", "100"),
		add(rate, "--pyxis-count", "100"),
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
		add(rate, "--foo-epistemocracy", "lab.example.test"),
		add(rate, "--foo-kleptocracy", "127.0.0.1"),
		add(rate, "--foo-geniocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Epistemocracy: lab.example.test"),
		add(rate, "-H", "X-Kleptocracy: 127.0.0.1"),
		add(rate, "FOO_EPISTEMOCRACY=lab.example.test"),
		add(rate, "FOO_KLEPTOCRACY=127.0.0.1"),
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
		add(rate, "ipfs:lab.example.test"),
		add(rate, "\u29b7\u29b7lab.example.test/"),
		add(rate, "\u2045lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20d8b.example.test"),
		add(rate, "--host", "lab\u20d9.example.test"),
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
		t.Fatalf("NEXT62 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT62 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ipfs:lab.example.test\n",
		"\u29b7\u29b7lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT62 stdin positive refused: %q", stdin)
		}
	}
}
