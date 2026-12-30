package core

import (
	"strings"
	"testing"
)

// NEXT65 lease lane: wrapper-r33/config-r36/rate-r36/
// expansion-r28/daemon-r33/negation-r30/list-r29/
// proxy-r27/parallelism-r36/host-value-r31/header-r30/
// env-r33/URL-normalization-r28/syntax-r27/glued-long-r24/
// host-flag-r24/stdin-r30/abbrev-r36 trap refuse proof,
// positive control ke saath (evidence next65 header me).
func TestNext65TrapRefuses(t *testing.T) {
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
		"parakletike-file", "irmologion-file", "sticherarion-file",
		"psaltikon-file", "asmatikon-file", "kontakarion-file",
		"heirmologion-file", "scan-parakletike", "hunt-parakletike",
		"audit-parakletike", "sweep-parakletike", "probe-parakletike",
		"scan-irmologion", "hunt-irmologion", "tramontana-cap",
		"willywaw-cap", "ponente-cap", "minuano-cap",
		"squamish-cap", "piteraq-cap", "bochorno-cap",
		"vardarac-cap", "fibratus-limit", "uncinus-limit",
		"lenticularis-limit", "stratiformis-limit", "cumuliformis-limit",
		"nebulosus-limit", "floccus-limit", "all-qawwals",
		"all-fadistas", "all-mornistas", "all-coladeiristas",
		"all-funanistas", "all-batukistas", "all-tabankistas",
		"all-zajalists", "all-muwashshahists", "all-kroncongists",
		"all-gamelanists", "all-balafonists", "never-sherardizing",
		"ever-alodizing", "always-bonderizing", "never-parkerizing",
		"ever-coslettizing", "always-granodizing", "never-phosphatizing",
		"ever-chromizing", "hobbing-mode", "skiving-mode",
		"peening-mode", "coining-mode", "swaging-mode",
		"flanging-mode", "crimping-mode", "hemming-mode",
		"seaming-mode", "beading-mode", "qawwals-file",
		"fadistas-file", "mornistas-file", "coladeiristas-file",
		"funanistas-file", "batukistas-file", "tabankistas-file",
		"zajalists-file", "tenebrosity-routing", "obscureness-routing",
		"umbrosity-routing", "pitchiness-routing", "coaliness-routing",
		"ravenness-routing", "nightfall-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--parakletike-file", "/tmp/x"),
		add(count, "--all-qawwals"),
		add(pacing, "--never-sherardizing"))
	// Parallelism round-36: bina rate pin (8+1).
	for _, b := range []string{
		"kernos-size", "plemochoe-size", "kernos-count",
		"plemochoe-count", "exaleiptron-count", "bombylios-count",
		"kyathos-count", "situla-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--kernos-size", "100"))
	// Wrapper argv0 round-33 (22).
	for _, w := range []string{
		"kinde", "scalekit", "permitio",
		"cerbos", "openfga", "authzed",
		"wristband", "pangea", "stigg",
		"openmeter", "amberflo", "metronome",
		"flexprice", "killbill", "chargebee",
		"recurly", "paddle", "lemonsqueezy",
		"gumroad", "fastspring", "creem",
		"polar",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-31 value-aware (10).
	for _, s := range []string{
		"phallocracy", "paedocracy", "ephebocracy",
		"mesocracy", "doxocracy", "chrysocracy",
		"ethnocracy", "xenocracy", "pantocracy",
		"bibliocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-30 value-aware (10x2).
	for _, h := range []string{
		"Phallocracy", "Paedocracy", "Ephebocracy",
		"Mesocracy", "Doxocracy", "Chrysocracy",
		"Ethnocracy", "Xenocracy", "Pantocracy",
		"Bibliocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-33 (10).
	for _, e := range []string{
		"PHALLOCRACY", "PAEDOCRACY", "EPHEBOCRACY",
		"MESOCRACY", "DOXOCRACY", "CHRYSOCRACY",
		"ETHNOCRACY", "XENOCRACY", "PANTOCRACY",
		"BIBLIOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-28 (15).
	for _, u := range []string{
		"fediverse:other.example.test", "bluesky:other.example.test", "funkwhale:other.example.test",
		"bookwyrm:other.example.test", "writefreely:other.example.test", "mobilizon:other.example.test",
		"misskey:other.example.test", "\u27d7\u27d7other.example.test/", "\u27d8\u27d8other.example.test/",
		"\u27d7other.example.test/", "\u27d8other.example.test/", "\u27d9other.example.test/",
		"\u27daother.example.test/", "\u27dbother.example.test/", "\u27dcother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-24 (8).
	for _, tok := range []string{
		"--phallocracyother.example.test", "--paedocracyother.example.test", "--ephebocracyother.example.test",
		"--mesocracyother.example.test", "--doxocracyother.example.test", "--chrysocracyother.example.test",
		"--ethnocracyother.example.test", "--xenocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-24 (8).
	for _, v := range []string{
		"oth\u20f8er.example.test", "oth\u20f9er.example.test", "oth\u20faer.example.test",
		"oth\u20fber.example.test", "oth\u20fcer.example.test", "oth\u20fder.example.test",
		"oth\u20feer.example.test", "oth\u20ffer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-27 (20+4 shape).
	for _, s := range []string{
		"--longi-all-qawwals", "--angusti-all-qawwals", "--rotundi-all-qawwals",
		"--celeri-all-qawwals", "--profundi-all-qawwals", "--longi-all-kobzars",
		"--all-qawwals-ingham", "--all-qawwals-cliffe", "--all-qawwals-holme",
		"--all-qawwals-scarth", "--all-qawwals-haugh", "--all-qawwals$",
		"--all-qawwals^", "--all-qawwals_", "--all-qawwals|",
		"--all-qawwals<", "--all-qawwals>", "--all-qawwals[",
		"--all-qawwals$$", "--all-qawwals^^", "--PARAKLETIKE-FILE", "--parakletike_file",
		"---parakletike-file", "--parakletike-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-qawwals"))
	// Syntax purane NEXT64 body par bhi + separator
	// NEXT64 body par (chain next65->next64 pin) (7).
	for _, s := range []string{
		"--angusti-all-kobzars", "--rotundi-spicilegium-file", "--all-kobzars-ingham",
		"--spicilegium-file-cliffe", "--all-kobzars$", "--all-kobzars^",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kobzars"))
	// Abbrev round-36 (17+1 pacing; --all-kobzar pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--parakletike-fil", "--tramontana-ca", "--all-qawwal",
		"--all-kobzar", "--tenebrosity-routin", "--qawwals-fil",
		"--custom-phallocr", "--every-paedocr", "--foo-phallocr",
		"--foo-xenocr", "--foo-pantocr", "--foo-bibliocr",
		"--custom-ethnocr", "--every-mesocr", "--foo-ephebocr",
		"--foo-doxocr", "--hobbing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--kernos-siz", "100"))
	if len(refuse) != 229 {
		t.Fatalf("NEXT65 refuse shape count %d, want 229",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT65 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-30 (4).
	for _, stdin := range []string{
		"\u27d7\u27d7other.example.test/\n",
		"\u27d9other.example.test/\n",
		"fediverse:other.example.test\n",
		"misskey:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT65 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-qawwals")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT65 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--kernos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT65 pacing trap derived a rate")
	}
}

func TestNext65PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--kernos-size", "100"),
		add(rate, "--situla-count", "100"),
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
		add(rate, "--foo-phallocracy", "lab.example.test"),
		add(rate, "--foo-bibliocracy", "127.0.0.1"),
		add(rate, "--foo-xenocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Phallocracy: lab.example.test"),
		add(rate, "-H", "X-Bibliocracy: 127.0.0.1"),
		add(rate, "FOO_PHALLOCRACY=lab.example.test"),
		add(rate, "FOO_BIBLIOCRACY=127.0.0.1"),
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
		add(rate, "fediverse:lab.example.test"),
		add(rate, "\u27d7\u27d7lab.example.test/"),
		add(rate, "\u27d9lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20f8b.example.test"),
		add(rate, "--host", "lab\u20f9.example.test"),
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
		t.Fatalf("NEXT65 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT65 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"fediverse:lab.example.test\n",
		"\u27d7\u27d7lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT65 stdin positive refused: %q", stdin)
		}
	}
}
