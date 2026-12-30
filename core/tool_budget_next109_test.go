package core

import (
	"strings"
	"testing"
)

// NEXT109 lease lane: wrapper-r77/config-r80/rate-r80/
// expansion-r72/daemon-r77/negation-r74/list-r73/
// proxy-r71/parallelism-r80/host-value-r75/header-r74/
// env-r77/URL-normalization-r72/syntax-r71/glued-long-r68/
// host-flag-r68/stdin-r74/abbrev-r80 trap refuse proof,
// positive control ke saath (evidence next109 header me).
func TestNext109TrapRefuses(t *testing.T) {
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
		"hrottiarchaeotarium-file", "ilmatararchaeotarium-file", "tellervoarchaeotarium-file",
		"mielikkiarchaeotarium-file", "tuonetararchaeotarium-file", "vainamoinenarchaeotarium-file",
		"ilmarinenarchaeotarium-file", "scan-hrottiarchaeotarium", "hunt-hrottiarchaeotarium",
		"audit-hrottiarchaeotarium", "sweep-hrottiarchaeotarium", "probe-hrottiarchaeotarium",
		"scan-ilmatararchaeotarium", "hunt-ilmatararchaeotarium", "drakestrait-cap",
		"laptevstrait-cap", "vilkitskystrait-cap", "matotchkinstrait-cap",
		"yugorskistrait-cap", "shokalskystrait-cap", "gedenstromstrait-cap",
		"evgenovstrait-cap", "stormchannel-limit", "combinedchannel-limit",
		"intakechannel-limit", "millracechannel-limit", "conduitchannel-limit",
		"leatchannel-limit", "weirchannel-limit", "all-timbalists",
		"all-repiniqueists", "all-tamborimists", "all-cowbellists",
		"all-woodblockists", "all-templeblockists", "all-vibraslapists",
		"all-flexatoneists", "all-ratchetists", "all-slapstickists",
		"all-ganzalists", "all-xequerelists", "never-beatingup",
		"ever-lettingoff", "never-takingup", "ever-doffing",
		"never-piecing", "ever-splicing", "never-knotting",
		"ever-winding", "chikankariprinting-mode", "zardoziprinting-mode",
		"gotapattiprinting-mode", "mirrorworkprinting-mode", "sequinprinting-mode",
		"beadworkprinting-mode", "threadworkprinting-mode", "suzaniprinting-mode",
		"tambourprinting-mode", "crewelprinting-mode", "timbalists-file",
		"repiniqueists-file", "tamborimists-file", "cowbellists-file",
		"woodblockists-file", "templeblockists-file", "vibraslapists-file",
		"flexatoneists-file", "pampaslandlessness-routing", "veldlandlessness-routing",
		"croftlandlessness-routing", "commonlandlessness-routing", "glebelandlessness-routing",
		"demesnelandlessness-routing", "manorlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--hrottiarchaeotarium-file", "/tmp/x"),
		add(count, "--all-timbalists"),
		add(pacing, "--never-beatingup"))
	// Parallelism round-80: bina rate pin (8+1).
	for _, b := range []string{
		"falsmeasure-size", "habbameasure-size", "falsmeasure-count",
		"habbameasure-count", "qiratmeasure-count", "octadrachmmeasure-count",
		"dekadrachmmeasure-count", "electrummeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--falsmeasure-size", "100"))
	// Wrapper argv0 round-77 (22).
	for _, w := range []string{
		"podharborapp", "podmarinaapp", "podquayapp",
		"poddockapp", "podwharfapp", "podpierapp",
		"podjettyapp", "podbuoyapp", "podlanternapp",
		"podsignalapp", "podwatchapp", "podlookoutapp",
		"podvistaapp", "podhorizonapp", "podsunriseapp",
		"podsunsetapp", "podtwilightapp", "poddawnapp",
		"podduskapp", "podmidnightapp", "podsolsticeapp",
		"podequinoxapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-75 value-aware (10).
	for _, s := range []string{
		"chamaeleonidocracy", "gerrhosauridocracy", "xantusiidocracy",
		"phrynosomatidocracy", "liolaemidocracy", "tropiduridocracy",
		"polychrotidocracy", "leiocephalidocracy", "opluridocracy",
		"corytophanidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-74 value-aware (10x2).
	for _, h := range []string{
		"Chamaeleonidocracy", "Gerrhosauridocracy", "Xantusiidocracy",
		"Phrynosomatidocracy", "Liolaemidocracy", "Tropiduridocracy",
		"Polychrotidocracy", "Leiocephalidocracy", "Opluridocracy",
		"Corytophanidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-77 (10).
	for _, e := range []string{
		"CHAMAELEONIDOCRACY", "GERRHOSAURIDOCRACY", "XANTUSIIDOCRACY",
		"PHRYNOSOMATIDOCRACY", "LIOLAEMIDOCRACY", "TROPIDURIDOCRACY",
		"POLYCHROTIDOCRACY", "LEIOCEPHALIDOCRACY", "OPLURIDOCRACY",
		"CORYTOPHANIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-72 (15).
	for _, u := range []string{
		"factorialapp:other.example.test", "sesameapp:other.example.test", "kenjoapp:other.example.test",
		"kiwihrapp:other.example.test", "jibbleapp:other.example.test", "clockifyapp:other.example.test",
		"togglapp:other.example.test", "\u223B\u223Bother.example.test/", "\u294a\u294aother.example.test/",
		"\u223Bother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-68 (8).
	for _, tok := range []string{
		"--chamaeleonidocracyother.example.test", "--gerrhosauridocracyother.example.test", "--xantusiidocracyother.example.test",
		"--phrynosomatidocracyother.example.test", "--liolaemidocracyother.example.test", "--tropiduridocracyother.example.test",
		"--polychrotidocracyother.example.test", "--leiocephalidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-68 (8).
	for _, v := range []string{
		"oth\u05faer.example.test", "oth\u05fber.example.test", "oth\u05fcer.example.test",
		"oth\u05fder.example.test", "oth\u05feer.example.test", "oth\u05ffer.example.test",
		"oth\u0600er.example.test", "oth\u0601er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-71 (23+4 shape).
	for _, s := range []string{
		"--callidissime-all-timbalists", "--tutissime-all-timbalists", "--agillime-all-timbalists",
		"--docillime-all-timbalists", "--fragillime-all-timbalists", "--callidissime-all-rebanaists",
		"--all-timbalists-rothesaytown", "--all-timbalists-millporttown", "--all-timbalists-brodicktown",
		"--all-timbalists-arrantown", "--all-timbalists-campbeltown", "--all-timbalists\u2200",
		"--all-timbalists\u2201", "--all-timbalists\u2202", "--all-timbalists\u2203",
		"--all-timbalists\u2204", "--all-timbalists\u2205", "--all-timbalists\u2206",
		"--all-timbalists\u2200\u2200", "--all-timbalists\u2205\u2205", "--all-rebanaists-rothesaytown", "--all-rebanaists\u2200", "--all-rebanaists\u2205",
		"--HROTTIARCHAEOTARIUM-FILE", "--hrottiarchaeotarium_file",
		"---hrottiarchaeotarium-file", "--hrottiarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-timbalists"))
	// Syntax purane NEXT108 body par bhi + separator
	// NEXT108 body par (chain next109->next108 pin) (7).
	for _, s := range []string{
		"--tutissime-all-rebanaists", "--agillime-skadiarchaeotarium-file", "--all-rebanaists-arrantown",
		"--skadiarchaeotarium-file-campbeltown", "--all-rebanaists\u2201", "--all-rebanaists\u2202",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-rebanaists"))
	// Abbrev round-80 (17+1 pacing; --all-rebanaist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--hrottiarchaeotarium-fil", "--drakestrait-ca", "--all-timbalist",
		"--all-rebanaist", "--pampaslandlessness-routin", "--timbalists-fil",
		"--custom-chamaeleonidocr", "--every-gerrhosauridocr", "--foo-chamaeleonidocr",
		"--foo-xantusiidocr", "--foo-corytophanidocr", "--foo-phrynosomatidocr",
		"--custom-liolaemidocr", "--every-tropiduridocr", "--foo-polychrotidocr",
		"--foo-leiocephalidocr", "--chikankariprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--falsmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT109 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT109 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-74 (4).
	for _, stdin := range []string{
		"\u223B\u223Bother.example.test/\n",
		"\u294bother.example.test/\n",
		"factorialapp:other.example.test\n",
		"togglapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT109 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-timbalists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT109 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--falsmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT109 pacing trap derived a rate")
	}
}

func TestNext109PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--falsmeasure-size", "100"),
		add(rate, "--electrummeasure-count", "100"),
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
		add(rate, "--foo-chamaeleonidocracy", "lab.example.test"),
		add(rate, "--foo-corytophanidocracy", "127.0.0.1"),
		add(rate, "--foo-leiocephalidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Chamaeleonidocracy: lab.example.test"),
		add(rate, "-H", "X-Corytophanidocracy: 127.0.0.1"),
		add(rate, "FOO_CHAMAELEONIDOCRACY=lab.example.test"),
		add(rate, "FOO_CORYTOPHANIDOCRACY=127.0.0.1"),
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
		add(rate, "factorialapp:lab.example.test"),
		add(rate, "\u223B\u223Blab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05fab.example.test"),
		add(rate, "--host", "lab\u05fb.example.test"),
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
		t.Fatalf("NEXT109 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT109 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"factorialapp:lab.example.test\n",
		"\u223B\u223Blab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT109 stdin positive refused: %q", stdin)
		}
	}
}
