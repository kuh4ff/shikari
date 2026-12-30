package core

import (
	"strings"
	"testing"
)

// NEXT106 lease lane: wrapper-r74/config-r77/rate-r77/
// expansion-r69/daemon-r74/negation-r71/list-r70/
// proxy-r68/parallelism-r77/host-value-r72/header-r71/
// env-r74/URL-normalization-r69/syntax-r68/glued-long-r65/
// host-flag-r65/stdin-r71/abbrev-r77 trap refuse proof,
// positive control ke saath (evidence next106 header me).
func TestNext106TrapRefuses(t *testing.T) {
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
		"hodrarchaeotarium-file", "urdarchaeotarium-file", "verdandiarchaeotarium-file",
		"skuldarchaeotarium-file", "dvalinarchaeotarium-file", "durinarchaeotarium-file",
		"brunhildarchaeotarium-file", "scan-hodrarchaeotarium", "hunt-hodrarchaeotarium",
		"audit-hodrarchaeotarium", "sweep-hodrarchaeotarium", "probe-hodrarchaeotarium",
		"scan-urdarchaeotarium", "hunt-urdarchaeotarium", "hellgatestrait-cap",
		"roeswelcomestrait-cap", "naresstrait-cap", "kennedystrait-cap",
		"robsonstrait-cap", "smithstrait-cap", "tsushimastrait-cap",
		"gasparstrait-cap", "mirechannel-limit", "headwaterchannel-limit",
		"backwaterchannel-limit", "creekchannel-limit", "ditchchannel-limit",
		"wetlandchannel-limit", "interceptchannel-limit", "all-bongoists",
		"all-cajonists", "all-tablaists", "all-tanpuraists",
		"all-kholists", "all-ektarists", "all-jalatarangists",
		"all-vinaists", "all-bandolists", "all-requintoists",
		"all-guitarroneists", "all-lyreists", "never-tiedyeing",
		"never-mordanting", "never-dipdyeing", "never-combing",
		"never-weaving", "never-wefting", "ever-plying",
		"never-drafting", "thangkaprinting-mode", "paithaniprinting-mode",
		"resistprinting-mode", "mordantprinting-mode", "vatprinting-mode",
		"sulfurprinting-mode", "disperseprinting-mode", "embossprinting-mode",
		"pattachitraprinting-mode", "aipanprinting-mode", "bongoists-file",
		"cajonists-file", "tablaists-file", "tanpuraists-file",
		"kholists-file", "ektarists-file", "jalatarangists-file",
		"vinaists-file", "forestlandlessness-routing", "dunelandlessness-routing",
		"glacierlandlessness-routing", "plateaulandlessness-routing", "valleylandlessness-routing",
		"ridgelandlessness-routing", "boglandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--hodrarchaeotarium-file", "/tmp/x"),
		add(count, "--all-bongoists"),
		add(pacing, "--never-tiedyeing"))
	// Parallelism round-77: bina rate pin (8+1).
	for _, b := range []string{
		"livremeasure-size", "deniermeasure-size", "livremeasure-count",
		"deniermeasure-count", "soumeasure-count", "liardmeasure-count",
		"farthingmeasure-count", "groatmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--livremeasure-size", "100"))
	// Wrapper argv0 round-74 (22).
	for _, w := range []string{
		"libsynapp", "megaphoneapp", "omnyapp",
		"art19app", "acastapp", "audioboomapp",
		"podtracapp", "blubrryapp", "podigeeapp",
		"podnewsapp", "podpageapp", "podkiteapp",
		"podmetricsapp", "chartableapp", "podstatusapp",
		"podscanapp", "podchaserapp", "goodpodsapp",
		"datpiffapp", "livemixtapesapp", "spinrillaapp",
		"siriusxmapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-72 value-aware (10).
	for _, s := range []string{
		"fringillidocracy", "emberizidocracy", "cardinalidocracy",
		"thraupidocracy", "icteridocracy", "parulidocracy",
		"vireonidocracy", "laniidocracy", "sturnidocracy",
		"mimidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-71 value-aware (10x2).
	for _, h := range []string{
		"Fringillidocracy", "Emberizidocracy", "Cardinalidocracy",
		"Thraupidocracy", "Icteridocracy", "Parulidocracy",
		"Vireonidocracy", "Laniidocracy", "Sturnidocracy",
		"Mimidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-74 (10).
	for _, e := range []string{
		"FRINGILLIDOCRACY", "EMBERIZIDOCRACY", "CARDINALIDOCRACY",
		"THRAUPIDOCRACY", "ICTERIDOCRACY", "PARULIDOCRACY",
		"VIREONIDOCRACY", "LANIIDOCRACY", "STURNIDOCRACY",
		"MIMIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-69 (15).
	for _, u := range []string{
		"leverapp:other.example.test", "greenhouseapp:other.example.test", "workableapp:other.example.test",
		"ashbyapp:other.example.test", "smartrecruitersapp:other.example.test", "taleoapp:other.example.test",
		"icimsapp:other.example.test", "\u2229\u2229other.example.test/", "\u294a\u294aother.example.test/",
		"\u2229other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-65 (8).
	for _, tok := range []string{
		"--fringillidocracyother.example.test", "--emberizidocracyother.example.test", "--cardinalidocracyother.example.test",
		"--thraupidocracyother.example.test", "--icteridocracyother.example.test", "--parulidocracyother.example.test",
		"--vireonidocracyother.example.test", "--laniidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-65 (8).
	for _, v := range []string{
		"oth\u05e2er.example.test", "oth\u05e3er.example.test", "oth\u05e4er.example.test",
		"oth\u05e5er.example.test", "oth\u05e6er.example.test", "oth\u05e7er.example.test",
		"oth\u05e8er.example.test", "oth\u05e9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-68 (23+4 shape).
	for _, s := range []string{
		"--antiquissime-all-bongoists", "--paucissime-all-bongoists", "--plurissime-all-bongoists",
		"--divinissime-all-bongoists", "--rotundissime-all-bongoists", "--antiquissime-all-ektantriists",
		"--all-bongoists-dunblanetown", "--all-bongoists-dounetown", "--all-bongoists-killintown",
		"--all-bongoists-tyndrumtown", "--all-bongoists-crianlarichtown", "--all-bongoists\u21eb",
		"--all-bongoists\u21ec", "--all-bongoists\u21ed", "--all-bongoists\u21ee",
		"--all-bongoists\u21ef", "--all-bongoists\u21f0", "--all-bongoists\u21f1",
		"--all-bongoists\u21eb\u21eb", "--all-bongoists\u21f0\u21f0", "--all-ektantriists-dunblanetown", "--all-ektantriists\u21eb", "--all-ektantriists\u21f0",
		"--HODRARCHAEOTARIUM-FILE", "--hodrarchaeotarium_file",
		"---hodrarchaeotarium-file", "--hodrarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-bongoists"))
	// Syntax purane NEXT105 body par bhi + separator
	// NEXT105 body par (chain next106->next105 pin) (7).
	for _, s := range []string{
		"--paucissime-all-ektantriists", "--plurissime-nottarchaeotarium-file", "--all-ektantriists-tyndrumtown",
		"--nottarchaeotarium-file-crianlarichtown", "--all-ektantriists\u21ec", "--all-ektantriists\u21ed",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-ektantriists"))
	// Abbrev round-77 (17+1 pacing; --all-ektantriist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--hodrarchaeotarium-fil", "--hellgatestrait-ca", "--all-bongoist",
		"--all-ektantriist", "--forestlandlessness-routin", "--bongoists-fil",
		"--custom-fringillidocr", "--every-emberizidocr", "--foo-fringillidocr",
		"--foo-cardinalidocr", "--foo-mimidocr", "--foo-thraupidocr",
		"--custom-icteridocr", "--every-parulidocr", "--foo-vireonidocr",
		"--foo-laniidocr", "--thangkaprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--livremeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT106 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT106 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-71 (4).
	for _, stdin := range []string{
		"\u2229\u2229other.example.test/\n",
		"\u294bother.example.test/\n",
		"leverapp:other.example.test\n",
		"icimsapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT106 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-bongoists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT106 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--livremeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT106 pacing trap derived a rate")
	}
}

func TestNext106PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--livremeasure-size", "100"),
		add(rate, "--groatmeasure-count", "100"),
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
		add(rate, "--foo-fringillidocracy", "lab.example.test"),
		add(rate, "--foo-mimidocracy", "127.0.0.1"),
		add(rate, "--foo-laniidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Fringillidocracy: lab.example.test"),
		add(rate, "-H", "X-Mimidocracy: 127.0.0.1"),
		add(rate, "FOO_FRINGILLIDOCRACY=lab.example.test"),
		add(rate, "FOO_MIMIDOCRACY=127.0.0.1"),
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
		add(rate, "leverapp:lab.example.test"),
		add(rate, "\u2229\u2229lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05e2b.example.test"),
		add(rate, "--host", "lab\u05e3.example.test"),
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
		t.Fatalf("NEXT106 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT106 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"leverapp:lab.example.test\n",
		"\u2229\u2229lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT106 stdin positive refused: %q", stdin)
		}
	}
}
