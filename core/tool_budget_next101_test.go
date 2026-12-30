package core

import (
	"strings"
	"testing"
)

// NEXT101 lease lane: wrapper-r69/config-r72/rate-r72/
// expansion-r64/daemon-r69/negation-r66/list-r65/
// proxy-r63/parallelism-r72/host-value-r67/header-r66/
// env-r69/URL-normalization-r64/syntax-r63/glued-long-r60/
// host-flag-r60/stdin-r66/abbrev-r72 trap refuse proof,
// positive control ke saath (evidence next101 header me).
func TestNext101TrapRefuses(t *testing.T) {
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
		"lokiarchaeotarium-file", "heimdallarchaeotarium-file", "odinarchaeotarium-file",
		"thorarchaeotarium-file", "baldrarchaeotarium-file", "tyrarchaeotarium-file",
		"bragiarchaeotarium-file", "scan-lokiarchaeotarium", "hunt-lokiarchaeotarium",
		"audit-lokiarchaeotarium", "sweep-lokiarchaeotarium", "probe-lokiarchaeotarium",
		"scan-heimdallarchaeotarium", "hunt-heimdallarchaeotarium", "somovsea-cap",
		"cosmonautssea-cap", "tartarystrait-cap", "mindorostrait-cap",
		"balabacstrait-cap", "kinghaakonsea-cap", "riiserlarsensea-cap",
		"dumontdurvillesea-cap", "seepchannel-limit", "stormflowchannel-limit",
		"glacierchannel-limit", "meltwaterchannel-limit", "underflowchannel-limit",
		"throughflowchannel-limit", "returnflowchannel-limit", "all-dipleists",
		"all-shviists", "all-salamuriists", "all-larchemiists",
		"all-kawalaists", "all-taborists", "all-trembitaists",
		"all-vuvuzelaists", "all-pututuists", "all-erkeists",
		"all-pungiists", "all-beenists", "ever-fingerweaving",
		"never-frameweaving", "ever-pinweaving", "never-inkleweaving",
		"ever-bandweaving", "never-backstrapweaving", "ever-lacemaking",
		"never-fulling", "mimeoprinting-mode", "hectoprinting-mode",
		"rubberplateprinting-mode", "tampoprinting-mode", "uvprinting-mode",
		"dtgprinting-mode", "dtfprinting-mode", "duplicatorprinting-mode",
		"electrographyprinting-mode", "thermoprinting-mode", "dipleists-file",
		"shviists-file", "salamuriists-file", "larchemiists-file",
		"kawalaists-file", "taborists-file", "trembitaists-file",
		"vuvuzelaists-file", "gorgelessness-routing", "plateaulessness-routing",
		"ravinelessness-routing", "escarpmentlessness-routing", "cuestalessness-routing",
		"hogbacklessness-routing", "monadnocklessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--lokiarchaeotarium-file", "/tmp/x"),
		add(count, "--all-dipleists"),
		add(pacing, "--ever-fingerweaving"))
	// Parallelism round-72: bina rate pin (8+1).
	for _, b := range []string{
		"balboameasure-size", "guaranimeasure-size", "balboameasure-count",
		"guaranimeasure-count", "colonmeasure-count", "bolivianomeasure-count",
		"cruzeiromeasure-count", "korunmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--balboameasure-size", "100"))
	// Wrapper argv0 round-69 (22).
	for _, w := range []string{
		"webtoonapp", "tappytoonapp", "mantaapp",
		"pocketfmapp", "kukuapp", "storymaxapp",
		"novelfullapp", "webnovelapp", "goodnovelapp",
		"novelahapp", "anybooksapp", "inkittapp",
		"royalroadapp", "scribblehubapp", "novelupdatesapp",
		"mangaplusapp", "shonenjumpapp", "vizapp",
		"crunchyrollapp", "funimationapp", "hidiveapp",
		"retrocrushapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-67 value-aware (10).
	for _, s := range []string{
		"falconidocracy", "psittacidocracy", "trochilidocracy",
		"caprimulgidocracy", "picidocracy", "ramphastidocracy",
		"bucerotidocracy", "alcedinidocracy", "meropidocracy",
		"coraciidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-66 value-aware (10x2).
	for _, h := range []string{
		"Falconidocracy", "Psittacidocracy", "Trochilidocracy",
		"Caprimulgidocracy", "Picidocracy", "Ramphastidocracy",
		"Bucerotidocracy", "Alcedinidocracy", "Meropidocracy",
		"Coraciidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-69 (10).
	for _, e := range []string{
		"FALCONIDOCRACY", "PSITTACIDOCRACY", "TROCHILIDOCRACY",
		"CAPRIMULGIDOCRACY", "PICIDOCRACY", "RAMPHASTIDOCRACY",
		"BUCEROTIDOCRACY", "ALCEDINIDOCRACY", "MEROPIDOCRACY",
		"CORACIIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-64 (15).
	for _, u := range []string{
		"desklessapp:other.example.test", "humuapp:other.example.test", "limeadeapp:other.example.test",
		"workhumanapp:other.example.test", "achieversapp:other.example.test", "bonuslyapp:other.example.test",
		"kudosapp:other.example.test", "\u29b9\u29b9other.example.test/", "\u294a\u294aother.example.test/",
		"\u29b9other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-60 (8).
	for _, tok := range []string{
		"--falconidocracyother.example.test", "--psittacidocracyother.example.test", "--trochilidocracyother.example.test",
		"--caprimulgidocracyother.example.test", "--picidocracyother.example.test", "--ramphastidocracyother.example.test",
		"--bucerotidocracyother.example.test", "--alcedinidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-60 (8).
	for _, v := range []string{
		"oth\u05baer.example.test", "oth\u05bber.example.test", "oth\u05bcer.example.test",
		"oth\u05bder.example.test", "oth\u05beer.example.test", "oth\u05bfer.example.test",
		"oth\u05c0er.example.test", "oth\u05c1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-63 (23+4 shape).
	for _, s := range []string{
		"--amicissime-all-dipleists", "--familiarissime-all-dipleists", "--liberalissime-all-dipleists",
		"--magnificentissime-all-dipleists", "--nobilissime-all-dipleists", "--amicissime-all-krumhornists",
		"--all-dipleists-newportontaytontown", "--all-dipleists-wormittown", "--all-dipleists-gauldtown",
		"--all-dipleists-balmerinotown", "--all-dipleists-broughtyferrytown", "--all-dipleists\u21c8",
		"--all-dipleists\u21c9", "--all-dipleists\u21ca", "--all-dipleists\u21cb",
		"--all-dipleists\u21cc", "--all-dipleists\u21cd", "--all-dipleists\u21ce",
		"--all-dipleists\u21c8\u21c8", "--all-dipleists\u21cd\u21cd", "--all-krumhornists-newportontaytontown", "--all-krumhornists\u21c8", "--all-krumhornists\u21cd",
		"--LOKIARCHAEOTARIUM-FILE", "--lokiarchaeotarium_file",
		"---lokiarchaeotarium-file", "--lokiarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dipleists"))
	// Syntax purane NEXT100 body par bhi + separator
	// NEXT100 body par (chain next101->next100 pin) (7).
	for _, s := range []string{
		"--familiarissime-all-krumhornists", "--liberalissime-methanobacterietarium-file", "--all-krumhornists-balmerinotown",
		"--methanobacterietarium-file-broughtyferrytown", "--all-krumhornists\u21c9", "--all-krumhornists\u21ca",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-krumhornists"))
	// Abbrev round-72 (17+1 pacing; --all-krumhornist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--lokiarchaeotarium-fil", "--somovsea-ca", "--all-dipleist",
		"--all-krumhornist", "--gorgelessness-routin", "--dipleists-fil",
		"--custom-falconidocr", "--every-psittacidocr", "--foo-falconidocr",
		"--foo-trochilidocr", "--foo-coraciidocr", "--foo-caprimulgidocr",
		"--custom-picidocr", "--every-ramphastidocr", "--foo-bucerotidocr",
		"--foo-alcedinidocr", "--mimeoprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--balboameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT101 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT101 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-66 (4).
	for _, stdin := range []string{
		"\u29b9\u29b9other.example.test/\n",
		"\u294bother.example.test/\n",
		"desklessapp:other.example.test\n",
		"kudosapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT101 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-dipleists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT101 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--balboameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT101 pacing trap derived a rate")
	}
}

func TestNext101PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--balboameasure-size", "100"),
		add(rate, "--korunmeasure-count", "100"),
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
		add(rate, "--foo-falconidocracy", "lab.example.test"),
		add(rate, "--foo-coraciidocracy", "127.0.0.1"),
		add(rate, "--foo-alcedinidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Falconidocracy: lab.example.test"),
		add(rate, "-H", "X-Coraciidocracy: 127.0.0.1"),
		add(rate, "FOO_FALCONIDOCRACY=lab.example.test"),
		add(rate, "FOO_CORACIIDOCRACY=127.0.0.1"),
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
		add(rate, "desklessapp:lab.example.test"),
		add(rate, "\u29b9\u29b9lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05bab.example.test"),
		add(rate, "--host", "lab\u05bb.example.test"),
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
		t.Fatalf("NEXT101 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT101 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"desklessapp:lab.example.test\n",
		"\u29b9\u29b9lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT101 stdin positive refused: %q", stdin)
		}
	}
}
