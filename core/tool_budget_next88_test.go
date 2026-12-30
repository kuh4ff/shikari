package core

import (
	"strings"
	"testing"
)

// NEXT88 lease lane: wrapper-r56/config-r59/rate-r59/
// expansion-r51/daemon-r56/negation-r53/list-r52/
// proxy-r50/parallelism-r59/host-value-r54/header-r53/
// env-r56/URL-normalization-r51/syntax-r50/glued-long-r47/
// host-flag-r47/stdin-r53/abbrev-r59 trap refuse proof,
// positive control ke saath (evidence next88 header me).
func TestNext88TrapRefuses(t *testing.T) {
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
		"amoebarium-file", "parameciumarium-file", "euglenarium-file",
		"volvoxarium-file", "daphniaarium-file", "copepodarium-file",
		"ostracodarium-file", "scan-amoebarium", "hunt-amoebarium",
		"audit-amoebarium", "sweep-amoebarium", "probe-amoebarium",
		"scan-parameciumarium", "hunt-parameciumarium", "kinggulf-cap",
		"queengulf-cap", "princegulf-cap", "princessgulf-cap",
		"emperorgulf-cap", "dukegulf-cap", "marquisgulf-cap",
		"lordgulf-cap", "bargechannel-limit", "tugchannel-limit",
		"lockchannel-limit", "sluicechannel-limit", "spillwaychannel-limit",
		"floodchannel-limit", "bypasschannel-limit", "all-celempungists",
		"all-siterists", "all-ponglangists", "all-wotists",
		"all-calungists", "all-degungists", "all-tarawangsaists",
		"all-kacapiists", "all-serulingists", "all-gambusists",
		"all-nayists", "all-balabanists", "ever-keyseating",
		"never-splinecutting", "ever-gearcutting", "never-gearshaping",
		"ever-geargrinding", "never-screwcutting", "ever-diecasting",
		"never-sandcasting", "foulbiteetching-mode", "marblingprinting-mode",
		"offsetprinting-mode", "rotogravureprinting-mode", "lithoprinting-mode",
		"rubberstampprinting-mode", "chinecolleprinting-mode", "monotypeprinting-mode",
		"planographicprinting-mode", "serigraphprinting-mode", "celempungists-file",
		"siterists-file", "ponglangists-file", "wotists-file",
		"calungists-file", "degungists-file", "tarawangsaists-file",
		"kacapiists-file", "sandlessness-routing", "dustlessness-routing",
		"ashlessness-routing", "pathlessness-routing", "roadlessness-routing",
		"bridgelessness-routing", "gatelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--amoebarium-file", "/tmp/x"),
		add(count, "--all-celempungists"),
		add(pacing, "--ever-keyseating"))
	// Parallelism round-59: bina rate pin (8+1).
	for _, b := range []string{
		"aspronmeasure-size", "stavratonmeasure-size", "aspronmeasure-count",
		"stavratonmeasure-count", "zecchinomeasure-count", "florinmeasure-count",
		"guildermeasure-count", "thalermeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--aspronmeasure-size", "100"))
	// Wrapper argv0 round-56 (22).
	for _, w := range []string{
		"clarotyapp", "nozominetworksapp", "dragosapp",
		"armisapp", "axoniusapp", "runzeroapp",
		"forescoutapp", "trellixapp", "watchguardapp",
		"sonicwallapp", "fortraapp", "opentextapp",
		"taniumapp", "ivantiapp", "jamfapp",
		"kandjiapp", "mosyleapp", "addigyapp",
		"ninjaoneapp", "dattoapp", "kaseyaapp",
		"connectwiseapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-54 value-aware (10).
	for _, s := range []string{
		"herpestidocracy", "mephitidocracy", "ailuridocracy",
		"cebidocracy", "hominidocracy", "lemuridocracy",
		"lorisidocracy", "tarsiidocracy", "callitrichidocracy",
		"aotidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-53 value-aware (10x2).
	for _, h := range []string{
		"Herpestidocracy", "Mephitidocracy", "Ailuridocracy",
		"Cebidocracy", "Hominidocracy", "Lemuridocracy",
		"Lorisidocracy", "Tarsiidocracy", "Callitrichidocracy",
		"Aotidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-56 (10).
	for _, e := range []string{
		"HERPESTIDOCRACY", "MEPHITIDOCRACY", "AILURIDOCRACY",
		"CEBIDOCRACY", "HOMINIDOCRACY", "LEMURIDOCRACY",
		"LORISIDOCRACY", "TARSIIDOCRACY", "CALLITRICHIDOCRACY",
		"AOTIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-51 (15).
	for _, u := range []string{
		"teamschatapp:other.example.test", "webexchatapp:other.example.test", "gotomeetingchatapp:other.example.test",
		"ringcentralchatapp:other.example.test", "dialpadchatapp:other.example.test", "jabberchatapp:other.example.test",
		"xmppchatapp:other.example.test", "\u2961\u2961other.example.test/", "\u294a\u294aother.example.test/",
		"\u2961other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-47 (8).
	for _, tok := range []string{
		"--herpestidocracyother.example.test", "--mephitidocracyother.example.test", "--ailuridocracyother.example.test",
		"--cebidocracyother.example.test", "--hominidocracyother.example.test", "--lemuridocracyother.example.test",
		"--lorisidocracyother.example.test", "--tarsiidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-47 (8).
	for _, v := range []string{
		"oth\u0330er.example.test", "oth\u0331er.example.test", "oth\u0332er.example.test",
		"oth\u0333er.example.test", "oth\u0334er.example.test", "oth\u0335er.example.test",
		"oth\u0336er.example.test", "oth\u0337er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-50 (23+4 shape).
	for _, s := range []string{
		"--mollissime-all-celempungists", "--leviorissime-all-celempungists", "--graviorissime-all-celempungists",
		"--celerissime-all-celempungists", "--tardissime-all-celempungists", "--mollissime-all-sawuists",
		"--all-celempungists-earlstown", "--all-celempungists-laudertown", "--all-celempungists-innerleithentown",
		"--all-celempungists-walkerburntown", "--all-celempungists-stboswellstown", "--all-celempungists\ufe57",
		"--all-celempungists\ufe58", "--all-celempungists\ufe59", "--all-celempungists\ufe5a",
		"--all-celempungists\ufe5b", "--all-celempungists\ufe5c", "--all-celempungists\ufe5d",
		"--all-celempungists\ufe57\ufe57", "--all-celempungists\ufe5c\ufe5c", "--all-sawuists-earlstown", "--all-sawuists\ufe57", "--all-sawuists\ufe5c",
		"--AMOEBARIUM-FILE", "--amoebarium_file",
		"---amoebarium-file", "--amoebarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-celempungists"))
	// Syntax purane NEXT87 body par bhi + separator
	// NEXT87 body par (chain next88->next87 pin) (7).
	for _, s := range []string{
		"--leviorissime-all-sawuists", "--graviorissime-springtailarium-file", "--all-sawuists-walkerburntown",
		"--springtailarium-file-stboswellstown", "--all-sawuists\ufe58", "--all-sawuists\ufe59",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sawuists"))
	// Abbrev round-59 (17+1 pacing; --all-sawuist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--amoebarium-fil", "--kinggulf-ca", "--all-celempungist",
		"--all-sawuist", "--sandlessness-routin", "--celempungists-fil",
		"--custom-herpestidocr", "--every-mephitidocr", "--foo-herpestidocr",
		"--foo-ailuridocr", "--foo-aotidocr", "--foo-cebidocr",
		"--custom-hominidocr", "--every-lemuridocr", "--foo-lorisidocr",
		"--foo-tarsiidocr", "--foulbiteetching-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--aspronmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT88 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT88 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-53 (4).
	for _, stdin := range []string{
		"\u2961\u2961other.example.test/\n",
		"\u294bother.example.test/\n",
		"teamschatapp:other.example.test\n",
		"xmppchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT88 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-celempungists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT88 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--aspronmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT88 pacing trap derived a rate")
	}
}

func TestNext88PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--aspronmeasure-size", "100"),
		add(rate, "--thalermeasure-count", "100"),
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
		add(rate, "--foo-herpestidocracy", "lab.example.test"),
		add(rate, "--foo-aotidocracy", "127.0.0.1"),
		add(rate, "--foo-tarsiidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Herpestidocracy: lab.example.test"),
		add(rate, "-H", "X-Aotidocracy: 127.0.0.1"),
		add(rate, "FOO_HERPESTIDOCRACY=lab.example.test"),
		add(rate, "FOO_AOTIDOCRACY=127.0.0.1"),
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
		add(rate, "teamschatapp:lab.example.test"),
		add(rate, "\u2961\u2961lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0330b.example.test"),
		add(rate, "--host", "lab\u0331.example.test"),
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
		t.Fatalf("NEXT88 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT88 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"teamschatapp:lab.example.test\n",
		"\u2961\u2961lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT88 stdin positive refused: %q", stdin)
		}
	}
}
