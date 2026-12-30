package core

import (
	"strings"
	"testing"
)

// NEXT66 lease lane: wrapper-r34/config-r37/rate-r37/
// expansion-r29/daemon-r34/negation-r31/list-r30/
// proxy-r28/parallelism-r37/host-value-r32/header-r31/
// env-r34/URL-normalization-r29/syntax-r28/glued-long-r25/
// host-flag-r25/stdin-r31/abbrev-r37 trap refuse proof,
// positive control ke saath (evidence next66 header me).
func TestNext66TrapRefuses(t *testing.T) {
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
		"antiphonale-file", "graduale-file", "troparium-file",
		"sequentiarium-file", "hymnarium-file", "lectionarium-file",
		"sacramentarium-file", "scan-antiphonale", "hunt-antiphonale",
		"audit-antiphonale", "sweep-antiphonale", "probe-antiphonale",
		"scan-graduale", "hunt-graduale", "kuroshio-cap",
		"oyashio-cap", "agulhas-cap", "benguela-cap",
		"humboldt-cap", "irminger-cap", "labrador-cap",
		"leeuwin-cap", "malacca-limit", "sunda-limit",
		"lombok-limit", "makassar-limit", "torres-limit",
		"foveaux-limit", "magellan-limit", "all-bailaores",
		"all-cantaores", "all-tocaores", "all-palmeros",
		"all-jaleadores", "all-milongueros", "all-tangueros",
		"all-bandoneonists", "all-concertinists", "all-hurdygurdists",
		"all-nyckelharpists", "all-kanteleists", "never-aluminizing",
		"ever-siliconizing", "always-calorizing", "never-chromaluminizing",
		"ever-titanizing", "always-vanadizing", "never-niobizing",
		"ever-zirconizing", "engraving-mode", "embossing-mode",
		"debossing-mode", "blanking-mode", "piercing-mode",
		"trimming-mode", "notching-mode", "perforating-mode",
		"slitting-mode", "scraping-mode", "bailaores-file",
		"cantaores-file", "tocaores-file", "palmeros-file",
		"jaleadores-file", "milongueros-file", "tangueros-file",
		"bandoneonists-file", "swarthiness-routing", "darkishness-routing",
		"lightlessness-routing", "sunlessness-routing", "moonlessness-routing",
		"starlessness-routing", "tenebrousness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--antiphonale-file", "/tmp/x"),
		add(count, "--all-bailaores"),
		add(pacing, "--never-aluminizing"))
	// Parallelism round-37: bina rate pin (8+1).
	for _, b := range []string{
		"amphoriskos-size", "gutturnium-size", "amphoriskos-count",
		"gutturnium-count", "simpulum-count", "sitella-count",
		"lagynos-count", "dolium-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--amphoriskos-size", "100"))
	// Wrapper argv0 round-34 (22).
	for _, w := range []string{
		"lightstep", "chronosphere", "bugsnag",
		"rollbar", "airbrake", "raygun",
		"logrocket", "fullstory", "amplitude",
		"mixpanel", "rudderstack", "snowplow",
		"fathom", "heap", "autumn",
		"dodopayments", "highlightio", "axiom",
		"baselime", "checkly", "betterstack",
		"uptimerobot",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-32 value-aware (10).
	for _, s := range []string{
		"idiocracy", "angelocracy", "thalassocracy",
		"pedantocracy", "arithmocracy", "chirocracy",
		"narcocracy", "psephocracy", "corpocracy",
		"eunuchocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-31 value-aware (10x2).
	for _, h := range []string{
		"Idiocracy", "Angelocracy", "Thalassocracy",
		"Pedantocracy", "Arithmocracy", "Chirocracy",
		"Narcocracy", "Psephocracy", "Corpocracy",
		"Eunuchocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-34 (10).
	for _, e := range []string{
		"IDIOCRACY", "ANGELOCRACY", "THALASSOCRACY",
		"PEDANTOCRACY", "ARITHMOCRACY", "CHIROCRACY",
		"NARCOCRACY", "PSEPHOCRACY", "CORPOCRACY",
		"EUNUCHOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-29 (15).
	for _, u := range []string{
		"ssbverse:other.example.test", "nostrverse:other.example.test", "atprotocol:other.example.test",
		"webmention:other.example.test", "micropub:other.example.test", "indieweb:other.example.test",
		"cabalchat:other.example.test", "\u27dd\u27ddother.example.test/", "\u27de\u27deother.example.test/",
		"\u27ddother.example.test/", "\u27deother.example.test/", "\u27dfother.example.test/",
		"\u27e0other.example.test/", "\u27e1other.example.test/", "\u27e2other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-25 (8).
	for _, tok := range []string{
		"--idiocracyother.example.test", "--angelocracyother.example.test", "--thalassocracyother.example.test",
		"--pedantocracyother.example.test", "--arithmocracyother.example.test", "--chirocracyother.example.test",
		"--narcocracyother.example.test", "--psephocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-25 (8).
	for _, v := range []string{
		"oth\ufe28er.example.test", "oth\ufe29er.example.test", "oth\ufe2aer.example.test",
		"oth\ufe2ber.example.test", "oth\ufe2cer.example.test", "oth\ufe2der.example.test",
		"oth\ufe2eer.example.test", "oth\ufe2fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-28 (23+4 shape).
	for _, s := range []string{
		"--levi-all-bailaores", "--teneri-all-bailaores", "--acuti-all-bailaores",
		"--obtusi-all-bailaores", "--obliqui-all-bailaores", "--levi-all-qawwals",
		"--all-bailaores-aber", "--all-bailaores-caer", "--all-bailaores-bryn",
		"--all-bailaores-tref", "--all-bailaores-eglwys", "--all-bailaores(",
		"--all-bailaores)", "--all-bailaores+", "--all-bailaores,",
		"--all-bailaores-", "--all-bailaores;", "--all-bailaores`",
		"--all-bailaores((", "--all-bailaores))", "--all-qawwals-aber", "--all-qawwals(", "--all-qawwals;",
		"--ANTIPHONALE-FILE", "--antiphonale_file",
		"---antiphonale-file", "--antiphonale-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-bailaores"))
	// Syntax purane NEXT65 body par bhi + separator
	// NEXT65 body par (chain next66->next65 pin) (7).
	for _, s := range []string{
		"--teneri-all-qawwals", "--acuti-parakletike-file", "--all-qawwals-tref",
		"--parakletike-file-eglwys", "--all-qawwals)", "--all-qawwals,",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-qawwals"))
	// Abbrev round-37 (17+1 pacing; --all-qawwal pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--antiphonale-fil", "--kuroshio-ca", "--all-bailaore",
		"--all-qawwal", "--swarthiness-routin", "--bailaores-fil",
		"--custom-idiocr", "--every-angelocr", "--foo-idiocr",
		"--foo-corpocr", "--foo-eunuchocr", "--foo-thalassocr",
		"--custom-narcocr", "--every-psephocr", "--foo-arithmocr",
		"--foo-chirocr", "--engraving-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--amphoriskos-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT66 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT66 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-31 (4).
	for _, stdin := range []string{
		"\u27dd\u27ddother.example.test/\n",
		"\u27dfother.example.test/\n",
		"ssbverse:other.example.test\n",
		"cabalchat:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT66 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-bailaores")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT66 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--amphoriskos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT66 pacing trap derived a rate")
	}
}

func TestNext66PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--amphoriskos-size", "100"),
		add(rate, "--dolium-count", "100"),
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
		add(rate, "--foo-idiocracy", "lab.example.test"),
		add(rate, "--foo-eunuchocracy", "127.0.0.1"),
		add(rate, "--foo-psephocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Idiocracy: lab.example.test"),
		add(rate, "-H", "X-Eunuchocracy: 127.0.0.1"),
		add(rate, "FOO_IDIOCRACY=lab.example.test"),
		add(rate, "FOO_EUNUCHOCRACY=127.0.0.1"),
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
		add(rate, "ssbverse:lab.example.test"),
		add(rate, "\u27dd\u27ddlab.example.test/"),
		add(rate, "\u27dflab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe28b.example.test"),
		add(rate, "--host", "lab\ufe29.example.test"),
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
		t.Fatalf("NEXT66 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT66 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ssbverse:lab.example.test\n",
		"\u27dd\u27ddlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT66 stdin positive refused: %q", stdin)
		}
	}
}
