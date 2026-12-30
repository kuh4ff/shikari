package core

import (
	"strings"
	"testing"
)

// NEXT81 lease lane: wrapper-r49/config-r52/rate-r52/
// expansion-r44/daemon-r49/negation-r46/list-r45/
// proxy-r43/parallelism-r52/host-value-r47/header-r46/
// env-r49/URL-normalization-r44/syntax-r43/glued-long-r40/
// host-flag-r40/stdin-r46/abbrev-r52 trap refuse proof,
// positive control ke saath (evidence next81 header me).
func TestNext81TrapRefuses(t *testing.T) {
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
		"vesparium-file", "myrmecarium-file", "rhinocerarium-file",
		"giraffarium-file", "zebrarium-file", "kangaroarium-file",
		"koalarium-file", "scan-vesparium", "hunt-vesparium",
		"audit-vesparium", "sweep-vesparium", "probe-vesparium",
		"scan-myrmecarium", "hunt-myrmecarium", "ariakesea-cap",
		"genkaisea-cap", "eastsiberiansea-cap", "wandelsea-cap",
		"hudsonbay-cap", "bengalgulf-cap", "mexicogulf-cap",
		"guineagulf-cap", "menaichannel-limit", "solentstrait-limit",
		"cooksstrait-limit", "torreschannel-limit", "basschannel-limit",
		"pentlandchannel-limit", "solwaychannel-limit", "all-lutenists",
		"all-theorbists", "all-archlutenists", "all-bandurriaists",
		"all-sackbutists", "all-crumhornists", "all-shawmists",
		"all-dulcianists", "all-rackettists", "all-cornamuseists",
		"all-bombardists", "all-rauschpfeifeists", "never-dadoing",
		"ever-jointing", "never-resawing", "ever-crosscutting",
		"never-ripping", "ever-mitering", "never-coping",
		"ever-scribing", "drypointing-mode", "woodcutting-mode",
		"linocutting-mode", "monotyping-mode", "collographing-mode",
		"cyanotyping-mode", "platinotyping-mode", "gumprinting-mode",
		"saltprinting-mode", "albumenprinting-mode", "lutenists-file",
		"theorbists-file", "archlutenists-file", "bandurriaists-file",
		"sackbutists-file", "crumhornists-file", "shawmists-file",
		"dulcianists-file", "recklessness-routing", "fearlessness-routing",
		"shamelessness-routing", "blamelessness-routing", "flawlessness-routing",
		"spotlessness-routing", "endlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--vesparium-file", "/tmp/x"),
		add(count, "--all-lutenists"),
		add(pacing, "--never-dadoing"))
	// Parallelism round-52: bina rate pin (8+1).
	for _, b := range []string{
		"minameasure-size", "talentmeasure-size", "minameasure-count",
		"talentmeasure-count", "choenixmeasure-count", "cotylameasure-count",
		"xestesmeasure-count", "amphorameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--minameasure-size", "100"))
	// Wrapper argv0 round-49 (22).
	for _, w := range []string{
		"lookerapp", "powerbiapp", "atlassianapp",
		"freshworksapp", "grafanaapp", "kibanaapp",
		"elasticapp", "splunkapp", "newrelicapp",
		"dynatraceapp", "appdynamicsapp", "honeycombapp",
		"lightstepapp", "rollbarapp", "bugsnagapp",
		"airbrakeapp", "raygunapp", "logglyapp",
		"papertrailapp", "sumologicapp", "logentriesapp",
		"mezmoapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-47 value-aware (10).
	for _, s := range []string{
		"serpentocracy", "lupocracy", "vulpocracy",
		"ursocracy", "leonocracy", "tigrocracy",
		"pantherocracy", "zebrocracy", "giraffocracy",
		"kangaroocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-46 value-aware (10x2).
	for _, h := range []string{
		"Serpentocracy", "Lupocracy", "Vulpocracy",
		"Ursocracy", "Leonocracy", "Tigrocracy",
		"Pantherocracy", "Zebrocracy", "Giraffocracy",
		"Kangaroocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-49 (10).
	for _, e := range []string{
		"SERPENTOCRACY", "LUPOCRACY", "VULPOCRACY",
		"URSOCRACY", "LEONOCRACY", "TIGROCRACY",
		"PANTHEROCRACY", "ZEBROCRACY", "GIRAFFOCRACY",
		"KANGAROOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-44 (15).
	for _, u := range []string{
		"elementapp:other.example.test", "matrixapp:other.example.test", "discordchat:other.example.test",
		"slackchat:other.example.test", "telegramapp:other.example.test", "signalapp:other.example.test",
		"whatsappapp:other.example.test", "\u2937\u2937other.example.test/", "\u2938\u2938other.example.test/",
		"\u2937other.example.test/", "\u2938other.example.test/", "\u2939other.example.test/",
		"\u293aother.example.test/", "\u293bother.example.test/", "\u293cother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-40 (8).
	for _, tok := range []string{
		"--serpentocracyother.example.test", "--lupocracyother.example.test", "--vulpocracyother.example.test",
		"--ursocracyother.example.test", "--leonocracyother.example.test", "--tigrocracyother.example.test",
		"--pantherocracyother.example.test", "--zebrocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-40 (8).
	for _, v := range []string{
		"oth\u1df8er.example.test", "oth\u1df9er.example.test", "oth\u1dfaer.example.test",
		"oth\u1dfber.example.test", "oth\u1dfcer.example.test", "oth\u1dfder.example.test",
		"oth\u1dfeer.example.test", "oth\u1dffer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-43 (23+4 shape).
	for _, s := range []string{
		"--altissime-all-lutenists", "--fortissime-all-lutenists", "--brevissime-all-lutenists",
		"--longissime-all-lutenists", "--gravissime-all-lutenists", "--altissime-all-sousaphoneists",
		"--all-lutenists-chepstowtown", "--all-lutenists-brecontown", "--all-lutenists-llandrindod",
		"--all-lutenists-welshpooltown", "--all-lutenists-oswestrytown", "--all-lutenists\u2e0e",
		"--all-lutenists\u2e0f", "--all-lutenists\u2e10", "--all-lutenists\u2e11",
		"--all-lutenists\u2e12", "--all-lutenists\u2e13", "--all-lutenists\u2e14",
		"--all-lutenists\u2e0e\u2e0e", "--all-lutenists\u2e13\u2e13", "--all-sousaphoneists-chepstowtown", "--all-sousaphoneists\u2e0e", "--all-sousaphoneists\u2e13",
		"--VESPARIUM-FILE", "--vesparium_file",
		"---vesparium-file", "--vesparium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-lutenists"))
	// Syntax purane NEXT80 body par bhi + separator
	// NEXT80 body par (chain next81->next80 pin) (7).
	for _, s := range []string{
		"--fortissime-all-sousaphoneists", "--brevissime-fernarium-file", "--all-sousaphoneists-welshpooltown",
		"--fernarium-file-oswestrytown", "--all-sousaphoneists\u2e0f", "--all-sousaphoneists\u2e10",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sousaphoneists"))
	// Abbrev round-52 (17+1 pacing; --all-sousaphoneist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--vesparium-fil", "--ariakesea-ca", "--all-lutenist",
		"--all-sousaphoneist", "--recklessness-routin", "--lutenists-fil",
		"--custom-serpento", "--every-lupocr", "--foo-serpento",
		"--foo-vulpocr", "--foo-kangaroocr", "--foo-ursocr",
		"--custom-leonocr", "--every-tigrocr", "--foo-pantherocr",
		"--foo-zebrocr", "--drypointing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--minameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT81 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT81 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-46 (4).
	for _, stdin := range []string{
		"\u2937\u2937other.example.test/\n",
		"\u2939other.example.test/\n",
		"elementapp:other.example.test\n",
		"whatsappapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT81 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-lutenists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT81 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--minameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT81 pacing trap derived a rate")
	}
}

func TestNext81PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--minameasure-size", "100"),
		add(rate, "--amphorameasure-count", "100"),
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
		add(rate, "--foo-serpentocracy", "lab.example.test"),
		add(rate, "--foo-kangaroocracy", "127.0.0.1"),
		add(rate, "--foo-zebrocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Serpentocracy: lab.example.test"),
		add(rate, "-H", "X-Kangaroocracy: 127.0.0.1"),
		add(rate, "FOO_SERPENTOCRACY=lab.example.test"),
		add(rate, "FOO_KANGAROOCRACY=127.0.0.1"),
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
		add(rate, "elementapp:lab.example.test"),
		add(rate, "\u2937\u2937lab.example.test/"),
		add(rate, "\u2939lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1df8b.example.test"),
		add(rate, "--host", "lab\u1df9.example.test"),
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
		t.Fatalf("NEXT81 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT81 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"elementapp:lab.example.test\n",
		"\u2937\u2937lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT81 stdin positive refused: %q", stdin)
		}
	}
}
