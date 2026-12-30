package core

import (
	"strings"
	"testing"
)

// NEXT83 lease lane: wrapper-r51/config-r54/rate-r54/
// expansion-r46/daemon-r51/negation-r48/list-r47/
// proxy-r45/parallelism-r54/host-value-r49/header-r48/
// env-r51/URL-normalization-r46/syntax-r45/glued-long-r42/
// host-flag-r42/stdin-r48/abbrev-r54 trap refuse proof,
// positive control ke saath (evidence next83 header me).
func TestNext83TrapRefuses(t *testing.T) {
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
		"turtlearium-file", "butterflyarium-file", "motharium-file",
		"beetlearium-file", "spiderarium-file", "scorpionarium-file",
		"snailarium-file", "scan-turtlearium", "hunt-turtlearium",
		"audit-turtlearium", "sweep-turtlearium", "probe-turtlearium",
		"scan-butterflyarium", "hunt-butterflyarium", "adengulf-cap",
		"omangulf-cap", "persiangulf-cap", "aqabagulf-cap",
		"suezgulf-cap", "corinthgulf-cap", "tarantogulf-cap",
		"manargulf-cap", "forthchannel-limit", "needleschannel-limit",
		"spitchannel-limit", "ambrosechannel-limit", "gedneychannel-limit",
		"queenchannel-limit", "swashchannel-limit", "all-dudelsackists",
		"all-cornemuseists", "all-cabretteists", "all-gaitaists",
		"all-xeremiaists", "all-tsampounaists", "all-zurlaists",
		"all-kavalists", "all-gadulkaists", "all-tamburaists",
		"all-gusleists", "all-mihniceists", "never-thicknessing",
		"ever-mitring", "never-stropping", "ever-upsetting",
		"never-sanding", "ever-buffing", "never-sharpening",
		"never-fettling", "serigraphing-mode", "risographing-mode",
		"mimeographing-mode", "hectographing-mode", "gelatinotyping-mode",
		"bromoilprinting-mode", "carbonprinting-mode", "platinumprinting-mode",
		"palladiumprinting-mode", "gumdichromating-mode", "dudelsackists-file",
		"cornemuseists-file", "cabretteists-file", "gaitaists-file",
		"xeremiaists-file", "tsampounaists-file", "zurlaists-file",
		"kavalists-file", "ruthlessness-routing", "heartlessness-routing",
		"soullessness-routing", "mindlessness-routing", "thoughtlessness-routing",
		"defencelessness-routing", "powerlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--turtlearium-file", "/tmp/x"),
		add(count, "--all-dudelsackists"),
		add(pacing, "--never-thicknessing"))
	// Parallelism round-54: bina rate pin (8+1).
	for _, b := range []string{
		"omerameasure-size", "coremeasure-size", "omerameasure-count",
		"coremeasure-count", "lethekmeasure-count", "issaronmeasure-count",
		"bekahmeasure-count", "gerahmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--omerameasure-size", "100"))
	// Wrapper argv0 round-51 (22).
	for _, w := range []string{
		"signalfxapp", "appopticsapp", "solarwindsapp",
		"nagiosapp", "zabbixapp", "icingaapp",
		"sensuapp", "bosunapp", "checkmkapp",
		"librenmsapp", "observiumapp", "cactiapp",
		"muninapp", "gangliaapp", "netdataapp",
		"collectdapp", "statsdapp", "graphiteapp",
		"influxdbapp", "victoriametricsapp", "opentelemetryapp",
		"chronografapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-49 value-aware (10).
	for _, s := range []string{
		"mustelocracy", "leporocracy", "cetocracy",
		"selachocracy", "testudinocracy", "corvidocracy",
		"strigocracy", "pinnipedocracy", "chiropterocracy",
		"muridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-48 value-aware (10x2).
	for _, h := range []string{
		"Mustelocracy", "Leporocracy", "Cetocracy",
		"Selachocracy", "Testudinocracy", "Corvidocracy",
		"Strigocracy", "Pinnipedocracy", "Chiropterocracy",
		"Muridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-51 (10).
	for _, e := range []string{
		"MUSTELOCRACY", "LEPOROCRACY", "CETOCRACY",
		"SELACHOCRACY", "TESTUDINOCRACY", "CORVIDOCRACY",
		"STRIGOCRACY", "PINNIPEDOCRACY", "CHIROPTEROCRACY",
		"MURIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-46 (15).
	for _, u := range []string{
		"rocketchatapp:other.example.test", "guildedapp:other.example.test", "revoltapp:other.example.test",
		"nextcloudtalkapp:other.example.test", "stoatapp:other.example.test", "matrixchatapp:other.example.test",
		"deltachatapp:other.example.test", "\u2943\u2943other.example.test/", "\u2944\u2944other.example.test/",
		"\u2943other.example.test/", "\u2944other.example.test/", "\u2945other.example.test/",
		"\u2946other.example.test/", "\u2947other.example.test/", "\u2948other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-42 (8).
	for _, tok := range []string{
		"--mustelocracyother.example.test", "--leporocracyother.example.test", "--cetocracyother.example.test",
		"--selachocracyother.example.test", "--testudinocracyother.example.test", "--corvidocracyother.example.test",
		"--strigocracyother.example.test", "--pinnipedocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-42 (8).
	for _, v := range []string{
		"oth\u0308er.example.test", "oth\u0309er.example.test", "oth\u030aer.example.test",
		"oth\u030ber.example.test", "oth\u030cer.example.test", "oth\u030der.example.test",
		"oth\u030eer.example.test", "oth\u030fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-45 (23+4 shape).
	for _, s := range []string{
		"--veterrime-all-dudelsackists", "--macerrime-all-dudelsackists", "--dissimillime-all-dudelsackists",
		"--maximissime-all-dudelsackists", "--celeberrime-all-dudelsackists", "--veterrime-all-chalumeauists",
		"--all-dudelsackists-invernesstown", "--all-dudelsackists-perthtown", "--all-dudelsackists-stirlingtown",
		"--all-dudelsackists-paisleytown", "--all-dudelsackists-greenocktown", "--all-dudelsackists\u2e1c",
		"--all-dudelsackists\u2e1d", "--all-dudelsackists\u2e1e", "--all-dudelsackists\u2e1f",
		"--all-dudelsackists\u2e20", "--all-dudelsackists\u2e21", "--all-dudelsackists\u2e22",
		"--all-dudelsackists\u2e1c\u2e1c", "--all-dudelsackists\u2e21\u2e21", "--all-chalumeauists-invernesstown", "--all-chalumeauists\u2e1c", "--all-chalumeauists\u2e21",
		"--TURTLEARIUM-FILE", "--turtlearium_file",
		"---turtlearium-file", "--turtlearium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dudelsackists"))
	// Syntax purane NEXT82 body par bhi + separator
	// NEXT82 body par (chain next83->next82 pin) (7).
	for _, s := range []string{
		"--macerrime-all-chalumeauists", "--dissimillime-pandarium-file", "--all-chalumeauists-paisleytown",
		"--pandarium-file-greenocktown", "--all-chalumeauists\u2e1d", "--all-chalumeauists\u2e1e",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-chalumeauists"))
	// Abbrev round-54 (17+1 pacing; --all-chalumeauist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--turtlearium-fil", "--adengulf-ca", "--all-dudelsackist",
		"--all-chalumeauist", "--ruthlessness-routin", "--dudelsackists-fil",
		"--custom-mustelocr", "--every-leporocr", "--foo-mustelocr",
		"--foo-cetocr", "--foo-muridocr", "--foo-selachocr",
		"--custom-testudinocr", "--every-corvidocr", "--foo-strigocr",
		"--foo-pinnipedocr", "--serigraphing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--omerameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT83 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT83 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-48 (4).
	for _, stdin := range []string{
		"\u2943\u2943other.example.test/\n",
		"\u2945other.example.test/\n",
		"rocketchatapp:other.example.test\n",
		"deltachatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT83 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-dudelsackists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT83 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--omerameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT83 pacing trap derived a rate")
	}
}

func TestNext83PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--omerameasure-size", "100"),
		add(rate, "--gerahmeasure-count", "100"),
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
		add(rate, "--foo-mustelocracy", "lab.example.test"),
		add(rate, "--foo-muridocracy", "127.0.0.1"),
		add(rate, "--foo-pinnipedocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Mustelocracy: lab.example.test"),
		add(rate, "-H", "X-Muridocracy: 127.0.0.1"),
		add(rate, "FOO_MUSTELOCRACY=lab.example.test"),
		add(rate, "FOO_MURIDOCRACY=127.0.0.1"),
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
		add(rate, "rocketchatapp:lab.example.test"),
		add(rate, "\u2943\u2943lab.example.test/"),
		add(rate, "\u2945lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0308b.example.test"),
		add(rate, "--host", "lab\u0309.example.test"),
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
		t.Fatalf("NEXT83 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT83 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"rocketchatapp:lab.example.test\n",
		"\u2943\u2943lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT83 stdin positive refused: %q", stdin)
		}
	}
}
