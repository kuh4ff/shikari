package core

import (
	"strings"
	"testing"
)

// NEXT82 lease lane: wrapper-r50/config-r53/rate-r53/
// expansion-r45/daemon-r50/negation-r47/list-r46/
// proxy-r44/parallelism-r53/host-value-r48/header-r47/
// env-r50/URL-normalization-r45/syntax-r44/glued-long-r41/
// host-flag-r41/stdin-r47/abbrev-r53 trap refuse proof,
// positive control ke saath (evidence next82 header me).
func TestNext82TrapRefuses(t *testing.T) {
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
		"pandarium-file", "anurarium-file", "newtarium-file",
		"toadarium-file", "frogarium-file", "lizardarium-file",
		"snakearium-file", "scan-pandarium", "hunt-pandarium",
		"audit-pandarium", "sweep-pandarium", "probe-pandarium",
		"scan-anurarium", "hunt-anurarium", "californiagulf-cap",
		"alaskagulf-cap", "bothniangulf-cap", "finlandgulf-cap",
		"rigagulf-cap", "carpentariagulf-cap", "thaigulf-cap",
		"tonkingulf-cap", "bristolstrait-limit", "moraychannel-limit",
		"cromartychannel-limit", "dornochchannel-limit", "beaulychannel-limit",
		"clydechannel-limit", "taychannel-limit", "all-chalumeauists",
		"all-musetteists", "all-launeddaists", "all-gaidaists",
		"all-tulumists", "all-zampognaists", "all-crwthists",
		"all-organistrumists", "all-biniouists", "all-veuzeists",
		"all-pibrochists", "all-sackpfeifeists", "never-paring",
		"ever-whetting", "never-grinding", "ever-filing",
		"never-rasping", "ever-scraping", "never-spinning",
		"ever-chasing", "daguerreotyping-mode", "tintyping-mode",
		"ambrotyping-mode", "ferrotyping-mode", "heliotyping-mode",
		"photogravuring-mode", "collotyping-mode", "woodburytyping-mode",
		"calotyping-mode", "photolithographing-mode", "chalumeauists-file",
		"musetteists-file", "launeddaists-file", "gaidaists-file",
		"tulumists-file", "zampognaists-file", "crwthists-file",
		"organistrumists-file", "boundlessness-routing", "limitlessness-routing",
		"ceaselessness-routing", "tirelessness-routing", "relentlessness-routing",
		"mercilessness-routing", "pitilessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--pandarium-file", "/tmp/x"),
		add(count, "--all-chalumeauists"),
		add(pacing, "--never-paring"))
	// Parallelism round-53: bina rate pin (8+1).
	for _, b := range []string{
		"metretesmeasure-size", "artabameasure-size", "metretesmeasure-count",
		"artabameasure-count", "hekatmeasure-count", "debenmeasure-count",
		"qedetmeasure-count", "ephahmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--metretesmeasure-size", "100"))
	// Wrapper argv0 round-50 (22).
	for _, w := range []string{
		"sentryioapp", "betterstackapp", "statuspageapp",
		"pingdomapp", "uptimerobotapp", "cronitorapp",
		"healthchecksioapp", "datadoghqapp", "vectorapp",
		"fluentbitapp", "telegrafapp", "prometheusapp",
		"thanosapp", "cortexapp", "mimirapp",
		"tempoapp", "lokiapp", "jaegerapp",
		"zipkinapp", "skywalkingapp", "pinpointapp",
		"instanaapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-48 value-aware (10).
	for _, s := range []string{
		"koalocracy", "simiocracy", "phyllocracy",
		"herbocracy", "caninocracy", "equinocracy",
		"bovinocracy", "suinocracy", "caprinocracy",
		"ovinocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-47 value-aware (10x2).
	for _, h := range []string{
		"Koalocracy", "Simiocracy", "Phyllocracy",
		"Herbocracy", "Caninocracy", "Equinocracy",
		"Bovinocracy", "Suinocracy", "Caprinocracy",
		"Ovinocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-50 (10).
	for _, e := range []string{
		"KOALOCRACY", "SIMIOCRACY", "PHYLLOCRACY",
		"HERBOCRACY", "CANINOCRACY", "EQUINOCRACY",
		"BOVINOCRACY", "SUINOCRACY", "CAPRINOCRACY",
		"OVINOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-45 (15).
	for _, u := range []string{
		"retroshareapp:other.example.test", "wireapp:other.example.test", "toxapp:other.example.test",
		"keybaseapp:other.example.test", "rocketapp:other.example.test", "zulipapp:other.example.test",
		"mattermostapp:other.example.test", "\u293d\u293dother.example.test/", "\u293e\u293eother.example.test/",
		"\u293dother.example.test/", "\u293eother.example.test/", "\u293fother.example.test/",
		"\u2940other.example.test/", "\u2941other.example.test/", "\u2942other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-41 (8).
	for _, tok := range []string{
		"--koalocracyother.example.test", "--simiocracyother.example.test", "--phyllocracyother.example.test",
		"--herbocracyother.example.test", "--caninocracyother.example.test", "--equinocracyother.example.test",
		"--bovinocracyother.example.test", "--suinocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-41 (8).
	for _, v := range []string{
		"oth\u0300er.example.test", "oth\u0301er.example.test", "oth\u0302er.example.test",
		"oth\u0303er.example.test", "oth\u0304er.example.test", "oth\u0305er.example.test",
		"oth\u0306er.example.test", "oth\u0307er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-44 (23+4 shape).
	for _, s := range []string{
		"--levissime-all-chalumeauists", "--nigerrime-all-chalumeauists", "--deterrime-all-chalumeauists",
		"--pigerrime-all-chalumeauists", "--pauperrime-all-chalumeauists", "--levissime-all-lutenists",
		"--all-chalumeauists-moldtown", "--all-chalumeauists-ruthintown", "--all-chalumeauists-denbightown",
		"--all-chalumeauists-holywelltown", "--all-chalumeauists-flinttown", "--all-chalumeauists\u2e15",
		"--all-chalumeauists\u2e16", "--all-chalumeauists\u2e17", "--all-chalumeauists\u2e18",
		"--all-chalumeauists\u2e19", "--all-chalumeauists\u2e1a", "--all-chalumeauists\u2e1b",
		"--all-chalumeauists\u2e15\u2e15", "--all-chalumeauists\u2e1a\u2e1a", "--all-lutenists-moldtown", "--all-lutenists\u2e15", "--all-lutenists\u2e1a",
		"--PANDARIUM-FILE", "--pandarium_file",
		"---pandarium-file", "--pandarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-chalumeauists"))
	// Syntax purane NEXT81 body par bhi + separator
	// NEXT81 body par (chain next82->next81 pin) (7).
	for _, s := range []string{
		"--nigerrime-all-lutenists", "--deterrime-vesparium-file", "--all-lutenists-holywelltown",
		"--vesparium-file-flinttown", "--all-lutenists\u2e16", "--all-lutenists\u2e17",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-lutenists"))
	// Abbrev round-53 (17+1 pacing; --all-lutenist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--pandarium-fil", "--californiagulf-ca", "--all-chalumeauist",
		"--all-lutenist", "--boundlessness-routin", "--chalumeauists-fil",
		"--custom-koalocr", "--every-simiocr", "--foo-koalocr",
		"--foo-phyllocr", "--foo-ovinocr", "--foo-herbocr",
		"--custom-caninocr", "--every-equinocr", "--foo-bovinocr",
		"--foo-suinocr", "--daguerreotyping-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--metretesmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT82 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT82 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-47 (4).
	for _, stdin := range []string{
		"\u293d\u293dother.example.test/\n",
		"\u293fother.example.test/\n",
		"retroshareapp:other.example.test\n",
		"mattermostapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT82 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-chalumeauists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT82 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--metretesmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT82 pacing trap derived a rate")
	}
}

func TestNext82PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--metretesmeasure-size", "100"),
		add(rate, "--ephahmeasure-count", "100"),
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
		add(rate, "--foo-koalocracy", "lab.example.test"),
		add(rate, "--foo-ovinocracy", "127.0.0.1"),
		add(rate, "--foo-suinocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Koalocracy: lab.example.test"),
		add(rate, "-H", "X-Ovinocracy: 127.0.0.1"),
		add(rate, "FOO_KOALOCRACY=lab.example.test"),
		add(rate, "FOO_OVINOCRACY=127.0.0.1"),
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
		add(rate, "retroshareapp:lab.example.test"),
		add(rate, "\u293d\u293dlab.example.test/"),
		add(rate, "\u293flab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0300b.example.test"),
		add(rate, "--host", "lab\u0301.example.test"),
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
		t.Fatalf("NEXT82 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT82 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"retroshareapp:lab.example.test\n",
		"\u293d\u293dlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT82 stdin positive refused: %q", stdin)
		}
	}
}
