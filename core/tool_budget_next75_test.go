package core

import (
	"strings"
	"testing"
)

// NEXT75 lease lane: wrapper-r43/config-r46/rate-r46/
// expansion-r38/daemon-r43/negation-r40/list-r39/
// proxy-r37/parallelism-r46/host-value-r41/header-r40/
// env-r43/URL-normalization-r38/syntax-r37/glued-long-r34/
// host-flag-r34/stdin-r40/abbrev-r46 trap refuse proof,
// positive control ke saath (evidence next75 header me).
func TestNext75TrapRefuses(t *testing.T) {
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
		"ranarium-file", "ornitharium-file", "ichthyarium-file",
		"herpetarium-file", "primatarium-file", "rodentarium-file",
		"batracharium-file", "scan-ranarium", "hunt-ranarium",
		"audit-ranarium", "sweep-ranarium", "probe-ranarium",
		"scan-ornitharium", "hunt-ornitharium", "tasmansea-cap",
		"solomonsea-cap", "arafurasea-cap", "timorsea-cap",
		"bandasea-cap", "javasea-cap", "sulusea-cap",
		"moluccasea-cap", "palkstrait-limit", "koreastrait-limit",
		"tsugarustrait-limit", "qiongzhoustrait-limit", "singaporestrait-limit",
		"johorestrait-limit", "makassarstrait-limit", "all-kotoists",
		"all-shamisenists", "all-biwaists", "all-gayageumists",
		"all-geomungoists", "all-haegeumists", "all-daegeumists",
		"all-dansoists", "all-junggeumists", "all-tungsoists",
		"all-bipaists", "all-ruanists", "never-copperplating",
		"ever-brassplating", "never-bronzeplating", "ever-silverplating",
		"never-goldplating", "ever-rhodiumplating", "never-palladiumplating",
		"ever-platinumplating", "winding-mode", "reeling-mode",
		"doubling-mode", "twisting-mode", "beaming-mode",
		"creeling-mode", "gaiting-mode", "heddling-mode",
		"sleying-mode", "looming-mode", "kotoists-file",
		"shamisenists-file", "biwaists-file", "gayageumists-file",
		"geomungoists-file", "haegeumists-file", "daegeumists-file",
		"dansoists-file", "rainbowlessness-routing", "auroralessness-routing",
		"twilightlessness-routing", "eclipselessness-routing", "cometlessness-routing",
		"meteorlessness-routing", "dawnlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--ranarium-file", "/tmp/x"),
		add(count, "--all-kotoists"),
		add(pacing, "--never-copperplating"))
	// Parallelism round-46: bina rate pin (8+1).
	for _, b := range []string{
		"zeretmeasure-size", "tefachmeasure-size", "zeretmeasure-count",
		"tefachmeasure-count", "amahmeasure-count", "parsangmeasure-count",
		"milmeasure-count", "rismeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--zeretmeasure-size", "100"))
	// Wrapper argv0 round-43 (22).
	for _, w := range []string{
		"lessannoyingcrm", "coppercrm", "closeio",
		"streakcrm", "nimblecrm", "capsulecrm",
		"nutshellcrm", "freshsales", "sugarcrm",
		"vtigercrm", "espocrm", "orocrm",
		"suitecrm", "dolibarr", "odooerp",
		"erpnext", "trytonerp", "axelorerp",
		"metasfresh", "idempiere", "adempiere",
		"ofbizerp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-41 value-aware (10).
	for _, s := range []string{
		"argentocracy", "asterocracy", "anemocracy",
		"ombrocracy", "chionocracy", "pyrocracy",
		"cryocracy", "thermocracy", "photocracy",
		"barocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-40 value-aware (10x2).
	for _, h := range []string{
		"Argentocracy", "Asterocracy", "Anemocracy",
		"Ombrocracy", "Chionocracy", "Pyrocracy",
		"Cryocracy", "Thermocracy", "Photocracy",
		"Barocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-43 (10).
	for _, e := range []string{
		"ARGENTOCRACY", "ASTEROCRACY", "ANEMOCRACY",
		"OMBROCRACY", "CHIONOCRACY", "PYROCRACY",
		"CRYOCRACY", "THERMOCRACY", "PHOTOCRACY",
		"BAROCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-38 (15).
	for _, u := range []string{
		"zulipchat:other.example.test", "rocketchat:other.example.test", "mattermost:other.example.test",
		"elementchat:other.example.test", "briarapp:other.example.test", "sessionapp:other.example.test",
		"simplexchat:other.example.test", "\u2913\u2913other.example.test/", "\u2914\u2914other.example.test/",
		"\u2913other.example.test/", "\u2914other.example.test/", "\u2915other.example.test/",
		"\u2916other.example.test/", "\u2917other.example.test/", "\u2918other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-34 (8).
	for _, tok := range []string{
		"--argentocracyother.example.test", "--asterocracyother.example.test", "--anemocracyother.example.test",
		"--ombrocracyother.example.test", "--chionocracyother.example.test", "--pyrocracyother.example.test",
		"--cryocracyother.example.test", "--thermocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-34 (8).
	for _, v := range []string{
		"oth\u1dc8er.example.test", "oth\u1dc9er.example.test", "oth\u1dcaer.example.test",
		"oth\u1dcber.example.test", "oth\u1dccer.example.test", "oth\u1dcder.example.test",
		"oth\u1dceer.example.test", "oth\u1dcfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-37 (23+4 shape).
	for _, s := range []string{
		"--sanctissimi-all-kotoists", "--beatissimi-all-kotoists", "--felicissimi-all-kotoists",
		"--rarissimi-all-kotoists", "--clarissimi-all-kotoists", "--sanctissimi-all-gusliists",
		"--all-kotoists-penllyn", "--all-kotoists-abernant", "--all-kotoists-trefor",
		"--all-kotoists-glyncorrwg", "--all-kotoists-cwmaman", "--all-kotoists\u2e3e",
		"--all-kotoists\u2e3f", "--all-kotoists\u2e40", "--all-kotoists\u2e41",
		"--all-kotoists\u2e42", "--all-kotoists\u2e43", "--all-kotoists\u2e44",
		"--all-kotoists\u2e3e\u2e3e", "--all-kotoists\u2e43\u2e43", "--all-gusliists-penllyn", "--all-gusliists\u2e3e", "--all-gusliists\u2e43",
		"--RANARIUM-FILE", "--ranarium_file",
		"---ranarium-file", "--ranarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kotoists"))
	// Syntax purane NEXT74 body par bhi + separator
	// NEXT74 body par (chain next75->next74 pin) (7).
	for _, s := range []string{
		"--beatissimi-all-gusliists", "--felicissimi-formicarium-file", "--all-gusliists-glyncorrwg",
		"--formicarium-file-cwmaman", "--all-gusliists\u2e3f", "--all-gusliists\u2e40",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gusliists"))
	// Abbrev round-46 (17+1 pacing; --all-gusliist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--ranarium-fil", "--tasmansea-ca", "--all-kotoist",
		"--all-gusliist", "--rainbowlessness-routin", "--kotoists-fil",
		"--custom-argento", "--every-asteroc", "--foo-argento",
		"--foo-anemoc", "--foo-barocra", "--foo-ombroc",
		"--custom-chionoc", "--every-pyrocra", "--foo-cryocra",
		"--foo-thermoc", "--winding-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--zeretmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT75 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT75 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-40 (4).
	for _, stdin := range []string{
		"\u2913\u2913other.example.test/\n",
		"\u2915other.example.test/\n",
		"zulipchat:other.example.test\n",
		"simplexchat:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT75 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-kotoists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT75 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--zeretmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT75 pacing trap derived a rate")
	}
}

func TestNext75PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--zeretmeasure-size", "100"),
		add(rate, "--rismeasure-count", "100"),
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
		add(rate, "--foo-argentocracy", "lab.example.test"),
		add(rate, "--foo-barocracy", "127.0.0.1"),
		add(rate, "--foo-thermocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Argentocracy: lab.example.test"),
		add(rate, "-H", "X-Barocracy: 127.0.0.1"),
		add(rate, "FOO_ARGENTOCRACY=lab.example.test"),
		add(rate, "FOO_BAROCRACY=127.0.0.1"),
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
		add(rate, "zulipchat:lab.example.test"),
		add(rate, "\u2913\u2913lab.example.test/"),
		add(rate, "\u2915lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1dc8b.example.test"),
		add(rate, "--host", "lab\u1dc9.example.test"),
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
		t.Fatalf("NEXT75 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT75 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"zulipchat:lab.example.test\n",
		"\u2913\u2913lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT75 stdin positive refused: %q", stdin)
		}
	}
}
