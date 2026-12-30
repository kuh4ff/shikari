package core

import (
	"strings"
	"testing"
)

// NEXT74 lease lane: wrapper-r42/config-r45/rate-r45/
// expansion-r37/daemon-r42/negation-r39/list-r38/
// proxy-r36/parallelism-r45/host-value-r40/header-r39/
// env-r42/URL-normalization-r37/syntax-r36/glued-long-r33/
// host-flag-r33/stdin-r39/abbrev-r45 trap refuse proof,
// positive control ke saath (evidence next74 header me).
func TestNext74TrapRefuses(t *testing.T) {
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
		"formicarium-file", "apiarium-file", "rosarium-file",
		"topiarium-file", "fungarium-file", "xylarium-file",
		"solarium-file", "scan-formicarium", "hunt-formicarium",
		"audit-formicarium", "sweep-formicarium", "probe-formicarium",
		"scan-apiarium", "hunt-apiarium", "northsea-cap",
		"irishsea-cap", "celticsea-cap", "beaufortsea-cap",
		"chukchisea-cap", "beringsea-cap", "okhotsksea-cap",
		"yellowsea-cap", "davisstrait-limit", "denmarkstrait-limit",
		"taiwanstrait-limit", "luzonstrait-limit", "messinastrait-limit",
		"bonifaciostrait-limit", "otrantostrait-limit", "all-gusliists",
		"all-kokleists", "all-cimbalomists", "all-psalteryists",
		"all-banduraists", "all-kobzaists", "all-torbanists",
		"all-vielleists", "all-rebecists", "all-ukuleleists",
		"all-hurdygurdyists", "all-shakuhachiists", "ever-calorizing",
		"always-boronizing", "never-siliconizing", "ever-electropolishing",
		"never-zincplating", "ever-tinplating", "never-cadmiumplating",
		"ever-chromeplating", "retting-mode", "scutching-mode",
		"ginning-mode", "raising-mode", "darning-mode",
		"warping-mode", "denting-mode", "reeding-mode",
		"shedding-mode", "cropping-mode", "gusliists-file",
		"kokleists-file", "cimbalomists-file", "psalteryists-file",
		"banduraists-file", "kobzaists-file", "torbanists-file",
		"vielleists-file", "mistlessness-routing", "foglessness-routing",
		"haillessness-routing", "sleetlessness-routing", "thunderlessness-routing",
		"lightninglessness-routing", "dewlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--formicarium-file", "/tmp/x"),
		add(count, "--all-gusliists"),
		add(pacing, "--ever-calorizing"))
	// Parallelism round-45: bina rate pin (8+1).
	for _, b := range []string{
		"bathmeasure-size", "hinmeasure-size", "bathmeasure-count",
		"hinmeasure-count", "kabmeasure-count", "seahmeasure-count",
		"logmeasure-count", "omermeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--bathmeasure-size", "100"))
	// Wrapper argv0 round-42 (22).
	for _, w := range []string{
		"teamgantt", "ganttpro", "liquidplanner",
		"celoxis", "scoro", "workzone",
		"redmine", "openproject", "taigaio",
		"heightapp", "motionapp", "sunsama",
		"akiflow", "reclaimai", "clockwise",
		"fellowapp", "fireflies", "otterai",
		"grainapp", "fathomapp", "linearapp",
		"planeapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-40 value-aware (10).
	for _, s := range []string{
		"cuprocracy", "stannocracy", "plumbocracy",
		"hippocracy", "cynocracy", "felinocracy",
		"avicracy", "piscicracy", "entomocracy",
		"myrmecocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-39 value-aware (10x2).
	for _, h := range []string{
		"Cuprocracy", "Stannocracy", "Plumbocracy",
		"Hippocracy", "Cynocracy", "Felinocracy",
		"Avicracy", "Piscicracy", "Entomocracy",
		"Myrmecocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-42 (10).
	for _, e := range []string{
		"CUPROCRACY", "STANNOCRACY", "PLUMBOCRACY",
		"HIPPOCRACY", "CYNOCRACY", "FELINOCRACY",
		"AVICRACY", "PISCICRACY", "ENTOMOCRACY",
		"MYRMECOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-37 (15).
	for _, u := range []string{
		"fediblog:other.example.test", "movim:other.example.test", "rebased:other.example.test",
		"soapbox:other.example.test", "glitchsoc:other.example.test", "forkiverse:other.example.test",
		"bridgyfed:other.example.test", "\u290d\u290dother.example.test/", "\u290e\u290eother.example.test/",
		"\u290dother.example.test/", "\u290eother.example.test/", "\u290fother.example.test/",
		"\u2910other.example.test/", "\u2911other.example.test/", "\u2912other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-33 (8).
	for _, tok := range []string{
		"--cuprocracyother.example.test", "--stannocracyother.example.test", "--plumbocracyother.example.test",
		"--hippocracyother.example.test", "--cynocracyother.example.test", "--felinocracyother.example.test",
		"--avicracyother.example.test", "--piscicracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-33 (8).
	for _, v := range []string{
		"oth\u1dc0er.example.test", "oth\u1dc1er.example.test", "oth\u1dc2er.example.test",
		"oth\u1dc3er.example.test", "oth\u1dc4er.example.test", "oth\u1dc5er.example.test",
		"oth\u1dc6er.example.test", "oth\u1dc7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-36 (23+4 shape).
	for _, s := range []string{
		"--pulcherrimi-all-gusliists", "--acerrimi-all-gusliists", "--miserrimi-all-gusliists",
		"--integerrimi-all-gusliists", "--novissimi-all-gusliists", "--pulcherrimi-all-kethukists",
		"--all-gusliists-cwmnant", "--all-gusliists-afonwy", "--all-gusliists-llynfan",
		"--all-gusliists-rhosyn", "--all-gusliists-glenmore", "--all-gusliists\u2e37",
		"--all-gusliists\u2e38", "--all-gusliists\u2e39", "--all-gusliists\u2e3a",
		"--all-gusliists\u2e3b", "--all-gusliists\u2e3c", "--all-gusliists\u2e3d",
		"--all-gusliists\u2e37\u2e37", "--all-gusliists\u2e3c\u2e3c", "--all-kethukists-cwmnant", "--all-kethukists\u2e37", "--all-kethukists\u2e3c",
		"--FORMICARIUM-FILE", "--formicarium_file",
		"---formicarium-file", "--formicarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gusliists"))
	// Syntax purane NEXT73 body par bhi + separator
	// NEXT73 body par (chain next74->next73 pin) (7).
	for _, s := range []string{
		"--acerrimi-all-kethukists", "--miserrimi-frigidarium-file", "--all-kethukists-rhosyn",
		"--frigidarium-file-glenmore", "--all-kethukists\u2e38", "--all-kethukists\u2e39",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kethukists"))
	// Abbrev round-45 (17+1 pacing; --all-kethukist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--formicarium-fil", "--northsea-ca", "--all-gusliist",
		"--all-kethukist", "--mistlessness-routin", "--gusliists-fil",
		"--custom-cuproc", "--every-stannoc", "--foo-cuproc",
		"--foo-plumboc", "--foo-myrmecoc", "--foo-hippoc",
		"--custom-cynoc", "--every-felinoc", "--foo-avicrac",
		"--foo-piscic", "--retting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--bathmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT74 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT74 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-39 (4).
	for _, stdin := range []string{
		"\u290d\u290dother.example.test/\n",
		"\u290fother.example.test/\n",
		"fediblog:other.example.test\n",
		"bridgyfed:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT74 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-gusliists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT74 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--bathmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT74 pacing trap derived a rate")
	}
}

func TestNext74PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--bathmeasure-size", "100"),
		add(rate, "--omermeasure-count", "100"),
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
		add(rate, "--foo-cuprocracy", "lab.example.test"),
		add(rate, "--foo-myrmecocracy", "127.0.0.1"),
		add(rate, "--foo-piscicracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Cuprocracy: lab.example.test"),
		add(rate, "-H", "X-Myrmecocracy: 127.0.0.1"),
		add(rate, "FOO_CUPROCRACY=lab.example.test"),
		add(rate, "FOO_MYRMECOCRACY=127.0.0.1"),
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
		add(rate, "fediblog:lab.example.test"),
		add(rate, "\u290d\u290dlab.example.test/"),
		add(rate, "\u290flab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1dc0b.example.test"),
		add(rate, "--host", "lab\u1dc1.example.test"),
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
		t.Fatalf("NEXT74 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT74 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"fediblog:lab.example.test\n",
		"\u290d\u290dlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT74 stdin positive refused: %q", stdin)
		}
	}
}
