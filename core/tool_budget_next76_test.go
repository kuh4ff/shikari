package core

import (
	"strings"
	"testing"
)

// NEXT76 lease lane: wrapper-r44/config-r47/rate-r47/
// expansion-r39/daemon-r44/negation-r41/list-r40/
// proxy-r38/parallelism-r47/host-value-r42/header-r41/
// env-r44/URL-normalization-r39/syntax-r38/glued-long-r35/
// host-flag-r35/stdin-r41/abbrev-r47 trap refuse proof,
// positive control ke saath (evidence next76 header me).
func TestNext76TrapRefuses(t *testing.T) {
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
		"lepidopterarium-file", "coleopterarium-file", "hymenopterarium-file",
		"dipterarium-file", "orthopterarium-file", "hemipterarium-file",
		"neuropterarium-file", "scan-lepidopterarium", "hunt-lepidopterarium",
		"audit-lepidopterarium", "sweep-lepidopterarium", "probe-lepidopterarium",
		"scan-coleopterarium", "hunt-coleopterarium", "philippinesea-cap",
		"coralsea-cap", "arabiansea-cap", "andamansea-cap",
		"labradorsea-cap", "scotiasea-cap", "weddellsea-cap",
		"rosssea-cap", "bosphorustrait-limit", "dardanellesstrait-limit",
		"kerchstrait-limit", "beringstrait-limit", "floridastrait-limit",
		"yucatanstrait-limit", "babmandebstrait-limit", "all-erhuists",
		"all-guzhengists", "all-yangqinists", "all-diziists",
		"all-xiaoists", "all-hulusiists", "all-suonaists",
		"all-shengists", "all-liuqinists", "all-sanxianists",
		"all-matouqinists", "all-zhongruanists", "never-peening",
		"ever-lapping", "never-honing", "ever-broaching",
		"never-reaming", "ever-knurling", "never-swaging",
		"ever-sintering", "wedging-mode", "centering-mode",
		"bisquing-mode", "rakuing-mode", "saggaring-mode",
		"jiggering-mode", "jollying-mode", "slabbing-mode",
		"coiling-mode", "pinching-mode", "erhuists-file",
		"guzhengists-file", "yangqinists-file", "diziists-file",
		"xiaoists-file", "hulusiists-file", "suonaists-file",
		"shengists-file", "moonlightlessness-routing", "daylightlessness-routing",
		"candlelightlessness-routing", "firelightlessness-routing", "lamplightlessness-routing",
		"torchlightlessness-routing", "starlightlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--lepidopterarium-file", "/tmp/x"),
		add(count, "--all-erhuists"),
		add(pacing, "--never-peening"))
	// Parallelism round-47: bina rate pin (8+1).
	for _, b := range []string{
		"stadionmeasure-size", "plethronmeasure-size", "stadionmeasure-count",
		"plethronmeasure-count", "orgyiameasure-count", "daktylosmeasure-count",
		"spithamemeasure-count", "pygonmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--stadionmeasure-size", "100"))
	// Wrapper argv0 round-44 (22).
	for _, w := range []string{
		"gustopayroll", "ripplingpay", "bamboohrm",
		"workdayhcm", "adpworkforce", "paychexflex",
		"paycomapp", "ukgready", "ceridiandayforce",
		"deelpeople", "remotepeople", "personiohr",
		"hibobhr", "latticepeople", "cultureampapp",
		"leverhire", "greenhousehire", "workablehire",
		"smartrecruit", "icimshire", "taleohire",
		"successfactor",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-42 value-aware (10).
	for _, s := range []string{
		"electrocracy", "magnetocracy", "hygrocracy",
		"nyctocracy", "iatrocracy", "xylocracy",
		"carpocracy", "arachnocracy", "molluscocracy",
		"echinocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-41 value-aware (10x2).
	for _, h := range []string{
		"Electrocracy", "Magnetocracy", "Hygrocracy",
		"Nyctocracy", "Iatrocracy", "Xylocracy",
		"Carpocracy", "Arachnocracy", "Molluscocracy",
		"Echinocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-44 (10).
	for _, e := range []string{
		"ELECTROCRACY", "MAGNETOCRACY", "HYGROCRACY",
		"NYCTOCRACY", "IATROCRACY", "XYLOCRACY",
		"CARPOCRACY", "ARACHNOCRACY", "MOLLUSCOCRACY",
		"ECHINOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-39 (15).
	for _, u := range []string{
		"toxchat:other.example.test", "jamiapp:other.example.test", "threemaapp:other.example.test",
		"wickrapp:other.example.test", "wirechat:other.example.test", "signalchat:other.example.test",
		"telegramchat:other.example.test", "\u2919\u2919other.example.test/", "\u291a\u291aother.example.test/",
		"\u2919other.example.test/", "\u291aother.example.test/", "\u291bother.example.test/",
		"\u291cother.example.test/", "\u291dother.example.test/", "\u291eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-35 (8).
	for _, tok := range []string{
		"--electrocracyother.example.test", "--magnetocracyother.example.test", "--hygrocracyother.example.test",
		"--nyctocracyother.example.test", "--iatrocracyother.example.test", "--xylocracyother.example.test",
		"--carpocracyother.example.test", "--arachnocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-35 (8).
	for _, v := range []string{
		"oth\u1dd0er.example.test", "oth\u1dd1er.example.test", "oth\u1dd2er.example.test",
		"oth\u1dd3er.example.test", "oth\u1dd4er.example.test", "oth\u1dd5er.example.test",
		"oth\u1dd6er.example.test", "oth\u1dd7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-38 (23+4 shape).
	for _, s := range []string{
		"--asperrimi-all-erhuists", "--creberrimi-all-erhuists", "--saluberrimi-all-erhuists",
		"--celeberrimi-all-erhuists", "--liberrimi-all-erhuists", "--asperrimi-all-kotoists",
		"--all-erhuists-llangefni", "--all-erhuists-pwllheli", "--all-erhuists-machynlleth",
		"--all-erhuists-dolgellau", "--all-erhuists-betwsycoed", "--all-erhuists\u2e45",
		"--all-erhuists\u2e46", "--all-erhuists\u2e47", "--all-erhuists\u2e48",
		"--all-erhuists\u2e49", "--all-erhuists\u2e4b", "--all-erhuists\u2e4c",
		"--all-erhuists\u2e45\u2e45", "--all-erhuists\u2e4b\u2e4b", "--all-kotoists-llangefni", "--all-kotoists\u2e45", "--all-kotoists\u2e4b",
		"--LEPIDOPTERARIUM-FILE", "--lepidopterarium_file",
		"---lepidopterarium-file", "--lepidopterarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-erhuists"))
	// Syntax purane NEXT75 body par bhi + separator
	// NEXT75 body par (chain next76->next75 pin) (7).
	for _, s := range []string{
		"--creberrimi-all-kotoists", "--saluberrimi-ranarium-file", "--all-kotoists-dolgellau",
		"--ranarium-file-betwsycoed", "--all-kotoists\u2e46", "--all-kotoists\u2e47",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kotoists"))
	// Abbrev round-47 (17+1 pacing; --all-kotoist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--lepidopterarium-fil", "--philippinesea-ca", "--all-erhuist",
		"--all-kotoist", "--moonlightlessness-routin", "--erhuists-fil",
		"--custom-electrocr", "--every-magneto", "--foo-electrocr",
		"--foo-hygrocr", "--foo-echinoc", "--foo-nyctocr",
		"--custom-iatrocr", "--every-xylocra", "--foo-carpocr",
		"--foo-arachno", "--wedging-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--stadionmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT76 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT76 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-41 (4).
	for _, stdin := range []string{
		"\u2919\u2919other.example.test/\n",
		"\u291bother.example.test/\n",
		"toxchat:other.example.test\n",
		"telegramchat:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT76 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-erhuists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT76 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--stadionmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT76 pacing trap derived a rate")
	}
}

func TestNext76PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--stadionmeasure-size", "100"),
		add(rate, "--pygonmeasure-count", "100"),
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
		add(rate, "--foo-electrocracy", "lab.example.test"),
		add(rate, "--foo-echinocracy", "127.0.0.1"),
		add(rate, "--foo-arachnocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Electrocracy: lab.example.test"),
		add(rate, "-H", "X-Echinocracy: 127.0.0.1"),
		add(rate, "FOO_ELECTROCRACY=lab.example.test"),
		add(rate, "FOO_ECHINOCRACY=127.0.0.1"),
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
		add(rate, "toxchat:lab.example.test"),
		add(rate, "\u2919\u2919lab.example.test/"),
		add(rate, "\u291blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1dd0b.example.test"),
		add(rate, "--host", "lab\u1dd1.example.test"),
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
		t.Fatalf("NEXT76 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT76 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"toxchat:lab.example.test\n",
		"\u2919\u2919lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT76 stdin positive refused: %q", stdin)
		}
	}
}
