package core

import (
	"strings"
	"testing"
)

// NEXT85 lease lane: wrapper-r53/config-r56/rate-r56/
// expansion-r48/daemon-r53/negation-r50/list-r49/
// proxy-r47/parallelism-r56/host-value-r51/header-r50/
// env-r53/URL-normalization-r48/syntax-r47/glued-long-r44/
// host-flag-r44/stdin-r50/abbrev-r56 trap refuse proof,
// positive control ke saath (evidence next85 header me).
func TestNext85TrapRefuses(t *testing.T) {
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
		"mantisarium-file", "termitarium-file", "cockroacharium-file",
		"ladybugarium-file", "dragonflyarium-file", "fireflyarium-file",
		"earwigarium-file", "scan-mantisarium", "hunt-mantisarium",
		"audit-mantisarium", "sweep-mantisarium", "probe-mantisarium",
		"scan-termitarium", "hunt-termitarium", "urabagulf-cap",
		"pariagulf-cap", "cariacogulf-cap", "sanblasgulf-cap",
		"mosquitosgulf-cap", "cambaygulf-cap", "kachchhgulf-cap",
		"guayaquilgulf-cap", "portchannel-limit", "baychannel-limit",
		"riverchannel-limit", "soundchannel-limit", "straitchannel-limit",
		"inletchannel-limit", "outletchannel-limit", "all-pipaists",
		"all-bawuists", "all-khuuchirists", "all-yatgaists",
		"all-limbeists", "all-everbureists", "all-yochinists",
		"all-tsugaruists", "all-sanshinists", "all-ryutekiists",
		"all-shoists", "all-hichirikiists", "ever-shaping",
		"never-centering", "ever-trimming", "never-whetting",
		"never-facing", "ever-parting", "never-grooving",
		"never-drilling", "burinengraving-mode", "rouletteengraving-mode",
		"photopolymerprinting-mode", "solarplateprinting-mode", "waterlesslithographing-mode",
		"mokulitoprinting-mode", "gyotakuprinting-mode", "viscosityprinting-mode",
		"mezzotintengraving-mode", "drypointengraving-mode", "pipaists-file",
		"bawuists-file", "khuuchirists-file", "yatgaists-file",
		"limbeists-file", "everbureists-file", "yochinists-file",
		"tsugaruists-file", "rootlessness-routing", "borderlessness-routing",
		"statelessness-routing", "classlessness-routing", "spacelessness-routing",
		"placelessness-routing", "songlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--mantisarium-file", "/tmp/x"),
		add(count, "--all-pipaists"),
		add(pacing, "--ever-shaping"))
	// Parallelism round-56: bina rate pin (8+1).
	for _, b := range []string{
		"tetradrachmmeasure-size", "didrachmmeasure-size", "tetradrachmmeasure-count",
		"didrachmmeasure-count", "cistophorusmeasure-count", "denariusmeasure-count",
		"sestertiusmeasure-count", "aureusmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--tetradrachmmeasure-size", "100"))
	// Wrapper argv0 round-53 (22).
	for _, w := range []string{
		"orcaapp", "scoutappmapp", "elasticapmapp",
		"crowdstrikeapp", "sentineloneapp", "carbonblackapp",
		"cylanceapp", "sophosapp", "trendmicroapp",
		"mcafeeapp", "symantecapp", "kasperskyapp",
		"bitdefenderapp", "esetapp", "avastapp",
		"avgapp", "malwarebytesapp", "huntressapp",
		"expelapp", "arcticwolfapp", "redcanaryapp",
		"secureworksapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-51 value-aware (10).
	for _, s := range []string{
		"heterocephalocracy", "bathyergocracy", "spalacocracy",
		"rhizomyocracy", "ctenomyocracy", "octodontocracy",
		"echimyocracy", "capromyocracy", "caviocracy",
		"dasyproctocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-50 value-aware (10x2).
	for _, h := range []string{
		"Heterocephalocracy", "Bathyergocracy", "Spalacocracy",
		"Rhizomyocracy", "Ctenomyocracy", "Octodontocracy",
		"Echimyocracy", "Capromyocracy", "Caviocracy",
		"Dasyproctocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-53 (10).
	for _, e := range []string{
		"HETEROCEPHALOCRACY", "BATHYERGOCRACY", "SPALACOCRACY",
		"RHIZOMYOCRACY", "CTENOMYOCRACY", "OCTODONTOCRACY",
		"ECHIMYOCRACY", "CAPROMYOCRACY", "CAVIOCRACY",
		"DASYPROCTOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-48 (15).
	for _, u := range []string{
		"sessionchatapp:other.example.test", "threemachatapp:other.example.test", "wickrchatapp:other.example.test",
		"jamichatapp:other.example.test", "briarchatapp:other.example.test", "quietchatapp:other.example.test",
		"statuschatapp:other.example.test", "\u294F\u294Fother.example.test/", "\u294a\u294aother.example.test/",
		"\u294Fother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-44 (8).
	for _, tok := range []string{
		"--heterocephalocracyother.example.test", "--bathyergocracyother.example.test", "--spalacocracyother.example.test",
		"--rhizomyocracyother.example.test", "--ctenomyocracyother.example.test", "--octodontocracyother.example.test",
		"--echimyocracyother.example.test", "--capromyocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-44 (8).
	for _, v := range []string{
		"oth\u0318er.example.test", "oth\u0319er.example.test", "oth\u031Aer.example.test",
		"oth\u031Ber.example.test", "oth\u031Cer.example.test", "oth\u031Der.example.test",
		"oth\u031Eer.example.test", "oth\u031Fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-47 (23+4 shape).
	for _, s := range []string{
		"--doctissime-all-pipaists", "--sapientissime-all-pipaists", "--prudentissime-all-pipaists",
		"--clarissime-all-pipaists", "--splendidissime-all-pipaists", "--doctissime-all-lyraists",
		"--all-pipaists-coatbridgetown", "--all-pipaists-airdrietown", "--all-pipaists-motherwelltown",
		"--all-pipaists-hamiltontown", "--all-pipaists-kilmarnocktown", "--all-pipaists\u2056",
		"--all-pipaists\u2057", "--all-pipaists\u205a", "--all-pipaists\u205b",
		"--all-pipaists\u205c", "--all-pipaists\u205d", "--all-pipaists\u205e",
		"--all-pipaists\u2056\u2056", "--all-pipaists\u205d\u205d", "--all-lyraists-coatbridgetown", "--all-lyraists\u2056", "--all-lyraists\u205d",
		"--MANTISARIUM-FILE", "--mantisarium_file",
		"---mantisarium-file", "--mantisarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-pipaists"))
	// Syntax purane NEXT84 body par bhi + separator
	// NEXT84 body par (chain next85->next84 pin) (7).
	for _, s := range []string{
		"--sapientissime-all-lyraists", "--prudentissime-slugarium-file", "--all-lyraists-hamiltontown",
		"--slugarium-file-kilmarnocktown", "--all-lyraists\u2057", "--all-lyraists\u205a",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-lyraists"))
	// Abbrev round-56 (17+1 pacing; --all-lyraist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--mantisarium-fil", "--urabagulf-ca", "--all-pipaist",
		"--all-lyraist", "--rootlessness-routin", "--pipaists-fil",
		"--custom-heterocephalocr", "--every-bathyergocr", "--foo-heterocephalocr",
		"--foo-spalacocr", "--foo-dasyproctocr", "--foo-rhizomyocr",
		"--custom-ctenomyocr", "--every-octodontocr", "--foo-echimyocr",
		"--foo-capromyocr", "--burinengraving-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--tetradrachmmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT85 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT85 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-50 (4).
	for _, stdin := range []string{
		"\u294F\u294Fother.example.test/\n",
		"\u294bother.example.test/\n",
		"sessionchatapp:other.example.test\n",
		"statuschatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT85 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-pipaists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT85 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--tetradrachmmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT85 pacing trap derived a rate")
	}
}

func TestNext85PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--tetradrachmmeasure-size", "100"),
		add(rate, "--aureusmeasure-count", "100"),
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
		add(rate, "--foo-heterocephalocracy", "lab.example.test"),
		add(rate, "--foo-dasyproctocracy", "127.0.0.1"),
		add(rate, "--foo-capromyocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Heterocephalocracy: lab.example.test"),
		add(rate, "-H", "X-Dasyproctocracy: 127.0.0.1"),
		add(rate, "FOO_HETEROCEPHALOCRACY=lab.example.test"),
		add(rate, "FOO_DASYPROCTOCRACY=127.0.0.1"),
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
		add(rate, "sessionchatapp:lab.example.test"),
		add(rate, "\u294F\u294Flab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0318b.example.test"),
		add(rate, "--host", "lab\u0319.example.test"),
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
		t.Fatalf("NEXT85 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT85 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"sessionchatapp:lab.example.test\n",
		"\u294F\u294Flab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT85 stdin positive refused: %q", stdin)
		}
	}
}
