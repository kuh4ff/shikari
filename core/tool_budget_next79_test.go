package core

import (
	"strings"
	"testing"
)

// NEXT79 lease lane: wrapper-r47/config-r50/rate-r50/
// expansion-r42/daemon-r47/negation-r44/list-r43/
// proxy-r41/parallelism-r50/host-value-r45/header-r44/
// env-r47/URL-normalization-r42/syntax-r41/glued-long-r38/
// host-flag-r38/stdin-r44/abbrev-r50 trap refuse proof,
// positive control ke saath (evidence next79 header me).
func TestNext79TrapRefuses(t *testing.T) {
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
		"salamandrarium-file", "axolotlarium-file", "caecilianarium-file",
		"sirenarium-file", "amphiumarium-file", "proteusarium-file",
		"geckonarium-file", "scan-salamandrarium", "hunt-salamandrarium",
		"audit-salamandrarium", "sweep-salamandrarium", "probe-salamandrarium",
		"scan-axolotlarium", "hunt-axolotlarium", "balisea-cap",
		"sawusea-cap", "mollucasea-cap", "natunasea-cap",
		"camotessea-cap", "samarsea-cap", "tablassea-cap",
		"setoinlandsea-cap", "karimatastrait-limit", "lombokstrait-limit",
		"balistrait-limit", "alasstrait-limit", "wetarstrait-limit",
		"bristolchannel-limit", "morayfirth-limit", "all-mbiraists",
		"all-taikoists", "all-kulintangists", "all-neyists",
		"all-dudukists", "all-zurnaists", "all-dafists",
		"all-tombakists", "all-setarists", "all-kamanchehists",
		"all-cornetists", "all-euphoniumists", "never-sawing",
		"ever-drilling", "never-chiseling", "ever-planing",
		"never-carving", "ever-whittling", "never-turning",
		"ever-boring", "creasing-mode", "slumping-mode",
		"foiling-mode", "diecutting-mode", "scoring-mode",
		"marvering-mode", "lampworking-mode", "flameworking-mode",
		"enameling-mode", "patinating-mode", "mbiraists-file",
		"taikoists-file", "kulintangists-file", "neyists-file",
		"dudukists-file", "zurnaists-file", "dafists-file",
		"tombakists-file", "restlessness-routing", "motionlessness-routing",
		"formlessness-routing", "shapelessness-routing", "colourlessness-routing",
		"weightlessness-routing", "timelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--salamandrarium-file", "/tmp/x"),
		add(count, "--all-mbiraists"),
		add(pacing, "--never-sawing"))
	// Parallelism round-50: bina rate pin (8+1).
	for _, b := range []string{
		"unciameasure-size", "sextansmeasure-size", "unciameasure-count",
		"sextansmeasure-count", "dodransmeasure-count", "deunxmeasure-count",
		"triensmeasure-count", "quadransmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--unciameasure-size", "100"))
	// Wrapper argv0 round-47 (22).
	for _, w := range []string{
		"shopifyplus", "magentoapp", "woocommerce",
		"prestashopapp", "opencartapp", "bigcommerce",
		"squarespaceapp", "wixsiteapp", "webflowapp",
		"drupalapp", "joomlaapp", "ghostcms",
		"strapicms", "contentfulcms", "sanitycms",
		"kajabiapp", "teachableapp", "thinkificapp",
		"podiaapp", "gumroadapp", "chargebeeapp",
		"recurlyapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-45 value-aware (10).
	for _, s := range []string{
		"araneocracy", "hemipterocracy", "neuropterocracy",
		"trichopterocracy", "ephemeropterocracy", "odonatocracy",
		"dictyopterocracy", "phasmidocracy", "mantodeocracy",
		"dermapterocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-44 value-aware (10x2).
	for _, h := range []string{
		"Araneocracy", "Hemipterocracy", "Neuropterocracy",
		"Trichopterocracy", "Ephemeropterocracy", "Odonatocracy",
		"Dictyopterocracy", "Phasmidocracy", "Mantodeocracy",
		"Dermapterocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-47 (10).
	for _, e := range []string{
		"ARANEOCRACY", "HEMIPTEROCRACY", "NEUROPTEROCRACY",
		"TRICHOPTEROCRACY", "EPHEMEROPTEROCRACY", "ODONATOCRACY",
		"DICTYOPTEROCRACY", "PHASMIDOCRACY", "MANTODEOCRACY",
		"DERMAPTEROCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-42 (15).
	for _, u := range []string{
		"gotosocialapp:other.example.test", "akkomaapp:other.example.test", "sharkeyapp:other.example.test",
		"calckeyapp:other.example.test", "firefishapp:other.example.test", "iceshrimpapp:other.example.test",
		"catodonapp:other.example.test", "\u292b\u292bother.example.test/", "\u292c\u292cother.example.test/",
		"\u292bother.example.test/", "\u292cother.example.test/", "\u292dother.example.test/",
		"\u292eother.example.test/", "\u292fother.example.test/", "\u2930other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-38 (8).
	for _, tok := range []string{
		"--araneocracyother.example.test", "--hemipterocracyother.example.test", "--neuropterocracyother.example.test",
		"--trichopterocracyother.example.test", "--ephemeropterocracyother.example.test", "--odonatocracyother.example.test",
		"--dictyopterocracyother.example.test", "--phasmidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-38 (8).
	for _, v := range []string{
		"oth\u1de8er.example.test", "oth\u1de9er.example.test", "oth\u1deaer.example.test",
		"oth\u1deber.example.test", "oth\u1decer.example.test", "oth\u1deder.example.test",
		"oth\u1deeer.example.test", "oth\u1defer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-41 (23+4 shape).
	for _, s := range []string{
		"--celerrime-all-mbiraists", "--acerrime-all-mbiraists", "--integerrime-all-mbiraists",
		"--miserrime-all-mbiraists", "--pulcherrime-all-mbiraists", "--celerrime-all-celloists",
		"--all-mbiraists-aberdare", "--all-mbiraists-merthyrtydfil", "--all-mbiraists-pontypridd",
		"--all-mbiraists-bridgendtown", "--all-mbiraists-llanelli", "--all-mbiraists\u2e00",
		"--all-mbiraists\u2e01", "--all-mbiraists\u2e02", "--all-mbiraists\u2e03",
		"--all-mbiraists\u2e04", "--all-mbiraists\u2e05", "--all-mbiraists\u2e06",
		"--all-mbiraists\u2e00\u2e00", "--all-mbiraists\u2e05\u2e05", "--all-celloists-aberdare", "--all-celloists\u2e00", "--all-celloists\u2e05",
		"--SALAMANDRARIUM-FILE", "--salamandrarium_file",
		"---salamandrarium-file", "--salamandrarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-mbiraists"))
	// Syntax purane NEXT78 body par bhi + separator
	// NEXT78 body par (chain next79->next78 pin) (7).
	for _, s := range []string{
		"--acerrime-all-celloists", "--integerrime-testudinarium-file", "--all-celloists-bridgendtown",
		"--testudinarium-file-llanelli", "--all-celloists\u2e01", "--all-celloists\u2e02",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-celloists"))
	// Abbrev round-50 (17+1 pacing; --all-celloist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--salamandrarium-fil", "--balisea-ca", "--all-mbiraist",
		"--all-celloist", "--restlessness-routin", "--mbiraists-fil",
		"--custom-araneocr", "--every-hemiptero", "--foo-araneocr",
		"--foo-neuroptero", "--foo-dermaptero", "--foo-trichoptero",
		"--custom-ephemeroptero", "--every-odonatocr", "--foo-dictyoptero",
		"--foo-phasmidocr", "--creasing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--unciameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT79 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT79 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-44 (4).
	for _, stdin := range []string{
		"\u292b\u292bother.example.test/\n",
		"\u292dother.example.test/\n",
		"gotosocialapp:other.example.test\n",
		"catodonapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT79 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-mbiraists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT79 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--unciameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT79 pacing trap derived a rate")
	}
}

func TestNext79PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--unciameasure-size", "100"),
		add(rate, "--quadransmeasure-count", "100"),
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
		add(rate, "--foo-araneocracy", "lab.example.test"),
		add(rate, "--foo-dermapterocracy", "127.0.0.1"),
		add(rate, "--foo-phasmidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Araneocracy: lab.example.test"),
		add(rate, "-H", "X-Dermapterocracy: 127.0.0.1"),
		add(rate, "FOO_ARANEOCRACY=lab.example.test"),
		add(rate, "FOO_DERMAPTEROCRACY=127.0.0.1"),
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
		add(rate, "gotosocialapp:lab.example.test"),
		add(rate, "\u292b\u292blab.example.test/"),
		add(rate, "\u292dlab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1de8b.example.test"),
		add(rate, "--host", "lab\u1de9.example.test"),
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
		t.Fatalf("NEXT79 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT79 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"gotosocialapp:lab.example.test\n",
		"\u292b\u292blab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT79 stdin positive refused: %q", stdin)
		}
	}
}
