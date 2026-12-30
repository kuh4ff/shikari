package core

import (
	"strings"
	"testing"
)

// NEXT100 lease lane: wrapper-r68/config-r71/rate-r71/
// expansion-r63/daemon-r68/negation-r65/list-r64/
// proxy-r62/parallelism-r71/host-value-r66/header-r65/
// env-r68/URL-normalization-r63/syntax-r62/glued-long-r59/
// host-flag-r59/stdin-r65/abbrev-r71 trap refuse proof,
// positive control ke saath (evidence next100 header me).
func TestNext100TrapRefuses(t *testing.T) {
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
		"methanobacterietarium-file", "halobacterietarium-file", "thermoplasmatetarium-file",
		"crenarchaeotarium-file", "euryarchaeotarium-file", "korarchaeotarium-file",
		"thaumarchaeotarium-file", "scan-methanobacterietarium", "hunt-methanobacterietarium",
		"audit-methanobacterietarium", "sweep-methanobacterietarium", "probe-methanobacterietarium",
		"scan-halobacterietarium", "hunt-halobacterietarium", "omuragulf-cap",
		"liaodonggulf-cap", "bohaigulf-cap", "beibugulf-cap",
		"josephbonapartegulf-cap", "lombstrait-cap", "bosporusstrait-cap",
		"lazarevsea-cap", "superimposedchannel-limit", "antecedentchannel-limit",
		"consequentchannel-limit", "intermittentchannel-limit", "losingchannel-limit",
		"gainingchannel-limit", "springchannel-limit", "all-krumhornists",
		"all-heckelphoneists", "all-sarrusophoneists", "all-rothphoneists",
		"all-cuatroists", "all-jaranaists", "all-kanklesists",
		"all-cornamusaists", "all-tarogatoists", "all-flabiolists",
		"all-txistuists", "all-albokaists", "ever-patchworking",
		"never-woodcarving", "ever-shuttleweaving", "never-bobbinlacing",
		"ever-cardweaving", "never-loomweaving", "ever-sprangweaving",
		"never-tabletweaving", "thermaltransferprinting-mode", "solidinkprinting-mode",
		"waxprinting-mode", "resinprinting-mode", "solventprinting-mode",
		"latexprinting-mode", "archivalprinting-mode", "woodblockprinting-mode",
		"ecosolventprinting-mode", "flexographicprinting-mode", "krumhornists-file",
		"heckelphoneists-file", "sarrusophoneists-file", "rothphoneists-file",
		"cuatroists-file", "jaranaists-file", "kanklesists-file",
		"cornamusaists-file", "croplandlessness-routing", "vineyardlessness-routing",
		"arroyolessness-routing", "gulchlessness-routing", "uplandlessness-routing",
		"lowlandlessness-routing", "highlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--methanobacterietarium-file", "/tmp/x"),
		add(count, "--all-krumhornists"),
		add(pacing, "--ever-patchworking"))
	// Parallelism round-71: bina rate pin (8+1).
	for _, b := range []string{
		"hryvniameasure-size", "lilangenameasure-size", "hryvniameasure-count",
		"lilangenameasure-count", "dalasimeasure-count", "leonemeasure-count",
		"pesewameasure-count", "cordobameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--hryvniameasure-size", "100"))
	// Wrapper argv0 round-68 (22).
	for _, w := range []string{
		"ulyssesapp", "iawriterapp", "typoraapp",
		"marktextapp", "storytelapp", "bookbeatapp",
		"everandapp", "nextoryapp", "blinkistapp",
		"headwayapp", "shortformapp", "instareadapp",
		"bookeyapp", "megaapp", "pcloudapp",
		"syncapp", "filenapp", "wattpadapp",
		"dreameapp", "galateaapp", "radishapp",
		"tapasapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-66 value-aware (10).
	for _, s := range []string{
		"capromyidocracy", "octodontidocracy", "ctenomyidocracy",
		"abrocomidocracy", "leporidocracy", "ochotonidocracy",
		"petauridocracy", "strigidocracy", "tytonidocracy",
		"accipitridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-65 value-aware (10x2).
	for _, h := range []string{
		"Capromyidocracy", "Octodontidocracy", "Ctenomyidocracy",
		"Abrocomidocracy", "Leporidocracy", "Ochotonidocracy",
		"Petauridocracy", "Strigidocracy", "Tytonidocracy",
		"Accipitridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-68 (10).
	for _, e := range []string{
		"CAPROMYIDOCRACY", "OCTODONTIDOCRACY", "CTENOMYIDOCRACY",
		"ABROCOMIDOCRACY", "LEPORIDOCRACY", "OCHOTONIDOCRACY",
		"PETAURIDOCRACY", "STRIGIDOCRACY", "TYTONIDOCRACY",
		"ACCIPITRIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-63 (15).
	for _, u := range []string{
		"staffbaseapp:other.example.test", "workvivoapp:other.example.test", "firstupapp:other.example.test",
		"beekeeperapp:other.example.test", "flipapp:other.example.test", "blinkapp:other.example.test",
		"connecteamapp:other.example.test", "\u29af\u29afother.example.test/", "\u294a\u294aother.example.test/",
		"\u29afother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-59 (8).
	for _, tok := range []string{
		"--capromyidocracyother.example.test", "--octodontidocracyother.example.test", "--ctenomyidocracyother.example.test",
		"--abrocomidocracyother.example.test", "--leporidocracyother.example.test", "--ochotonidocracyother.example.test",
		"--petauridocracyother.example.test", "--strigidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-59 (8).
	for _, v := range []string{
		"oth\u05b2er.example.test", "oth\u05b3er.example.test", "oth\u05b4er.example.test",
		"oth\u05b5er.example.test", "oth\u05b6er.example.test", "oth\u05b7er.example.test",
		"oth\u05b8er.example.test", "oth\u05b9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-62 (23+4 shape).
	for _, s := range []string{
		"--obsequentissime-all-krumhornists", "--humillissime-all-krumhornists", "--sincerissime-all-krumhornists",
		"--benignissime-all-krumhornists", "--iucundissime-all-krumhornists", "--obsequentissime-all-gemshornists",
		"--all-krumhornists-colinsburghtown", "--all-krumhornists-lowerlargotown", "--all-krumhornists-upperlargotown",
		"--all-krumhornists-lundinlinkstown", "--all-krumhornists-tayporttown", "--all-krumhornists\u21c1",
		"--all-krumhornists\u21c2", "--all-krumhornists\u21c3", "--all-krumhornists\u21c4",
		"--all-krumhornists\u21c5", "--all-krumhornists\u21c6", "--all-krumhornists\u21c7",
		"--all-krumhornists\u21c1\u21c1", "--all-krumhornists\u21c6\u21c6", "--all-gemshornists-colinsburghtown", "--all-gemshornists\u21c1", "--all-gemshornists\u21c6",
		"--METHANOBACTERIETARIUM-FILE", "--methanobacterietarium_file",
		"---methanobacterietarium-file", "--methanobacterietarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-krumhornists"))
	// Syntax purane NEXT99 body par bhi + separator
	// NEXT99 body par (chain next100->next99 pin) (7).
	for _, s := range []string{
		"--humillissime-all-gemshornists", "--sincerissime-elusimicrobietarium-file", "--all-gemshornists-lundinlinkstown",
		"--elusimicrobietarium-file-tayporttown", "--all-gemshornists\u21c2", "--all-gemshornists\u21c3",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gemshornists"))
	// Abbrev round-71 (17+1 pacing; --all-gemshornist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--methanobacterietarium-fil", "--omuragulf-ca", "--all-krumhornist",
		"--all-gemshornist", "--croplandlessness-routin", "--krumhornists-fil",
		"--custom-capromyidocr", "--every-octodontidocr", "--foo-capromyidocr",
		"--foo-ctenomyidocr", "--foo-accipitridocr", "--foo-abrocomidocr",
		"--custom-leporidocr", "--every-ochotonidocr", "--foo-petauridocr",
		"--foo-strigidocr", "--thermaltransferprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--hryvniameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT100 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT100 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-65 (4).
	for _, stdin := range []string{
		"\u29af\u29afother.example.test/\n",
		"\u294bother.example.test/\n",
		"staffbaseapp:other.example.test\n",
		"connecteamapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT100 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-krumhornists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT100 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--hryvniameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT100 pacing trap derived a rate")
	}
}

func TestNext100PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--hryvniameasure-size", "100"),
		add(rate, "--cordobameasure-count", "100"),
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
		add(rate, "--foo-capromyidocracy", "lab.example.test"),
		add(rate, "--foo-accipitridocracy", "127.0.0.1"),
		add(rate, "--foo-strigidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Capromyidocracy: lab.example.test"),
		add(rate, "-H", "X-Accipitridocracy: 127.0.0.1"),
		add(rate, "FOO_CAPROMYIDOCRACY=lab.example.test"),
		add(rate, "FOO_ACCIPITRIDOCRACY=127.0.0.1"),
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
		add(rate, "staffbaseapp:lab.example.test"),
		add(rate, "\u29af\u29aflab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05b2b.example.test"),
		add(rate, "--host", "lab\u05b3.example.test"),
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
		t.Fatalf("NEXT100 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT100 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"staffbaseapp:lab.example.test\n",
		"\u29af\u29aflab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT100 stdin positive refused: %q", stdin)
		}
	}
}
