package core

import (
	"strings"
	"testing"
)

// NEXT105 lease lane: wrapper-r73/config-r76/rate-r76/
// expansion-r68/daemon-r73/negation-r70/list-r69/
// proxy-r67/parallelism-r76/host-value-r71/header-r70/
// env-r73/URL-normalization-r68/syntax-r67/glued-long-r64/
// host-flag-r64/stdin-r70/abbrev-r76 trap refuse proof,
// positive control ke saath (evidence next105 header me).
func TestNext105TrapRefuses(t *testing.T) {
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
		"nottarchaeotarium-file", "vorarchaeotarium-file", "synarchaeotarium-file",
		"linarchaeotarium-file", "gnaarchaeotarium-file", "fullaarchaeotarium-file",
		"sagaarchaeotarium-file", "scan-nottarchaeotarium", "hunt-nottarchaeotarium",
		"audit-nottarchaeotarium", "sweep-nottarchaeotarium", "probe-nottarchaeotarium",
		"scan-vorarchaeotarium", "hunt-vorarchaeotarium", "colvillestrait-cap",
		"georgiastrait-cap", "irbestrait-cap", "puysegurstrait-cap",
		"peelstrait-cap", "lancasterstrait-cap", "jonesstrait-cap",
		"cardiganstrait-cap", "splaychannel-limit", "sloughchannel-limit",
		"bayouchannel-limit", "lagoonchannel-limit", "marshchannel-limit",
		"fenchannel-limit", "bogchannel-limit", "all-ektantriists",
		"all-tumbakists", "all-duffists", "all-kamaychaists",
		"all-ravanhattaists", "all-muraliists", "all-kuzhalists",
		"all-kombuists", "all-thimilaists", "all-sipsiists",
		"all-bodhranists", "all-congaists", "ever-marbling",
		"never-rustdyeing", "ever-icedyeing", "ever-looping",
		"ever-solardyeing", "never-bundledyeing", "ever-resistdyeing",
		"ever-overdyeing", "warliprinting-mode", "gondprinting-mode",
		"kalighatprinting-mode", "phadprinting-mode", "bhilprinting-mode",
		"sauraprinting-mode", "kurumbaprinting-mode", "cheriyalprinting-mode",
		"nakashiprinting-mode", "patuaprinting-mode", "ektantriists-file",
		"tumbakists-file", "duffists-file", "kamaychaists-file",
		"ravanhattaists-file", "muraliists-file", "kuzhalists-file",
		"kombuists-file", "prairielandlessness-routing", "desertlandlessness-routing",
		"oasislandlessness-routing", "canyonlandlessness-routing", "tundralandlessness-routing",
		"taigalandlessness-routing", "junglelandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--nottarchaeotarium-file", "/tmp/x"),
		add(count, "--all-ektantriists"),
		add(pacing, "--ever-marbling"))
	// Parallelism round-76: bina rate pin (8+1).
	for _, b := range []string{
		"lotimeasure-size", "lilangenimeasure-size", "lotimeasure-count",
		"lilangenimeasure-count", "pfennigmeasure-count", "hellermeasure-count",
		"testonmeasure-count", "ecumeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--lotimeasure-size", "100"))
	// Wrapper argv0 round-73 (22).
	for _, w := range []string{
		"buzzsproutapp", "transistorapp", "captivateapp",
		"podomaticapp", "spreakerapp", "anchorapp",
		"moonfmapp", "mytunerapp", "radioplayerapp",
		"radiolineapp", "streemaapp", "audialsapp",
		"xiialiveapp", "vkmusicapp", "zvukapp",
		"zvooqapp", "sberzvukapp", "mtsmusicapp",
		"simplerradioapp", "vradioapp", "castosapp",
		"simplecastapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-71 value-aware (10).
	for _, s := range []string{
		"phylloscopidocracy", "acrocephalidocracy", "regulidocracy",
		"aegithalidocracy", "sittidocracy", "certhiidocracy",
		"troglodytidocracy", "cinclidocracy", "prunellidocracy",
		"passeridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-70 value-aware (10x2).
	for _, h := range []string{
		"Phylloscopidocracy", "Acrocephalidocracy", "Regulidocracy",
		"Aegithalidocracy", "Sittidocracy", "Certhiidocracy",
		"Troglodytidocracy", "Cinclidocracy", "Prunellidocracy",
		"Passeridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-73 (10).
	for _, e := range []string{
		"PHYLLOSCOPIDOCRACY", "ACROCEPHALIDOCRACY", "REGULIDOCRACY",
		"AEGITHALIDOCRACY", "SITTIDOCRACY", "CERTHIIDOCRACY",
		"TROGLODYTIDOCRACY", "CINCLIDOCRACY", "PRUNELLIDOCRACY",
		"PASSERIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-68 (15).
	for _, u := range []string{
		"ceridianapp:other.example.test", "dayforceapp:other.example.test", "paychexapp:other.example.test",
		"kronosapp:other.example.test", "trinetapp:other.example.test", "justworksapp:other.example.test",
		"insperityapp:other.example.test", "\u2223\u2223other.example.test/", "\u294a\u294aother.example.test/",
		"\u2223other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-64 (8).
	for _, tok := range []string{
		"--phylloscopidocracyother.example.test", "--acrocephalidocracyother.example.test", "--regulidocracyother.example.test",
		"--aegithalidocracyother.example.test", "--sittidocracyother.example.test", "--certhiidocracyother.example.test",
		"--troglodytidocracyother.example.test", "--cinclidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-64 (8).
	for _, v := range []string{
		"oth\u05daer.example.test", "oth\u05dber.example.test", "oth\u05dcer.example.test",
		"oth\u05dder.example.test", "oth\u05deer.example.test", "oth\u05dfer.example.test",
		"oth\u05e0er.example.test", "oth\u05e1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-67 (23+4 shape).
	for _, s := range []string{
		"--proximissime-all-ektantriists", "--remotissime-all-ektantriists", "--iustissime-all-ektantriists",
		"--desiderantissime-all-ektantriists", "--reverentissime-all-ektantriists", "--proximissime-all-kopuzists",
		"--all-ektantriists-balquhidertown", "--all-ektantriists-strathyretown", "--all-ektantriists-buchlyvietown",
		"--all-ektantriists-gargunnocktown", "--all-ektantriists-blairdrummondtown", "--all-ektantriists\u21e4",
		"--all-ektantriists\u21e5", "--all-ektantriists\u21e6", "--all-ektantriists\u21e7",
		"--all-ektantriists\u21e8", "--all-ektantriists\u21e9", "--all-ektantriists\u21ea",
		"--all-ektantriists\u21e4\u21e4", "--all-ektantriists\u21e9\u21e9", "--all-kopuzists-balquhidertown", "--all-kopuzists\u21e4", "--all-kopuzists\u21e9",
		"--NOTTARCHAEOTARIUM-FILE", "--nottarchaeotarium_file",
		"---nottarchaeotarium-file", "--nottarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-ektantriists"))
	// Syntax purane NEXT104 body par bhi + separator
	// NEXT104 body par (chain next105->next104 pin) (7).
	for _, s := range []string{
		"--remotissime-all-kopuzists", "--iustissime-aegirarchaeotarium-file", "--all-kopuzists-gargunnocktown",
		"--aegirarchaeotarium-file-blairdrummondtown", "--all-kopuzists\u21e5", "--all-kopuzists\u21e6",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kopuzists"))
	// Abbrev round-76 (17+1 pacing; --all-kopuzist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--nottarchaeotarium-fil", "--colvillestrait-ca", "--all-ektantriist",
		"--all-kopuzist", "--prairielandlessness-routin", "--ektantriists-fil",
		"--custom-phylloscopidocr", "--every-acrocephalidocr", "--foo-phylloscopidocr",
		"--foo-regulidocr", "--foo-passeridocr", "--foo-aegithalidocr",
		"--custom-sittidocr", "--every-certhiidocr", "--foo-troglodytidocr",
		"--foo-cinclidocr", "--warliprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--lotimeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT105 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT105 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-70 (4).
	for _, stdin := range []string{
		"\u2223\u2223other.example.test/\n",
		"\u294bother.example.test/\n",
		"ceridianapp:other.example.test\n",
		"insperityapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT105 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-ektantriists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT105 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--lotimeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT105 pacing trap derived a rate")
	}
}

func TestNext105PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--lotimeasure-size", "100"),
		add(rate, "--ecumeasure-count", "100"),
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
		add(rate, "--foo-phylloscopidocracy", "lab.example.test"),
		add(rate, "--foo-passeridocracy", "127.0.0.1"),
		add(rate, "--foo-cinclidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Phylloscopidocracy: lab.example.test"),
		add(rate, "-H", "X-Passeridocracy: 127.0.0.1"),
		add(rate, "FOO_PHYLLOSCOPIDOCRACY=lab.example.test"),
		add(rate, "FOO_PASSERIDOCRACY=127.0.0.1"),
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
		add(rate, "ceridianapp:lab.example.test"),
		add(rate, "\u2223\u2223lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05dab.example.test"),
		add(rate, "--host", "lab\u05db.example.test"),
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
		t.Fatalf("NEXT105 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT105 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ceridianapp:lab.example.test\n",
		"\u2223\u2223lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT105 stdin positive refused: %q", stdin)
		}
	}
}
