package core

import (
	"strings"
	"testing"
)

// NEXT102 lease lane: wrapper-r70/config-r73/rate-r73/
// expansion-r65/daemon-r70/negation-r67/list-r66/
// proxy-r64/parallelism-r73/host-value-r68/header-r67/
// env-r70/URL-normalization-r65/syntax-r64/glued-long-r61/
// host-flag-r61/stdin-r67/abbrev-r73 trap refuse proof,
// positive control ke saath (evidence next102 header me).
func TestNext102TrapRefuses(t *testing.T) {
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
		"sifarchaeotarium-file", "njordarchaeotarium-file", "forsetiarchaeotarium-file",
		"ullrarchaeotarium-file", "vidararchaeotarium-file", "valiarchaeotarium-file",
		"hoenirarchaeotarium-file", "scan-sifarchaeotarium", "hunt-sifarchaeotarium",
		"audit-sifarchaeotarium", "sweep-sifarchaeotarium", "probe-sifarchaeotarium",
		"scan-njordarchaeotarium", "hunt-njordarchaeotarium", "surigaostrait-cap",
		"tablastrait-cap", "sibutustrait-cap", "bashistrait-cap",
		"babuyanstrait-cap", "balintangstrait-cap", "miyakostrait-cap",
		"okinawastrait-cap", "interflowchannel-limit", "saturationchannel-limit",
		"percolationchannel-limit", "infiltrationchannel-limit", "hyporheicchannel-limit",
		"phreaticchannel-limit", "vadosechannel-limit", "all-esrajists",
		"all-dilrubaists", "all-tausists", "all-rababists",
		"all-ghichakists", "all-lavtaists", "all-timpleists",
		"all-cavaquinhoists", "all-surbaharists", "all-mohanveenaists",
		"all-rudraveenaists", "all-chitraveenaists", "never-netting",
		"ever-batiking", "never-macrameing", "never-dyeing",
		"never-shirring", "ever-pleating", "never-gathering",
		"ever-ruching", "bubblejetprinting-mode", "spiritduplicatorprinting-mode",
		"gelatineprinting-mode", "chromogenicprinting-mode", "barytaprinting-mode",
		"fiberbasedprinting-mode", "nanographicprinting-mode", "drytonerprinting-mode",
		"liquidtonerprinting-mode", "waxthermalprinting-mode", "esrajists-file",
		"dilrubaists-file", "tausists-file", "rababists-file",
		"ghichakists-file", "lavtaists-file", "timpleists-file",
		"cavaquinhoists-file", "inselberglessness-routing", "peneplainlessness-routing",
		"pedimentlessness-routing", "bajadalessness-routing", "tablelandlessness-routing",
		"forelandlessness-routing", "hinterlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--sifarchaeotarium-file", "/tmp/x"),
		add(count, "--all-esrajists"),
		add(pacing, "--never-netting"))
	// Parallelism round-73: bina rate pin (8+1).
	for _, b := range []string{
		"kyatmeasure-size", "kipmeasure-size", "kyatmeasure-count",
		"kipmeasure-count", "rielmeasure-count", "bahtmeasure-count",
		"ringgitmeasure-count", "rupiahmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--kyatmeasure-size", "100"))
	// Wrapper argv0 round-70 (22).
	for _, w := range []string{
		"tubiapp", "plutoapp", "freeveeapp",
		"jellyfinapp", "embyapp", "kodiapp",
		"vlcapp", "mpvapp", "foobarapp",
		"winampapp", "aimpapp", "powerampapp",
		"pulsarapp", "musicoletapp", "deezerapp",
		"tidalapp", "qobuzapp", "bandcampapp",
		"soundcloudapp", "mixcloudapp", "audiomackapp",
		"napsterapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-68 value-aware (10).
	for _, s := range []string{
		"upupidocracy", "columbidocracy", "cuculidocracy",
		"struthionidocracy", "rheiidocracy", "casuariidocracy",
		"apterygidocracy", "tinamidocracy", "phasianidocracy",
		"megapodiidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-67 value-aware (10x2).
	for _, h := range []string{
		"Upupidocracy", "Columbidocracy", "Cuculidocracy",
		"Struthionidocracy", "Rheiidocracy", "Casuariidocracy",
		"Apterygidocracy", "Tinamidocracy", "Phasianidocracy",
		"Megapodiidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-70 (10).
	for _, e := range []string{
		"UPUPIDOCRACY", "COLUMBIDOCRACY", "CUCULIDOCRACY",
		"STRUTHIONIDOCRACY", "RHEIIDOCRACY", "CASUARIIDOCRACY",
		"APTERYGIDOCRACY", "TINAMIDOCRACY", "PHASIANIDOCRACY",
		"MEGAPODIIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-65 (15).
	for _, u := range []string{
		"nectarapp:other.example.test", "officevibeapp:other.example.test", "latticeapp:other.example.test",
		"leapsomeapp:other.example.test", "betterworksapp:other.example.test", "fifteenfiveapp:other.example.test",
		"weekdoneapp:other.example.test", "\u29c0\u29c0other.example.test/", "\u294a\u294aother.example.test/",
		"\u29c0other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-61 (8).
	for _, tok := range []string{
		"--upupidocracyother.example.test", "--columbidocracyother.example.test", "--cuculidocracyother.example.test",
		"--struthionidocracyother.example.test", "--rheiidocracyother.example.test", "--casuariidocracyother.example.test",
		"--apterygidocracyother.example.test", "--tinamidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-61 (8).
	for _, v := range []string{
		"oth\u05c2er.example.test", "oth\u05c3er.example.test", "oth\u05c4er.example.test",
		"oth\u05c5er.example.test", "oth\u05c6er.example.test", "oth\u05c7er.example.test",
		"oth\u05c8er.example.test", "oth\u05c9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-64 (23+4 shape).
	for _, s := range []string{
		"--generosissime-all-esrajists", "--eloquentissime-all-esrajists", "--eruditissime-all-esrajists",
		"--peritissime-all-esrajists", "--vigilantissime-all-esrajists", "--generosissime-all-dipleists",
		"--all-esrajists-carnoustietown", "--all-esrajists-nairntown", "--all-esrajists-forrestown",
		"--all-esrajists-dingwalltown", "--all-esrajists-aviemoretown", "--all-esrajists\u21cf",
		"--all-esrajists\u21d0", "--all-esrajists\u21d1", "--all-esrajists\u21d2",
		"--all-esrajists\u21d3", "--all-esrajists\u21d4", "--all-esrajists\u21d5",
		"--all-esrajists\u21cf\u21cf", "--all-esrajists\u21d4\u21d4", "--all-dipleists-carnoustietown", "--all-dipleists\u21cf", "--all-dipleists\u21d4",
		"--SIFARCHAEOTARIUM-FILE", "--sifarchaeotarium_file",
		"---sifarchaeotarium-file", "--sifarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-esrajists"))
	// Syntax purane NEXT101 body par bhi + separator
	// NEXT101 body par (chain next102->next101 pin) (7).
	for _, s := range []string{
		"--eloquentissime-all-dipleists", "--eruditissime-lokiarchaeotarium-file", "--all-dipleists-dingwalltown",
		"--lokiarchaeotarium-file-aviemoretown", "--all-dipleists\u21d0", "--all-dipleists\u21d1",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dipleists"))
	// Abbrev round-73 (17+1 pacing; --all-dipleist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--sifarchaeotarium-fil", "--surigaostrait-ca", "--all-esrajist",
		"--all-dipleist", "--inselberglessness-routin", "--esrajists-fil",
		"--custom-upupidocr", "--every-columbidocr", "--foo-upupidocr",
		"--foo-cuculidocr", "--foo-megapodiidocr", "--foo-struthionidocr",
		"--custom-rheiidocr", "--every-casuariidocr", "--foo-apterygidocr",
		"--foo-tinamidocr", "--bubblejetprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--kyatmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT102 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT102 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-67 (4).
	for _, stdin := range []string{
		"\u29c0\u29c0other.example.test/\n",
		"\u294bother.example.test/\n",
		"nectarapp:other.example.test\n",
		"weekdoneapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT102 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-esrajists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT102 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--kyatmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT102 pacing trap derived a rate")
	}
}

func TestNext102PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--kyatmeasure-size", "100"),
		add(rate, "--rupiahmeasure-count", "100"),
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
		add(rate, "--foo-upupidocracy", "lab.example.test"),
		add(rate, "--foo-megapodiidocracy", "127.0.0.1"),
		add(rate, "--foo-tinamidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Upupidocracy: lab.example.test"),
		add(rate, "-H", "X-Megapodiidocracy: 127.0.0.1"),
		add(rate, "FOO_UPUPIDOCRACY=lab.example.test"),
		add(rate, "FOO_MEGAPODIIDOCRACY=127.0.0.1"),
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
		add(rate, "nectarapp:lab.example.test"),
		add(rate, "\u29c0\u29c0lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05c2b.example.test"),
		add(rate, "--host", "lab\u05c3.example.test"),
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
		t.Fatalf("NEXT102 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT102 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"nectarapp:lab.example.test\n",
		"\u29c0\u29c0lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT102 stdin positive refused: %q", stdin)
		}
	}
}
