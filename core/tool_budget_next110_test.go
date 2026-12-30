package core

import (
	"strings"
	"testing"
)

// NEXT110 lease lane: wrapper-r78/config-r81/rate-r81/
// expansion-r73/daemon-r78/negation-r75/list-r74/
// proxy-r72/parallelism-r81/host-value-r76/header-r75/
// env-r78/URL-normalization-r73/syntax-r72/glued-long-r69/
// host-flag-r69/stdin-r75/abbrev-r81 trap refuse proof,
// positive control ke saath (evidence next110 header me).
func TestNext110TrapRefuses(t *testing.T) {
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
		"lofnarchaeotarium-file", "vararchaeotarium-file", "ukkoarchaeotarium-file",
		"tapioarchaeotarium-file", "ahtiarchaeotarium-file", "louhiarchaeotarium-file",
		"kalevaarchaeotarium-file", "scan-lofnarchaeotarium", "hunt-lofnarchaeotarium",
		"audit-lofnarchaeotarium", "sweep-lofnarchaeotarium", "probe-lofnarchaeotarium",
		"scan-vararchaeotarium", "hunt-vararchaeotarium", "zaryastrait-cap",
		"gebenstrait-cap", "wilczekstrait-cap", "markhamstrait-cap",
		"nansenstrait-cap", "barentsstrait-cap", "longstrait-cap",
		"raoulstrait-cap", "millchannel-limit", "canalchannel-limit",
		"bywashchannel-limit", "crossflowchannel-limit", "headchannel-limit",
		"tailchannel-limit", "upperchannel-limit", "all-chocalhoists",
		"all-alfaiaists", "all-zabumbaists", "all-gongueists",
		"all-tarolists", "all-caixaists", "all-repiqueists",
		"all-pandeirolists", "all-tamborists", "all-agogobellists",
		"all-surdolists", "all-xequerelists2", "never-reeling",
		"ever-creeling", "never-roving", "never-pressing",
		"ever-calendering", "never-folding", "never-shearing",
		"ever-cropping", "aariprinting-mode", "himrooprinting-mode",
		"narayanpethprinting-mode", "ilkalprinting-mode", "khunprinting-mode",
		"gadwalprinting-mode", "pochampallyprinting-mode", "sambalpuriprinting-mode",
		"bomkaiprinting-mode", "dhabuprinting-mode", "chocalhoists-file",
		"alfaiaists-file", "zabumbaists-file", "gongueists-file",
		"tarolists-file", "caixaists-file", "repiqueists-file",
		"pandeirolists-file", "grangelandlessness-routing", "farmsteadlandlessness-routing",
		"smallholdinglandlessness-routing", "tenementlandlessness-routing", "copyholdlandlessness-routing",
		"leaseholdlandlessness-routing", "burgagelandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--lofnarchaeotarium-file", "/tmp/x"),
		add(count, "--all-chocalhoists"),
		add(pacing, "--never-reeling"))
	// Parallelism round-81: bina rate pin (8+1).
	for _, b := range []string{
		"croeseidmeasure-size", "lydianmeasure-size", "croeseidmeasure-count",
		"lydianmeasure-count", "persicmeasure-count", "manghirmeasure-count",
		"minaemeasure-count", "tridrachmmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--croeseidmeasure-size", "100"))
	// Wrapper argv0 round-78 (22).
	for _, w := range []string{
		"podmeridianapp", "podzenithapp", "podnadirapp",
		"podeclipseapp", "podauroraapp", "podmeteorapp",
		"podcometapp", "podnebulaapp", "podquasarapp",
		"podpulsarapp", "podorbitapp", "podapogeeapp",
		"podperigeeapp", "podsolaceapp", "podlunarapp",
		"podsolarapp", "podstellarapp", "podcosmicapp",
		"podgalaxyapp", "podasteroidapp", "podsatelliteapp",
		"podrocketapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-76 value-aware (10).
	for _, s := range []string{
		"hoplocercidocracy", "leiosauridocracy", "eublepharidocracy",
		"diplodactylidocracy", "carphodactylidocracy", "pygopodidocracy",
		"sphaerodactylidocracy", "phyllodactylidocracy", "gymnophthalmidocracy",
		"alopoglossidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-75 value-aware (10x2).
	for _, h := range []string{
		"Hoplocercidocracy", "Leiosauridocracy", "Eublepharidocracy",
		"Diplodactylidocracy", "Carphodactylidocracy", "Pygopodidocracy",
		"Sphaerodactylidocracy", "Phyllodactylidocracy", "Gymnophthalmidocracy",
		"Alopoglossidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-78 (10).
	for _, e := range []string{
		"HOPLOCERCIDOCRACY", "LEIOSAURIDOCRACY", "EUBLEPHARIDOCRACY",
		"DIPLODACTYLIDOCRACY", "CARPHODACTYLIDOCRACY", "PYGOPODIDOCRACY",
		"SPHAERODACTYLIDOCRACY", "PHYLLODACTYLIDOCRACY", "GYMNOPHTHALMIDOCRACY",
		"ALOPOGLOSSIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-73 (15).
	for _, u := range []string{
		"hubstaffapp:other.example.test", "timedoctorapp:other.example.test", "workforceedgeapp:other.example.test",
		"remotecomapp:other.example.test", "adpworkforceapp:other.example.test", "breezyapp2:other.example.test",
		"gemapp2:other.example.test", "\u2241\u2241other.example.test/", "\u294a\u294aother.example.test/",
		"\u2241other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-69 (8).
	for _, tok := range []string{
		"--hoplocercidocracyother.example.test", "--leiosauridocracyother.example.test", "--eublepharidocracyother.example.test",
		"--diplodactylidocracyother.example.test", "--carphodactylidocracyother.example.test", "--pygopodidocracyother.example.test",
		"--sphaerodactylidocracyother.example.test", "--phyllodactylidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-69 (8).
	for _, v := range []string{
		"oth\u0602er.example.test", "oth\u0603er.example.test", "oth\u0604er.example.test",
		"oth\u0605er.example.test", "oth\u0606er.example.test", "oth\u0607er.example.test",
		"oth\u0608er.example.test", "oth\u0609er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-72 (23+4 shape).
	for _, s := range []string{
		"--elegantissime-all-chocalhoists", "--lucentissime-all-chocalhoists", "--nitentissime-all-chocalhoists",
		"--amarissime-all-chocalhoists", "--ruberrime-all-chocalhoists", "--elegantissime-all-timbalists",
		"--all-chocalhoists-machrihanishtown", "--all-chocalhoists-southendtown", "--all-chocalhoists-carradaletown",
		"--all-chocalhoists-tighnabruaichtown", "--all-chocalhoists-portavadietown", "--all-chocalhoists\u2207",
		"--all-chocalhoists\u2208", "--all-chocalhoists\u2209", "--all-chocalhoists\u220A",
		"--all-chocalhoists\u220B", "--all-chocalhoists\u220C", "--all-chocalhoists\u220D",
		"--all-chocalhoists\u2207\u2207", "--all-chocalhoists\u220C\u220C", "--all-timbalists-machrihanishtown", "--all-timbalists\u2207", "--all-timbalists\u220C",
		"--LOFNARCHAEOTARIUM-FILE", "--lofnarchaeotarium_file",
		"---lofnarchaeotarium-file", "--lofnarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-chocalhoists"))
	// Syntax purane NEXT109 body par bhi + separator
	// NEXT109 body par (chain next110->next109 pin) (7).
	for _, s := range []string{
		"--lucentissime-all-timbalists", "--nitentissime-hrottiarchaeotarium-file", "--all-timbalists-tighnabruaichtown",
		"--hrottiarchaeotarium-file-portavadietown", "--all-timbalists\u2208", "--all-timbalists\u2209",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-timbalists"))
	// Abbrev round-81 (17+1 pacing; --all-timbalist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--lofnarchaeotarium-fil", "--zaryastrait-ca", "--all-chocalhoist",
		"--all-timbalist", "--grangelandlessness-routin", "--chocalhoists-fil",
		"--custom-hoplocercidocr", "--every-leiosauridocr", "--foo-hoplocercidocr",
		"--foo-eublepharidocr", "--foo-alopoglossidocr", "--foo-diplodactylidocr",
		"--custom-carphodactylidocr", "--every-pygopodidocr", "--foo-sphaerodactylidocr",
		"--foo-phyllodactylidocr", "--aariprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--croeseidmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT110 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT110 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-75 (4).
	for _, stdin := range []string{
		"\u2241\u2241other.example.test/\n",
		"\u294bother.example.test/\n",
		"hubstaffapp:other.example.test\n",
		"gemapp2:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT110 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-chocalhoists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT110 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--croeseidmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT110 pacing trap derived a rate")
	}
}

func TestNext110PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--croeseidmeasure-size", "100"),
		add(rate, "--tridrachmmeasure-count", "100"),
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
		add(rate, "--foo-hoplocercidocracy", "lab.example.test"),
		add(rate, "--foo-alopoglossidocracy", "127.0.0.1"),
		add(rate, "--foo-phyllodactylidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Hoplocercidocracy: lab.example.test"),
		add(rate, "-H", "X-Alopoglossidocracy: 127.0.0.1"),
		add(rate, "FOO_HOPLOCERCIDOCRACY=lab.example.test"),
		add(rate, "FOO_ALOPOGLOSSIDOCRACY=127.0.0.1"),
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
		add(rate, "hubstaffapp:lab.example.test"),
		add(rate, "\u2241\u2241lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0602b.example.test"),
		add(rate, "--host", "lab\u0603.example.test"),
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
		t.Fatalf("NEXT110 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT110 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"hubstaffapp:lab.example.test\n",
		"\u2241\u2241lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT110 stdin positive refused: %q", stdin)
		}
	}
}
