package core

import (
	"strings"
	"testing"
)

// NEXT99 lease lane: wrapper-r67/config-r70/rate-r70/
// expansion-r62/daemon-r67/negation-r64/list-r63/
// proxy-r61/parallelism-r70/host-value-r65/header-r64/
// env-r67/URL-normalization-r62/syntax-r61/glued-long-r58/
// host-flag-r58/stdin-r64/abbrev-r70 trap refuse proof,
// positive control ke saath (evidence next99 header me).
func TestNext99TrapRefuses(t *testing.T) {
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
		"elusimicrobietarium-file", "chlamydietarium-file", "poribacterietarium-file",
		"omnitrophietarium-file", "aminicenantietarium-file", "aenigmatarchaeotarium-file",
		"nanohaloarchaeotarium-file", "scan-elusimicrobietarium", "hunt-elusimicrobietarium",
		"audit-elusimicrobietarium", "sweep-elusimicrobietarium", "probe-elusimicrobietarium",
		"scan-chlamydietarium", "hunt-chlamydietarium", "penzhinagulf-cap",
		"gizhigagulf-cap", "tauigulf-cap", "sakhalingulf-cap",
		"wakasagulf-cap", "mikawagulf-cap", "kagoshimagulf-cap",
		"shimabaragulf-cap", "lowwaterchannel-limit", "highwaterchannel-limit",
		"confinedchannel-limit", "unconfinedchannel-limit", "effluentchannel-limit",
		"influentchannel-limit", "aqueductchannel-limit", "all-gemshornists",
		"all-flageoletists", "all-tinwhistleists", "all-lowwhistleists",
		"all-hautboyists", "all-dulzianists", "all-kortholtists",
		"all-cervelasists", "all-byzaanchiists", "all-khomusists",
		"all-jawharpists", "all-bataists", "ever-pyrographing",
		"never-marquetrying", "ever-inlaying", "never-veneering",
		"ever-lacquering", "never-varnishing", "ever-gilding",
		"never-silvering", "tamponprinting-mode", "daisywheelprinting-mode",
		"impactprinting-mode", "nonimpactprinting-mode", "flexoprinting-mode",
		"thermographyprinting-mode", "embossingprinting-mode", "debossingprinting-mode",
		"electrophotographyprinting-mode", "dyesublimationprinting-mode", "gemshornists-file",
		"flageoletists-file", "tinwhistleists-file", "lowwhistleists-file",
		"hautboyists-file", "dulzianists-file", "kortholtists-file",
		"cervelasists-file", "thicketlessness-routing", "brushlessness-routing",
		"meadowlessness-routing", "grasslandlessness-routing", "pasturelessness-routing",
		"rangelandlessness-routing", "farmlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--elusimicrobietarium-file", "/tmp/x"),
		add(count, "--all-gemshornists"),
		add(pacing, "--ever-pyrographing"))
	// Parallelism round-70: bina rate pin (8+1).
	for _, b := range []string{
		"rupeemeasure-size", "tengemeasure-size", "rupeemeasure-count",
		"tengemeasure-count", "sommeasure-count", "manatmeasure-count",
		"lekmeasure-count", "denarmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--rupeemeasure-size", "100"))
	// Wrapper argv0 round-67 (22).
	for _, w := range []string{
		"streaksapp", "goodreadsapp", "storygraphapp",
		"literalapp", "hardcoverapp", "booklyapp",
		"libbyapp", "hooplaapp", "scribdapp",
		"kindleapp", "koboapp", "pocketapp",
		"instapaperapp", "matterapp", "readwiseapp",
		"raindropapp", "pinboardapp", "diigoapp",
		"capacitiesapp", "reflectapp", "heptabaseapp",
		"scrivenerapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-65 value-aware (10).
	for _, s := range []string{
		"zapodidocracy", "aplodontiidocracy", "hystricidocracy",
		"erethizontidocracy", "dasyproctidocracy", "cuniculidocracy",
		"chinchillidocracy", "dinomyidocracy", "echimyidocracy",
		"myocastoridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-64 value-aware (10x2).
	for _, h := range []string{
		"Zapodidocracy", "Aplodontiidocracy", "Hystricidocracy",
		"Erethizontidocracy", "Dasyproctidocracy", "Cuniculidocracy",
		"Chinchillidocracy", "Dinomyidocracy", "Echimyidocracy",
		"Myocastoridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-67 (10).
	for _, e := range []string{
		"ZAPODIDOCRACY", "APLODONTIIDOCRACY", "HYSTRICIDOCRACY",
		"ERETHIZONTIDOCRACY", "DASYPROCTIDOCRACY", "CUNICULIDOCRACY",
		"CHINCHILLIDOCRACY", "DINOMYIDOCRACY", "ECHIMYIDOCRACY",
		"MYOCASTORIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-62 (15).
	for _, u := range []string{
		"confideapp:other.example.test", "covermeapp:other.example.test", "tigertextapp:other.example.test",
		"voceraapp:other.example.test", "tigerconnectapp:other.example.test", "symplrapp:other.example.test",
		"haiiloapp:other.example.test", "\u29a9\u29a9other.example.test/", "\u294a\u294aother.example.test/",
		"\u29a9other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-58 (8).
	for _, tok := range []string{
		"--zapodidocracyother.example.test", "--aplodontiidocracyother.example.test", "--hystricidocracyother.example.test",
		"--erethizontidocracyother.example.test", "--dasyproctidocracyother.example.test", "--cuniculidocracyother.example.test",
		"--chinchillidocracyother.example.test", "--dinomyidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-58 (8).
	for _, v := range []string{
		"oth\u05aaer.example.test", "oth\u05aber.example.test", "oth\u05acer.example.test",
		"oth\u05ader.example.test", "oth\u05aeer.example.test", "oth\u05afer.example.test",
		"oth\u05b0er.example.test", "oth\u05b1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-61 (23+4 shape).
	for _, s := range []string{
		"--religiosissime-all-gemshornists", "--acceptissime-all-gemshornists", "--dilectissime-all-gemshornists",
		"--amantissime-all-gemshornists", "--observantissime-all-gemshornists", "--religiosissime-all-venuists",
		"--all-gemshornists-thorntontown", "--all-gemshornists-cardendentown", "--all-gemshornists-dysarttown",
		"--all-gemshornists-auchtermuchtytown", "--all-gemshornists-elietown", "--all-gemshornists\u21ba",
		"--all-gemshornists\u21bb", "--all-gemshornists\u21bc", "--all-gemshornists\u21bd",
		"--all-gemshornists\u21be", "--all-gemshornists\u21bf", "--all-gemshornists\u21c0",
		"--all-gemshornists\u21ba\u21ba", "--all-gemshornists\u21bf\u21bf", "--all-venuists-thorntontown", "--all-venuists\u21ba", "--all-venuists\u21bf",
		"--ELUSIMICROBIETARIUM-FILE", "--elusimicrobietarium_file",
		"---elusimicrobietarium-file", "--elusimicrobietarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gemshornists"))
	// Syntax purane NEXT98 body par bhi + separator
	// NEXT98 body par (chain next99->next98 pin) (7).
	for _, s := range []string{
		"--acceptissime-all-venuists", "--dilectissime-atribacteretarium-file", "--all-venuists-auchtermuchtytown",
		"--atribacteretarium-file-elietown", "--all-venuists\u21bb", "--all-venuists\u21bc",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-venuists"))
	// Abbrev round-70 (17+1 pacing; --all-venuist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--elusimicrobietarium-fil", "--penzhinagulf-ca", "--all-gemshornist",
		"--all-venuist", "--thicketlessness-routin", "--gemshornists-fil",
		"--custom-zapodidocr", "--every-aplodontiidocr", "--foo-zapodidocr",
		"--foo-hystricidocr", "--foo-myocastoridocr", "--foo-erethizontidocr",
		"--custom-dasyproctidocr", "--every-cuniculidocr", "--foo-chinchillidocr",
		"--foo-dinomyidocr", "--tamponprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--rupeemeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT99 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT99 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-64 (4).
	for _, stdin := range []string{
		"\u29a9\u29a9other.example.test/\n",
		"\u294bother.example.test/\n",
		"confideapp:other.example.test\n",
		"haiiloapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT99 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-gemshornists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT99 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--rupeemeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT99 pacing trap derived a rate")
	}
}

func TestNext99PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--rupeemeasure-size", "100"),
		add(rate, "--denarmeasure-count", "100"),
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
		add(rate, "--foo-zapodidocracy", "lab.example.test"),
		add(rate, "--foo-myocastoridocracy", "127.0.0.1"),
		add(rate, "--foo-dinomyidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Zapodidocracy: lab.example.test"),
		add(rate, "-H", "X-Myocastoridocracy: 127.0.0.1"),
		add(rate, "FOO_ZAPODIDOCRACY=lab.example.test"),
		add(rate, "FOO_MYOCASTORIDOCRACY=127.0.0.1"),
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
		add(rate, "confideapp:lab.example.test"),
		add(rate, "\u29a9\u29a9lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05aab.example.test"),
		add(rate, "--host", "lab\u05ab.example.test"),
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
		t.Fatalf("NEXT99 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT99 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"confideapp:lab.example.test\n",
		"\u29a9\u29a9lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT99 stdin positive refused: %q", stdin)
		}
	}
}
