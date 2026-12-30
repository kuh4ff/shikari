package core

import (
	"strings"
	"testing"
)

// NEXT96 lease lane: wrapper-r64/config-r67/rate-r67/
// expansion-r59/daemon-r64/negation-r61/list-r60/
// proxy-r58/parallelism-r67/host-value-r62/header-r61/
// env-r64/URL-normalization-r59/syntax-r58/glued-long-r55/
// host-flag-r55/stdin-r61/abbrev-r67 trap refuse proof,
// positive control ke saath (evidence next96 header me).
func TestNext96TrapRefuses(t *testing.T) {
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
		"armatimonadetarium-file", "balneolotarium-file", "bdellovibrionetarium-file",
		"calditrichotarium-file", "campylobacteretarium-file", "deferribacteretarium-file",
		"ignavibacteretarium-file", "scan-armatimonadetarium", "hunt-armatimonadetarium",
		"audit-armatimonadetarium", "sweep-armatimonadetarium", "probe-armatimonadetarium",
		"scan-balneolotarium", "hunt-balneolotarium", "iskenderungulf-cap",
		"antalyagulf-cap", "fethiyegulf-cap", "gokovagulf-cap",
		"hisaronugulf-cap", "edremitgulf-cap", "sarosgulf-cap",
		"izmirgulf-cap", "dendriticchannel-limit", "rectilinearchannel-limit",
		"parallelchannel-limit", "radialchannel-limit", "centripetalchannel-limit",
		"derangedchannel-limit", "pointbarchannel-limit", "all-slidehornists",
		"all-sopranosaxophonists", "all-altosaxophonists", "all-tenorsaxophonists",
		"all-baritonesaxophonists", "all-basssaxophonists", "all-sopraninosaxophonists",
		"all-altoclarinettists", "all-bassclarinettists", "all-contrabassclarinettists",
		"all-contraforteists", "all-bassoboeists", "ever-dyeing",
		"never-bleaching", "ever-braiding", "never-plaiting",
		"ever-felting", "never-tatting", "ever-piecing",
		"never-smocking", "uranotypeprinting-mode", "argentotypeprinting-mode",
		"melanotypeprinting-mode", "opalotypeprinting-mode", "cuprotypeprinting-mode",
		"ferroprussiateprinting-mode", "prussianblueprinting-mode", "ozobromeprinting-mode",
		"dyetransferprinting-mode", "imbibitionprinting-mode", "slidehornists-file",
		"sopranosaxophonists-file", "altosaxophonists-file", "tenorsaxophonists-file",
		"baritonesaxophonists-file", "basssaxophonists-file", "sopraninosaxophonists-file",
		"altoclarinettists-file", "straitlessness-routing", "inletlessness-routing",
		"covelessness-routing", "bightlessness-routing", "firthlessness-routing",
		"deltalessness-routing", "baylessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--armatimonadetarium-file", "/tmp/x"),
		add(count, "--all-slidehornists"),
		add(pacing, "--ever-dyeing"))
	// Parallelism round-67: bina rate pin (8+1).
	for _, b := range []string{
		"ouguiyameasure-size", "nakfameasure-size", "ouguiyameasure-count",
		"nakfameasure-count", "birrmeasure-count", "riyalmeasure-count",
		"latsmeasure-count", "kroonmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--ouguiyameasure-size", "100"))
	// Wrapper argv0 round-64 (22).
	for _, w := range []string{
		"niftyapp", "workzoneapp", "teamganttapp",
		"instaganttapp", "ganttproapp", "kanbanizeapp",
		"kanbanflowapp", "leankitapp", "swiftkanbanapp",
		"targetprocessapp", "crazyeggapp", "mouseflowapp",
		"luckyorangeapp", "smartlookapp", "sessioncamapp",
		"contentsquareapp", "quantummetricapp", "glassboxapp",
		"medalliaapp", "qualtricsapp", "surveymonkeyapp",
		"typeformapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-62 value-aware (10).
	for _, s := range []string{
		"eupleridocracy", "nandiniidocracy", "otariidocracy",
		"phocidocracy", "odobenidocracy", "dugongidocracy",
		"trichechidocracy", "elephantidocracy", "manidocracy",
		"cyclopedidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-61 value-aware (10x2).
	for _, h := range []string{
		"Eupleridocracy", "Nandiniidocracy", "Otariidocracy",
		"Phocidocracy", "Odobenidocracy", "Dugongidocracy",
		"Trichechidocracy", "Elephantidocracy", "Manidocracy",
		"Cyclopedidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-64 (10).
	for _, e := range []string{
		"EUPLERIDOCRACY", "NANDINIIDOCRACY", "OTARIIDOCRACY",
		"PHOCIDOCRACY", "ODOBENIDOCRACY", "DUGONGIDOCRACY",
		"TRICHECHIDOCRACY", "ELEPHANTIDOCRACY", "MANIDOCRACY",
		"CYCLOPEDIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-59 (15).
	for _, u := range []string{
		"viberapp:other.example.test", "skypeapp:other.example.test", "jitsiapp:other.example.test",
		"bigbluebuttonapp:other.example.test", "gotomeetingapp:other.example.test", "webexapp:other.example.test",
		"joinmeapp:other.example.test", "\u2991\u2991other.example.test/", "\u294a\u294aother.example.test/",
		"\u2991other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-55 (8).
	for _, tok := range []string{
		"--eupleridocracyother.example.test", "--nandiniidocracyother.example.test", "--otariidocracyother.example.test",
		"--phocidocracyother.example.test", "--odobenidocracyother.example.test", "--dugongidocracyother.example.test",
		"--trichechidocracyother.example.test", "--elephantidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-55 (8).
	for _, v := range []string{
		"oth\u0592er.example.test", "oth\u0593er.example.test", "oth\u0594er.example.test",
		"oth\u0595er.example.test", "oth\u0596er.example.test", "oth\u0597er.example.test",
		"oth\u0598er.example.test", "oth\u0599er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-58 (23+4 shape).
	for _, s := range []string{
		"--modestissime-all-slidehornists", "--castissime-all-slidehornists", "--humanissime-all-slidehornists",
		"--civilissime-all-slidehornists", "--urbanissime-all-slidehornists", "--modestissime-all-rankettists",
		"--all-slidehornists-glenrothestown", "--all-slidehornists-cowdenbeathtown", "--all-slidehornists-inverkeithingtown",
		"--all-slidehornists-aberdourtown", "--all-slidehornists-burntislandtown", "--all-slidehornists\u21a5",
		"--all-slidehornists\u21a6", "--all-slidehornists\u21a7", "--all-slidehornists\u21a8",
		"--all-slidehornists\u21a9", "--all-slidehornists\u21aa", "--all-slidehornists\u21ab",
		"--all-slidehornists\u21a5\u21a5", "--all-slidehornists\u21aa\u21aa", "--all-rankettists-glenrothestown", "--all-rankettists\u21a5", "--all-rankettists\u21aa",
		"--ARMATIMONADETARIUM-FILE", "--armatimonadetarium_file",
		"---armatimonadetarium-file", "--armatimonadetarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-slidehornists"))
	// Syntax purane NEXT95 body par bhi + separator
	// NEXT95 body par (chain next96->next95 pin) (7).
	for _, s := range []string{
		"--castissime-all-rankettists", "--humanissime-chloroflexetarium-file", "--all-rankettists-aberdourtown",
		"--chloroflexetarium-file-burntislandtown", "--all-rankettists\u21a6", "--all-rankettists\u21a7",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-rankettists"))
	// Abbrev round-67 (17+1 pacing; --all-rankettist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--armatimonadetarium-fil", "--iskenderungulf-ca", "--all-slidehornist",
		"--all-rankettist", "--straitlessness-routin", "--slidehornists-fil",
		"--custom-eupleridocr", "--every-nandiniidocr", "--foo-eupleridocr",
		"--foo-otariidocr", "--foo-cyclopedidocr", "--foo-phocidocr",
		"--custom-odobenidocr", "--every-dugongidocr", "--foo-trichechidocr",
		"--foo-elephantidocr", "--uranotypeprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--ouguiyameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT96 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT96 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-61 (4).
	for _, stdin := range []string{
		"\u2991\u2991other.example.test/\n",
		"\u294bother.example.test/\n",
		"viberapp:other.example.test\n",
		"joinmeapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT96 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-slidehornists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT96 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--ouguiyameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT96 pacing trap derived a rate")
	}
}

func TestNext96PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--ouguiyameasure-size", "100"),
		add(rate, "--kroonmeasure-count", "100"),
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
		add(rate, "--foo-eupleridocracy", "lab.example.test"),
		add(rate, "--foo-cyclopedidocracy", "127.0.0.1"),
		add(rate, "--foo-elephantidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Eupleridocracy: lab.example.test"),
		add(rate, "-H", "X-Cyclopedidocracy: 127.0.0.1"),
		add(rate, "FOO_EUPLERIDOCRACY=lab.example.test"),
		add(rate, "FOO_CYCLOPEDIDOCRACY=127.0.0.1"),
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
		add(rate, "viberapp:lab.example.test"),
		add(rate, "\u2991\u2991lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0592b.example.test"),
		add(rate, "--host", "lab\u0593.example.test"),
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
		t.Fatalf("NEXT96 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT96 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"viberapp:lab.example.test\n",
		"\u2991\u2991lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT96 stdin positive refused: %q", stdin)
		}
	}
}
