package core

import (
	"strings"
	"testing"
)

// NEXT107 lease lane: wrapper-r75/config-r78/rate-r78/
// expansion-r70/daemon-r75/negation-r72/list-r71/
// proxy-r69/parallelism-r78/host-value-r73/header-r72/
// env-r75/URL-normalization-r70/syntax-r69/glued-long-r66/
// host-flag-r66/stdin-r72/abbrev-r78 trap refuse proof,
// positive control ke saath (evidence next107 header me).
func TestNext107TrapRefuses(t *testing.T) {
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
		"gudrunarchaeotarium-file", "hildrarchaeotarium-file", "karaarchaeotarium-file",
		"svavaarchaeotarium-file", "geirrodarchaeotarium-file", "hrimnirarchaeotarium-file",
		"thrymarchaeotarium-file", "scan-gudrunarchaeotarium", "hunt-gudrunarchaeotarium",
		"audit-gudrunarchaeotarium", "sweep-gudrunarchaeotarium", "probe-gudrunarchaeotarium",
		"scan-hildrarchaeotarium", "hunt-hildrarchaeotarium", "berhalastrait-cap",
		"rhiostrait-cap", "durianstrait-cap", "bangkastrait-cap",
		"bosphorusstrait-cap", "babelmandebstrait-cap", "perimstrait-cap",
		"tiranstrait-cap", "collectorchannel-limit", "trunkchannel-limit",
		"lateralchannel-limit", "supplychannel-limit", "returnchannel-limit",
		"drainchannel-limit", "culvertchannel-limit", "all-chitarroneists",
		"all-guitarists", "all-fiddleists", "all-kemancheists",
		"all-agungists", "all-babandilists", "all-gangsaists",
		"all-bumbongists", "all-ashikoists", "all-pandeiroists",
		"all-caxixiists", "all-recorecoists", "ever-scouring",
		"never-degumming", "ever-vatdyeing", "never-shiboriing",
		"ever-ikating", "never-batiking", "ever-waxing",
		"never-stenciling", "chitrakathiprinting-mode", "keralaprinting-mode",
		"mysoreprinting-mode", "tanjoreprinting-mode", "deccanprinting-mode",
		"pahariprinting-mode", "rajputprinting-mode", "mughalprinting-mode",
		"basohliprinting-mode", "kangraprinting-mode", "chitarroneists-file",
		"guitarists-file", "fiddleists-file", "kemancheists-file",
		"agungists-file", "babandilists-file", "gangsaists-file",
		"bumbongists-file", "fenlandlessness-routing", "shorelandlessness-routing",
		"lakelandlessness-routing", "riverlandlessness-routing", "streamlandlessness-routing",
		"pondlandlessness-routing", "wetlandlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--gudrunarchaeotarium-file", "/tmp/x"),
		add(count, "--all-chitarroneists"),
		add(pacing, "--ever-scouring"))
	// Parallelism round-78: bina rate pin (8+1).
	for _, b := range []string{
		"pennymeasure-size", "halfpennymeasure-size", "pennymeasure-count",
		"halfpennymeasure-count", "hemidrachmmeasure-count", "diobolmeasure-count",
		"triobolmeasure-count", "dupondiusmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--pennymeasure-size", "100"))
	// Wrapper argv0 round-75 (22).
	for _, w := range []string{
		"pandoraapp", "spotifyapp", "listennotesapp",
		"podtailapp", "podysseyapp", "rssradioapp",
		"iheartapp", "podflowapp", "podlinkapp",
		"podquestapp", "podwaveapp", "podbeatapp",
		"mymixtapezapp", "hotnewhiphopapp", "geniusapp",
		"musixmatchapp", "shazamapp", "soundhoundapp",
		"podnestapp", "podroostapp", "podhavenapp",
		"podloungeapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-73 value-aware (10).
	for _, s := range []string{
		"bombycillidocracy", "anatidocracy", "rallidocracy",
		"laridocracy", "alcidocracy", "phalacrocoracidocracy",
		"pandionidocracy", "sagittariidocracy", "cathartidocracy",
		"cacatuidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-72 value-aware (10x2).
	for _, h := range []string{
		"Bombycillidocracy", "Anatidocracy", "Rallidocracy",
		"Laridocracy", "Alcidocracy", "Phalacrocoracidocracy",
		"Pandionidocracy", "Sagittariidocracy", "Cathartidocracy",
		"Cacatuidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-75 (10).
	for _, e := range []string{
		"BOMBYCILLIDOCRACY", "ANATIDOCRACY", "RALLIDOCRACY",
		"LARIDOCRACY", "ALCIDOCRACY", "PHALACROCORACIDOCRACY",
		"PANDIONIDOCRACY", "SAGITTARIIDOCRACY", "CATHARTIDOCRACY",
		"CACATUIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-70 (15).
	for _, u := range []string{
		"adpapp:other.example.test", "ultiproapp:other.example.test", "jobviteapp:other.example.test",
		"breezyapp:other.example.test", "recruiteeapp:other.example.test", "teamtailorapp:other.example.test",
		"gemapp:other.example.test", "\u222F\u222Fother.example.test/", "\u294a\u294aother.example.test/",
		"\u222Fother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-66 (8).
	for _, tok := range []string{
		"--bombycillidocracyother.example.test", "--anatidocracyother.example.test", "--rallidocracyother.example.test",
		"--laridocracyother.example.test", "--alcidocracyother.example.test", "--phalacrocoracidocracyother.example.test",
		"--pandionidocracyother.example.test", "--sagittariidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-66 (8).
	for _, v := range []string{
		"oth\u05eaer.example.test", "oth\u05eber.example.test", "oth\u05ecer.example.test",
		"oth\u05eder.example.test", "oth\u05eeer.example.test", "oth\u05efer.example.test",
		"oth\u05f0er.example.test", "oth\u05f1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-69 (23+4 shape).
	for _, s := range []string{
		"--planissime-all-chitarroneists", "--asperissime-all-chitarroneists", "--tenerissime-all-chitarroneists",
		"--liberrime-all-chitarroneists", "--siccissime-all-chitarroneists", "--planissime-all-bongoists",
		"--all-chitarroneists-lochearnheadtown", "--all-chitarroneists-comrietown", "--all-chitarroneists-stfillanstown",
		"--all-chitarroneists-dalmallytown", "--all-chitarroneists-taynuilttown", "--all-chitarroneists\u21f2",
		"--all-chitarroneists\u21f3", "--all-chitarroneists\u21f4", "--all-chitarroneists\u21f5",
		"--all-chitarroneists\u21f6", "--all-chitarroneists\u21f7", "--all-chitarroneists\u21f8",
		"--all-chitarroneists\u21f2\u21f2", "--all-chitarroneists\u21f7\u21f7", "--all-bongoists-lochearnheadtown", "--all-bongoists\u21f2", "--all-bongoists\u21f7",
		"--GUDRUNARCHAEOTARIUM-FILE", "--gudrunarchaeotarium_file",
		"---gudrunarchaeotarium-file", "--gudrunarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-chitarroneists"))
	// Syntax purane NEXT106 body par bhi + separator
	// NEXT106 body par (chain next107->next106 pin) (7).
	for _, s := range []string{
		"--asperissime-all-bongoists", "--tenerissime-hodrarchaeotarium-file", "--all-bongoists-dalmallytown",
		"--hodrarchaeotarium-file-taynuilttown", "--all-bongoists\u21f3", "--all-bongoists\u21f4",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-bongoists"))
	// Abbrev round-78 (17+1 pacing; --all-bongoist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--gudrunarchaeotarium-fil", "--berhalastrait-ca", "--all-chitarroneist",
		"--all-bongoist", "--fenlandlessness-routin", "--chitarroneists-fil",
		"--custom-bombycillidocr", "--every-anatidocr", "--foo-bombycillidocr",
		"--foo-rallidocr", "--foo-cacatuidocr", "--foo-laridocr",
		"--custom-alcidocr", "--every-phalacrocoracidocr", "--foo-pandionidocr",
		"--foo-sagittariidocr", "--chitrakathiprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--pennymeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT107 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT107 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-72 (4).
	for _, stdin := range []string{
		"\u222F\u222Fother.example.test/\n",
		"\u294bother.example.test/\n",
		"adpapp:other.example.test\n",
		"gemapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT107 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-chitarroneists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT107 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--pennymeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT107 pacing trap derived a rate")
	}
}

func TestNext107PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--pennymeasure-size", "100"),
		add(rate, "--dupondiusmeasure-count", "100"),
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
		add(rate, "--foo-bombycillidocracy", "lab.example.test"),
		add(rate, "--foo-cacatuidocracy", "127.0.0.1"),
		add(rate, "--foo-sagittariidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Bombycillidocracy: lab.example.test"),
		add(rate, "-H", "X-Cacatuidocracy: 127.0.0.1"),
		add(rate, "FOO_BOMBYCILLIDOCRACY=lab.example.test"),
		add(rate, "FOO_CACATUIDOCRACY=127.0.0.1"),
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
		add(rate, "adpapp:lab.example.test"),
		add(rate, "\u222F\u222Flab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05eab.example.test"),
		add(rate, "--host", "lab\u05eb.example.test"),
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
		t.Fatalf("NEXT107 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT107 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"adpapp:lab.example.test\n",
		"\u222F\u222Flab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT107 stdin positive refused: %q", stdin)
		}
	}
}
