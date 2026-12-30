package core

import (
	"strings"
	"testing"
)

// NEXT91 lease lane: wrapper-r59/config-r62/rate-r62/
// expansion-r54/daemon-r59/negation-r56/list-r55/
// proxy-r53/parallelism-r62/host-value-r57/header-r56/
// env-r59/URL-normalization-r54/syntax-r53/glued-long-r50/
// host-flag-r50/stdin-r56/abbrev-r62 trap refuse proof,
// positive control ke saath (evidence next91 header me).
func TestNext91TrapRefuses(t *testing.T) {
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
		"bryophytarium-file", "pteridophytarium-file", "gymnospermarium-file",
		"angiospermarium-file", "lycophytarium-file", "marchantiophytarium-file",
		"anthocerotophytarium-file", "scan-bryophytarium", "hunt-bryophytarium",
		"audit-bryophytarium", "sweep-bryophytarium", "probe-bryophytarium",
		"scan-pteridophytarium", "hunt-pteridophytarium", "gdanskgulf-cap",
		"salernogulf-cap", "gaetgulf-cap", "valenciagulf-cap",
		"gabesgulf-cap", "hammametgulf-cap", "tunisgulf-cap",
		"naplesgulf-cap", "overflowchannel-limit", "diversionchannel-limit",
		"irrigationchannel-limit", "drainagechannel-limit", "floodwaychannel-limit",
		"spillchannel-limit", "headracechannel-limit", "all-cornettists",
		"all-serpentists", "all-ophicleideists", "all-saxhornists",
		"all-flugelhornists", "all-mellophonists", "all-valvehornists",
		"all-naturalhornists", "all-posthornists", "all-huntinghornists",
		"all-alphornblowerists", "all-conchists", "never-deburring",
		"never-electroplating", "ever-passivating", "never-pickling",
		"never-planishing", "never-centrifuging", "ever-etching",
		"ever-descaling", "anthotypeprinting-mode", "chlorophyllprinting-mode",
		"lumenprinting-mode", "chemigramprinting-mode", "photogramprinting-mode",
		"solargraphprinting-mode", "ambrotypeprinting-mode", "wetplateprinting-mode",
		"dryplateprinting-mode", "tintypeprinting-mode", "cornettists-file",
		"serpentists-file", "ophicleideists-file", "saxhornists-file",
		"flugelhornists-file", "mellophonists-file", "valvehornists-file",
		"naturalhornists-file", "pondlessness-routing", "marshlessness-routing",
		"boglessness-routing", "moorlessness-routing", "heathlessness-routing",
		"tundralessness-routing", "steppelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--bryophytarium-file", "/tmp/x"),
		add(count, "--all-cornettists"),
		add(pacing, "--never-deburring"))
	// Parallelism round-62: bina rate pin (8+1).
	for _, b := range []string{
		"ryalmeasure-size", "angelmeasure-size", "ryalmeasure-count",
		"angelmeasure-count", "noblemeasure-count", "crownmeasure-count",
		"argenteusmeasure-count", "semissismeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--ryalmeasure-size", "100"))
	// Wrapper argv0 round-59 (22).
	for _, w := range []string{
		"netsuiteapp", "oracleapp", "adobeapp",
		"mondayapp", "asanaapp", "notionapp",
		"todoistapp", "evernoteapp", "sapapp",
		"copperapp", "closeapp", "insightlyapp",
		"nimbleapp", "streakapp", "folkapp",
		"attioapp", "capsuleapp", "nutshellapp",
		"lessannoyingapp", "onepageapp", "biginapp",
		"engagebayapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-57 value-aware (10).
	for _, s := range []string{
		"procaviidocracy", "orycteropodidocracy", "manididocracy",
		"myrmecophagidocracy", "bradypodidocracy", "megalonychidocracy",
		"dasypodidocracy", "chlamyphoridocracy", "tachyglossidocracy",
		"ornithorhynchidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-56 value-aware (10x2).
	for _, h := range []string{
		"Procaviidocracy", "Orycteropodidocracy", "Manididocracy",
		"Myrmecophagidocracy", "Bradypodidocracy", "Megalonychidocracy",
		"Dasypodidocracy", "Chlamyphoridocracy", "Tachyglossidocracy",
		"Ornithorhynchidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-59 (10).
	for _, e := range []string{
		"PROCAVIIDOCRACY", "ORYCTEROPODIDOCRACY", "MANIDIDOCRACY",
		"MYRMECOPHAGIDOCRACY", "BRADYPODIDOCRACY", "MEGALONYCHIDOCRACY",
		"DASYPODIDOCRACY", "CHLAMYPHORIDOCRACY", "TACHYGLOSSIDOCRACY",
		"ORNITHORHYNCHIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-54 (15).
	for _, u := range []string{
		"retrosharechatapp:other.example.test", "dustchatapp:other.example.test", "confidechatapp:other.example.test",
		"fleepchatapp:other.example.test", "twistchatapp:other.example.test", "ryverchatapp:other.example.test",
		"flowdockchatapp:other.example.test", "\u2973\u2973other.example.test/", "\u294a\u294aother.example.test/",
		"\u2973other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-50 (8).
	for _, tok := range []string{
		"--procaviidocracyother.example.test", "--orycteropodidocracyother.example.test", "--manididocracyother.example.test",
		"--myrmecophagidocracyother.example.test", "--bradypodidocracyother.example.test", "--megalonychidocracyother.example.test",
		"--dasypodidocracyother.example.test", "--chlamyphoridocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-50 (8).
	for _, v := range []string{
		"oth\u0348er.example.test", "oth\u0349er.example.test", "oth\u034aer.example.test",
		"oth\u034ber.example.test", "oth\u034cer.example.test", "oth\u034der.example.test",
		"oth\u034eer.example.test", "oth\u0350er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-53 (23+4 shape).
	for _, s := range []string{
		"--placidissime-all-cornettists", "--tranquillissime-all-cornettists", "--serenissime-all-cornettists",
		"--honestissime-all-cornettists", "--latissime-all-cornettists", "--placidissime-all-kanglingists",
		"--all-cornettists-aberdeentown", "--all-cornettists-dundeetown", "--all-cornettists-falkirktown",
		"--all-cornettists-clydebanktown", "--all-cornettists-ayrtown", "--all-cornettists\u2015",
		"--all-cornettists\u2016", "--all-cornettists\u2017", "--all-cornettists\u2018",
		"--all-cornettists\u2019", "--all-cornettists\u201a", "--all-cornettists\u201b",
		"--all-cornettists\u2015\u2015", "--all-cornettists\u201a\u201a", "--all-kanglingists-aberdeentown", "--all-kanglingists\u2015", "--all-kanglingists\u201a",
		"--BRYOPHYTARIUM-FILE", "--bryophytarium_file",
		"---bryophytarium-file", "--bryophytarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cornettists"))
	// Syntax purane NEXT90 body par bhi + separator
	// NEXT90 body par (chain next91->next90 pin) (7).
	for _, s := range []string{
		"--tranquillissime-all-kanglingists", "--serenissime-myxomycetarium-file", "--all-kanglingists-clydebanktown",
		"--myxomycetarium-file-ayrtown", "--all-kanglingists\u2016", "--all-kanglingists\u2017",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kanglingists"))
	// Abbrev round-62 (17+1 pacing; --all-kanglingist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--bryophytarium-fil", "--gdanskgulf-ca", "--all-cornettist",
		"--all-kanglingist", "--pondlessness-routin", "--cornettists-fil",
		"--custom-procaviidocr", "--every-orycteropodidocr", "--foo-procaviidocr",
		"--foo-manididocr", "--foo-ornithorhynchidocr", "--foo-myrmecophagidocr",
		"--custom-bradypodidocr", "--every-megalonychidocr", "--foo-dasypodidocr",
		"--foo-chlamyphoridocr", "--anthotypeprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--ryalmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT91 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT91 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-56 (4).
	for _, stdin := range []string{
		"\u2973\u2973other.example.test/\n",
		"\u294bother.example.test/\n",
		"retrosharechatapp:other.example.test\n",
		"flowdockchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT91 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-cornettists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT91 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--ryalmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT91 pacing trap derived a rate")
	}
}

func TestNext91PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--ryalmeasure-size", "100"),
		add(rate, "--semissismeasure-count", "100"),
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
		add(rate, "--foo-procaviidocracy", "lab.example.test"),
		add(rate, "--foo-ornithorhynchidocracy", "127.0.0.1"),
		add(rate, "--foo-chlamyphoridocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Procaviidocracy: lab.example.test"),
		add(rate, "-H", "X-Ornithorhynchidocracy: 127.0.0.1"),
		add(rate, "FOO_PROCAVIIDOCRACY=lab.example.test"),
		add(rate, "FOO_ORNITHORHYNCHIDOCRACY=127.0.0.1"),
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
		add(rate, "retrosharechatapp:lab.example.test"),
		add(rate, "\u2973\u2973lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0348b.example.test"),
		add(rate, "--host", "lab\u0349.example.test"),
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
		t.Fatalf("NEXT91 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT91 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"retrosharechatapp:lab.example.test\n",
		"\u2973\u2973lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT91 stdin positive refused: %q", stdin)
		}
	}
}
