package core

import (
	"strings"
	"testing"
)

// NEXT84 lease lane: wrapper-r52/config-r55/rate-r55/
// expansion-r47/daemon-r52/negation-r49/list-r48/
// proxy-r46/parallelism-r55/host-value-r50/header-r49/
// env-r52/URL-normalization-r47/syntax-r46/glued-long-r43/
// host-flag-r43/stdin-r49/abbrev-r55 trap refuse proof,
// positive control ke saath (evidence next84 header me).
func TestNext84TrapRefuses(t *testing.T) {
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
		"slugarium-file", "wormarium-file", "beearium-file",
		"wasparium-file", "hornetarium-file", "cricketarium-file",
		"grasshopperarium-file", "scan-slugarium", "hunt-slugarium",
		"audit-slugarium", "sweep-slugarium", "probe-slugarium",
		"scan-wormarium", "hunt-wormarium", "kutchgulf-cap",
		"khambhatgulf-cap", "martabangulf-cap", "dariengulf-cap",
		"hondurasgulf-cap", "fonsecagulf-cap", "nicoyagulf-cap",
		"chiriquigulf-cap", "mainchannel-limit", "eastchannel-limit",
		"westchannel-limit", "shipchannel-limit", "fairwaychannel-limit",
		"entrancechannel-limit", "harbourchannel-limit", "all-lyraists",
		"all-shofarists", "all-panflutists", "all-ocarinaists",
		"all-melodeonists", "all-langeleikists", "all-gitternists",
		"all-barbatists", "all-kamanchaists", "all-igilists",
		"all-topshurists", "all-komuzists", "never-truing",
		"never-flattening", "ever-dressing", "never-countersinking",
		"never-tapping", "ever-threading", "never-knurling",
		"never-hobbing", "monoprinting-mode", "reliefprinting-mode",
		"intaglioprinting-mode", "woodengraving-mode", "metalengraving-mode",
		"steelengraving-mode", "copperengraving-mode", "stippleengraving-mode",
		"chinecolleing-mode", "lineengraving-mode", "lyraists-file",
		"shofarists-file", "panflutists-file", "ocarinaists-file",
		"melodeonists-file", "langeleikists-file", "gitternists-file",
		"barbatists-file", "listlessness-routing", "aimlessness-routing",
		"odorlessness-routing", "tastelessness-routing", "flavorlessness-routing",
		"scentlessness-routing", "groundlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--slugarium-file", "/tmp/x"),
		add(count, "--all-lyraists"),
		add(pacing, "--never-truing"))
	// Parallelism round-55: bina rate pin (8+1).
	for _, b := range []string{
		"shekelmeasure-size", "minahmeasure-size", "shekelmeasure-count",
		"minahmeasure-count", "obolmeasure-count", "stateremeasure-count",
		"daricmeasure-count", "siglosmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--shekelmeasure-size", "100"))
	// Wrapper argv0 round-52 (22).
	for _, w := range []string{
		"kapacitorapp", "sysdigapp", "wavefrontapp",
		"metricbeatapp", "filebeatapp", "heartbeatapp",
		"auditbeatapp", "packetbeatapp", "winlogbeatapp",
		"functionbeatapp", "journalbeatapp", "osqueryapp",
		"falcoapp", "tetragonapp", "traceeapp",
		"kubearmorapp", "neuvectorapp", "aquasecapp",
		"snykapp", "wizapp", "laceworkapp",
		"prismaapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-50 value-aware (10).
	for _, s := range []string{
		"cricetocracy", "sciurocracy", "castorocracy",
		"erinaceocracy", "talpocracy", "soricocracy",
		"lagomorphocracy", "hystricocracy", "dipodocracy",
		"ochotonocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-49 value-aware (10x2).
	for _, h := range []string{
		"Cricetocracy", "Sciurocracy", "Castorocracy",
		"Erinaceocracy", "Talpocracy", "Soricocracy",
		"Lagomorphocracy", "Hystricocracy", "Dipodocracy",
		"Ochotonocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-52 (10).
	for _, e := range []string{
		"CRICETOCRACY", "SCIUROCRACY", "CASTOROCRACY",
		"ERINACEOCRACY", "TALPOCRACY", "SORICOCRACY",
		"LAGOMORPHOCRACY", "HYSTRICOCRACY", "DIPODOCRACY",
		"OCHOTONOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-47 (15).
	for _, u := range []string{
		"simplexchatapp:other.example.test", "toxchatapp:other.example.test", "wirechatapp:other.example.test",
		"keybasechatapp:other.example.test", "zulipchatapp:other.example.test", "mattermostchatapp:other.example.test",
		"elementchatapp:other.example.test", "\u2949\u2949other.example.test/", "\u294a\u294aother.example.test/",
		"\u2949other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-43 (8).
	for _, tok := range []string{
		"--cricetocracyother.example.test", "--sciurocracyother.example.test", "--castorocracyother.example.test",
		"--erinaceocracyother.example.test", "--talpocracyother.example.test", "--soricocracyother.example.test",
		"--lagomorphocracyother.example.test", "--hystricocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-43 (8).
	for _, v := range []string{
		"oth\u0310er.example.test", "oth\u0311er.example.test", "oth\u0312er.example.test",
		"oth\u0313er.example.test", "oth\u0314er.example.test", "oth\u0315er.example.test",
		"oth\u0316er.example.test", "oth\u0317er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-46 (23+4 shape).
	for _, s := range []string{
		"--facillime-all-lyraists", "--asperrime-all-lyraists", "--saluberrime-all-lyraists",
		"--plenissime-all-lyraists", "--sanctissime-all-lyraists", "--facillime-all-dudelsackists",
		"--all-lyraists-dunfermlinetown", "--all-lyraists-kirkcaldytown", "--all-lyraists-eastkilbridetown",
		"--all-lyraists-livingstontown", "--all-lyraists-cumbernauldtown", "--all-lyraists\u2e23",
		"--all-lyraists\u2e24", "--all-lyraists\u2e25", "--all-lyraists\u2e26",
		"--all-lyraists\u2e27", "--all-lyraists\u2e28", "--all-lyraists\u2e29",
		"--all-lyraists\u2e23\u2e23", "--all-lyraists\u2e28\u2e28", "--all-dudelsackists-dunfermlinetown", "--all-dudelsackists\u2e23", "--all-dudelsackists\u2e28",
		"--SLUGARIUM-FILE", "--slugarium_file",
		"---slugarium-file", "--slugarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-lyraists"))
	// Syntax purane NEXT83 body par bhi + separator
	// NEXT83 body par (chain next84->next83 pin) (7).
	for _, s := range []string{
		"--asperrime-all-dudelsackists", "--saluberrime-turtlearium-file", "--all-dudelsackists-livingstontown",
		"--turtlearium-file-cumbernauldtown", "--all-dudelsackists\u2e24", "--all-dudelsackists\u2e25",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dudelsackists"))
	// Abbrev round-55 (17+1 pacing; --all-dudelsackist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--slugarium-fil", "--kutchgulf-ca", "--all-lyraist",
		"--all-dudelsackist", "--listlessness-routin", "--lyraists-fil",
		"--custom-cricetocr", "--every-sciurocr", "--foo-cricetocr",
		"--foo-castorocr", "--foo-ochotonocr", "--foo-erinaceocr",
		"--custom-talpocr", "--every-soricocr", "--foo-lagomorphocr",
		"--foo-hystricocr", "--monoprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--shekelmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT84 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT84 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-49 (4).
	for _, stdin := range []string{
		"\u2949\u2949other.example.test/\n",
		"\u294bother.example.test/\n",
		"simplexchatapp:other.example.test\n",
		"elementchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT84 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-lyraists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT84 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--shekelmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT84 pacing trap derived a rate")
	}
}

func TestNext84PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--shekelmeasure-size", "100"),
		add(rate, "--siglosmeasure-count", "100"),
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
		add(rate, "--foo-cricetocracy", "lab.example.test"),
		add(rate, "--foo-ochotonocracy", "127.0.0.1"),
		add(rate, "--foo-hystricocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Cricetocracy: lab.example.test"),
		add(rate, "-H", "X-Ochotonocracy: 127.0.0.1"),
		add(rate, "FOO_CRICETOCRACY=lab.example.test"),
		add(rate, "FOO_OCHOTONOCRACY=127.0.0.1"),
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
		add(rate, "simplexchatapp:lab.example.test"),
		add(rate, "\u2949\u2949lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0310b.example.test"),
		add(rate, "--host", "lab\u0311.example.test"),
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
		t.Fatalf("NEXT84 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT84 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"simplexchatapp:lab.example.test\n",
		"\u2949\u2949lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT84 stdin positive refused: %q", stdin)
		}
	}
}
