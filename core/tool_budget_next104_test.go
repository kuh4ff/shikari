package core

import (
	"strings"
	"testing"
)

// NEXT104 lease lane: wrapper-r72/config-r75/rate-r75/
// expansion-r67/daemon-r72/negation-r69/list-r68/
// proxy-r66/parallelism-r75/host-value-r70/header-r69/
// env-r72/URL-normalization-r67/syntax-r66/glued-long-r63/
// host-flag-r63/stdin-r69/abbrev-r75 trap refuse proof,
// positive control ke saath (evidence next104 header me).
func TestNext104TrapRefuses(t *testing.T) {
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
		"aegirarchaeotarium-file", "ranarchaeotarium-file", "solarchaeotarium-file",
		"maniarchaeotarium-file", "bilarchaeotarium-file", "hjukiarchaeotarium-file",
		"dellingarchaeotarium-file", "scan-aegirarchaeotarium", "hunt-aegirarchaeotarium",
		"audit-aegirarchaeotarium", "sweep-aegirarchaeotarium", "probe-aegirarchaeotarium",
		"scan-ranarchaeotarium", "hunt-ranarchaeotarium", "corfustrait-cap",
		"pentlandstrait-cap", "menorcastrait-cap", "gaspastrait-cap",
		"cabotstrait-cap", "bellelestrait-cap", "hecatestrait-cap",
		"rakiurastrait-cap", "bankstoragechannel-limit", "throughfallchannel-limit",
		"rifflechannel-limit", "steppoolchannel-limit", "cascadechannel-limit",
		"glidechannel-limit", "poolchannel-limit", "all-kopuzists",
		"all-tumbiists", "all-algozaists", "all-nagaswaramists",
		"all-morsingists", "all-tavilists", "all-chendaists",
		"all-maddalamists", "all-edakkaists", "all-dholakists",
		"all-yazhists", "all-kinnariists", "ever-tinking",
		"never-seaming", "ever-grafting", "ever-swatching",
		"ever-needlefelting", "never-wetfelting", "ever-nunofelting",
		"ever-ecoprinting", "shiboriprinting-mode", "kalamkariprinting-mode",
		"ajrakhprinting-mode", "bandhaniprinting-mode", "leheriyaprinting-mode",
		"bagruprinting-mode", "dabuprinting-mode", "roganprinting-mode",
		"madhubaniprinting-mode", "dyeprinting-mode", "kopuzists-file",
		"tumbiists-file", "algozaists-file", "nagaswaramists-file",
		"morsingists-file", "tavilists-file", "chendaists-file",
		"maddalamists-file", "drylandlessness-routing", "islandlessness-routing",
		"mainlandlessness-routing", "coastlandlessness-routing", "pasturelandlessness-routing",
		"savannalandlessness-routing", "steppelandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--aegirarchaeotarium-file", "/tmp/x"),
		add(count, "--all-kopuzists"),
		add(pacing, "--ever-tinking"))
	// Parallelism round-75: bina rate pin (8+1).
	for _, b := range []string{
		"tetrimeasure-size", "rublemeasure-size", "tetrimeasure-count",
		"rublemeasure-count", "latmeasure-count", "litasmeasure-count",
		"kunameasure-count", "hrivnameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--tetrimeasure-size", "100"))
	// Wrapper argv0 round-72 (22).
	for _, w := range []string{
		"fountainapp", "snipdapp", "antennapodapp",
		"podcastaddictapp", "doggcatcherapp", "beyondpodapp",
		"podbayapp", "podverseapp", "podfriendapp",
		"poduramaapp", "podstationapp", "podcruncherapp",
		"podkickerapp", "podplayerapp", "podcatcherapp",
		"podrepublicapp", "podguruapp", "podheroapp",
		"podboxapp", "podgoapp", "podmixapp",
		"podlyapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-70 value-aware (10).
	for _, s := range []string{
		"gaviidocracy", "procellariidocracy", "hydrobatidocracy",
		"paridocracy", "hirundinidocracy", "alaudidocracy",
		"motacillidocracy", "turdidocracy", "muscicapidocracy",
		"sylviidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-69 value-aware (10x2).
	for _, h := range []string{
		"Gaviidocracy", "Procellariidocracy", "Hydrobatidocracy",
		"Paridocracy", "Hirundinidocracy", "Alaudidocracy",
		"Motacillidocracy", "Turdidocracy", "Muscicapidocracy",
		"Sylviidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-72 (10).
	for _, e := range []string{
		"GAVIIDOCRACY", "PROCELLARIIDOCRACY", "HYDROBATIDOCRACY",
		"PARIDOCRACY", "HIRUNDINIDOCRACY", "ALAUDIDOCRACY",
		"MOTACILLIDOCRACY", "TURDIDOCRACY", "MUSCICAPIDOCRACY",
		"SYLVIIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-67 (15).
	for _, u := range []string{
		"gustoapp:other.example.test", "deelapp:other.example.test", "zenefitsapp:other.example.test",
		"namelyapp:other.example.test", "paycorapp:other.example.test", "paylocityapp:other.example.test",
		"ukgapp:other.example.test", "\u221D\u221Dother.example.test/", "\u294a\u294aother.example.test/",
		"\u221Dother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-63 (8).
	for _, tok := range []string{
		"--gaviidocracyother.example.test", "--procellariidocracyother.example.test", "--hydrobatidocracyother.example.test",
		"--paridocracyother.example.test", "--hirundinidocracyother.example.test", "--alaudidocracyother.example.test",
		"--motacillidocracyother.example.test", "--turdidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-63 (8).
	for _, v := range []string{
		"oth\u05d2er.example.test", "oth\u05d3er.example.test", "oth\u05d4er.example.test",
		"oth\u05d5er.example.test", "oth\u05d6er.example.test", "oth\u05d7er.example.test",
		"oth\u05d8er.example.test", "oth\u05d9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-66 (23+4 shape).
	for _, s := range []string{
		"--vehementissime-all-kopuzists", "--ardentissime-all-kopuzists", "--ferventissime-all-kopuzists",
		"--strenuissime-all-kopuzists", "--obscurissime-all-kopuzists", "--vehementissime-all-gottuvadyamists",
		"--all-kopuzists-callandertown", "--all-kopuzists-aberfoyletown", "--all-kopuzists-drymentown",
		"--all-kopuzists-killearntown", "--all-kopuzists-fintrytown", "--all-kopuzists\u21dd",
		"--all-kopuzists\u21de", "--all-kopuzists\u21df", "--all-kopuzists\u21e0",
		"--all-kopuzists\u21e1", "--all-kopuzists\u21e2", "--all-kopuzists\u21e3",
		"--all-kopuzists\u21dd\u21dd", "--all-kopuzists\u21e2\u21e2", "--all-gottuvadyamists-callandertown", "--all-gottuvadyamists\u21dd", "--all-gottuvadyamists\u21e2",
		"--AEGIRARCHAEOTARIUM-FILE", "--aegirarchaeotarium_file",
		"---aegirarchaeotarium-file", "--aegirarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kopuzists"))
	// Syntax purane NEXT103 body par bhi + separator
	// NEXT103 body par (chain next104->next103 pin) (7).
	for _, s := range []string{
		"--ardentissime-all-gottuvadyamists", "--ferventissime-hermodarchaeotarium-file", "--all-gottuvadyamists-killearntown",
		"--hermodarchaeotarium-file-fintrytown", "--all-gottuvadyamists\u21de", "--all-gottuvadyamists\u21df",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gottuvadyamists"))
	// Abbrev round-75 (17+1 pacing; --all-gottuvadyamist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--aegirarchaeotarium-fil", "--corfustrait-ca", "--all-kopuzist",
		"--all-gottuvadyamist", "--drylandlessness-routin", "--kopuzists-fil",
		"--custom-gaviidocr", "--every-procellariidocr", "--foo-gaviidocr",
		"--foo-hydrobatidocr", "--foo-sylviidocr", "--foo-paridocr",
		"--custom-hirundinidocr", "--every-alaudidocr", "--foo-motacillidocr",
		"--foo-turdidocr", "--shiboriprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--tetrimeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT104 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT104 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-69 (4).
	for _, stdin := range []string{
		"\u221D\u221Dother.example.test/\n",
		"\u294bother.example.test/\n",
		"gustoapp:other.example.test\n",
		"ukgapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT104 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-kopuzists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT104 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--tetrimeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT104 pacing trap derived a rate")
	}
}

func TestNext104PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--tetrimeasure-size", "100"),
		add(rate, "--hrivnameasure-count", "100"),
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
		add(rate, "--foo-gaviidocracy", "lab.example.test"),
		add(rate, "--foo-sylviidocracy", "127.0.0.1"),
		add(rate, "--foo-turdidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Gaviidocracy: lab.example.test"),
		add(rate, "-H", "X-Sylviidocracy: 127.0.0.1"),
		add(rate, "FOO_GAVIIDOCRACY=lab.example.test"),
		add(rate, "FOO_SYLVIIDOCRACY=127.0.0.1"),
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
		add(rate, "gustoapp:lab.example.test"),
		add(rate, "\u221D\u221Dlab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05d2b.example.test"),
		add(rate, "--host", "lab\u05d3.example.test"),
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
		t.Fatalf("NEXT104 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT104 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"gustoapp:lab.example.test\n",
		"\u221D\u221Dlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT104 stdin positive refused: %q", stdin)
		}
	}
}
