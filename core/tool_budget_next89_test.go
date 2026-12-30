package core

import (
	"strings"
	"testing"
)

// NEXT89 lease lane: wrapper-r57/config-r60/rate-r60/
// expansion-r52/daemon-r57/negation-r54/list-r53/
// proxy-r51/parallelism-r60/host-value-r55/header-r54/
// env-r57/URL-normalization-r52/syntax-r51/glued-long-r48/
// host-flag-r48/stdin-r54/abbrev-r60 trap refuse proof,
// positive control ke saath (evidence next89 header me).
func TestNext89TrapRefuses(t *testing.T) {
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
		"dinoflagellatarium-file", "cryptomonadarium-file", "haptophytarium-file",
		"stramenopilarium-file", "alveolatarium-file", "apicomplexarium-file",
		"ciliophorarium-file", "scan-dinoflagellatarium", "hunt-dinoflagellatarium",
		"audit-dinoflagellatarium", "sweep-dinoflagellatarium", "probe-dinoflagellatarium",
		"scan-cryptomonadarium", "hunt-cryptomonadarium", "papagayogulf-cap",
		"saronicgulf-cap", "corinthiangulf-cap", "patraicgulf-cap",
		"messeniangulf-cap", "laconiangulf-cap", "argolicgulf-cap",
		"thermaicgulf-cap", "distributarychannel-limit", "braidedchannel-limit",
		"meanderingchannel-limit", "anastomosingchannel-limit", "tidalchannel-limit",
		"fluvialchannel-limit", "reliefchannel-limit", "all-shinobueists",
		"all-komabueists", "all-kagurabueists", "all-nohkanists",
		"all-tsuzumiists", "all-konghouists", "all-bianzhongists",
		"all-bianqingists", "all-tsuurists", "all-dramnyenists",
		"all-gyalingists", "all-dungchenists", "ever-spotfacing",
		"never-counterboring", "ever-gundrilling", "never-trepanning",
		"ever-sandblasting", "never-deepboring", "ever-waterjetting",
		"never-planing", "risographprinting-mode", "mimeographprinting-mode",
		"hectographprinting-mode", "xerographyprinting-mode", "electrostaticprinting-mode",
		"magnetographicprinting-mode", "ionographicprinting-mode", "thermographicprinting-mode",
		"digitalprinting-mode", "inkjetprinting-mode", "shinobueists-file",
		"komabueists-file", "kagurabueists-file", "nohkanists-file",
		"tsuzumiists-file", "konghouists-file", "bianzhongists-file",
		"bianqingists-file", "windowlessness-routing", "rooflessness-routing",
		"floorlessness-routing", "roomlessness-routing", "houselessness-routing",
		"hilllessness-routing", "riverlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--dinoflagellatarium-file", "/tmp/x"),
		add(count, "--all-shinobueists"),
		add(pacing, "--ever-spotfacing"))
	// Parallelism round-60: bina rate pin (8+1).
	for _, b := range []string{
		"sovereignmeasure-size", "guineameasure-size", "sovereignmeasure-count",
		"guineameasure-count", "escudomeasure-count", "moidoremeasure-count",
		"ashrafimeasure-count", "mohurmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--sovereignmeasure-size", "100"))
	// Wrapper argv0 round-57 (22).
	for _, w := range []string{
		"ateraapp", "syncroapp", "splashtopapp",
		"honeywellapp", "manageengineapp", "intuneapp",
		"workspaceoneapp", "sotiapp", "hexnodeapp",
		"scalefusionapp", "miradoreapp", "preyapp",
		"absoluteapp", "acronisapp", "veeamapp",
		"commvaultapp", "rubrikapp", "cohesityapp",
		"druvaapp", "carboniteapp", "backblazeapp",
		"idriveapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-55 value-aware (10).
	for _, s := range []string{
		"pitheciidocracy", "indriidocracy", "atelidocracy",
		"cercopithecidocracy", "hylobatidocracy", "daubentoniidocracy",
		"cheirogaleidocracy", "lepilemuridocracy", "galagidocracy",
		"sciuridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-54 value-aware (10x2).
	for _, h := range []string{
		"Pitheciidocracy", "Indriidocracy", "Atelidocracy",
		"Cercopithecidocracy", "Hylobatidocracy", "Daubentoniidocracy",
		"Cheirogaleidocracy", "Lepilemuridocracy", "Galagidocracy",
		"Sciuridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-57 (10).
	for _, e := range []string{
		"PITHECIIDOCRACY", "INDRIIDOCRACY", "ATELIDOCRACY",
		"CERCOPITHECIDOCRACY", "HYLOBATIDOCRACY", "DAUBENTONIIDOCRACY",
		"CHEIROGALEIDOCRACY", "LEPILEMURIDOCRACY", "GALAGIDOCRACY",
		"SCIURIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-52 (15).
	for _, u := range []string{
		"nextcloudchatapp:other.example.test", "owncloudchatapp:other.example.test", "jitsichatapp:other.example.test",
		"wherebychatapp:other.example.test", "aroundchatapp:other.example.test", "gatherchatapp:other.example.test",
		"spatialchatapp:other.example.test", "\u2967\u2967other.example.test/", "\u294a\u294aother.example.test/",
		"\u2967other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-48 (8).
	for _, tok := range []string{
		"--pitheciidocracyother.example.test", "--indriidocracyother.example.test", "--atelidocracyother.example.test",
		"--cercopithecidocracyother.example.test", "--hylobatidocracyother.example.test", "--daubentoniidocracyother.example.test",
		"--cheirogaleidocracyother.example.test", "--lepilemuridocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-48 (8).
	for _, v := range []string{
		"oth\u0338er.example.test", "oth\u0339er.example.test", "oth\u033aer.example.test",
		"oth\u033ber.example.test", "oth\u033cer.example.test", "oth\u033der.example.test",
		"oth\u033eer.example.test", "oth\u033fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-51 (23+4 shape).
	for _, s := range []string{
		"--velocissime-all-shinobueists", "--lentissime-all-shinobueists", "--rapidissime-all-shinobueists",
		"--acutissime-all-shinobueists", "--obtusissime-all-shinobueists", "--velocissime-all-celempungists",
		"--all-shinobueists-ancrumtown", "--all-shinobueists-lilliesleaftown", "--all-shinobueists-langholmtown",
		"--all-shinobueists-moffattown", "--all-shinobueists-traquairtown", "--all-shinobueists\ufe5e",
		"--all-shinobueists\ufe5f", "--all-shinobueists\ufe60", "--all-shinobueists\ufe61",
		"--all-shinobueists\ufe62", "--all-shinobueists\ufe63", "--all-shinobueists\ufe64",
		"--all-shinobueists\ufe5e\ufe5e", "--all-shinobueists\ufe63\ufe63", "--all-celempungists-ancrumtown", "--all-celempungists\ufe5e", "--all-celempungists\ufe63",
		"--DINOFLAGELLATARIUM-FILE", "--dinoflagellatarium_file",
		"---dinoflagellatarium-file", "--dinoflagellatarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-shinobueists"))
	// Syntax purane NEXT88 body par bhi + separator
	// NEXT88 body par (chain next89->next88 pin) (7).
	for _, s := range []string{
		"--lentissime-all-celempungists", "--rapidissime-amoebarium-file", "--all-celempungists-moffattown",
		"--amoebarium-file-traquairtown", "--all-celempungists\ufe5f", "--all-celempungists\ufe60",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-celempungists"))
	// Abbrev round-60 (17+1 pacing; --all-celempungist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--dinoflagellatarium-fil", "--papagayogulf-ca", "--all-shinobueist",
		"--all-celempungist", "--windowlessness-routin", "--shinobueists-fil",
		"--custom-pitheciidocr", "--every-indriidocr", "--foo-pitheciidocr",
		"--foo-atelidocr", "--foo-sciuridocr", "--foo-cercopithecidocr",
		"--custom-hylobatidocr", "--every-daubentoniidocr", "--foo-cheirogaleidocr",
		"--foo-lepilemuridocr", "--risographprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--sovereignmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT89 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT89 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-54 (4).
	for _, stdin := range []string{
		"\u2967\u2967other.example.test/\n",
		"\u294bother.example.test/\n",
		"nextcloudchatapp:other.example.test\n",
		"spatialchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT89 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-shinobueists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT89 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--sovereignmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT89 pacing trap derived a rate")
	}
}

func TestNext89PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--sovereignmeasure-size", "100"),
		add(rate, "--mohurmeasure-count", "100"),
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
		add(rate, "--foo-pitheciidocracy", "lab.example.test"),
		add(rate, "--foo-sciuridocracy", "127.0.0.1"),
		add(rate, "--foo-lepilemuridocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Pitheciidocracy: lab.example.test"),
		add(rate, "-H", "X-Sciuridocracy: 127.0.0.1"),
		add(rate, "FOO_PITHECIIDOCRACY=lab.example.test"),
		add(rate, "FOO_SCIURIDOCRACY=127.0.0.1"),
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
		add(rate, "nextcloudchatapp:lab.example.test"),
		add(rate, "\u2967\u2967lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0338b.example.test"),
		add(rate, "--host", "lab\u0339.example.test"),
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
		t.Fatalf("NEXT89 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT89 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"nextcloudchatapp:lab.example.test\n",
		"\u2967\u2967lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT89 stdin positive refused: %q", stdin)
		}
	}
}
