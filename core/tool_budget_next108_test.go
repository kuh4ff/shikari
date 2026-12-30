package core

import (
	"strings"
	"testing"
)

// NEXT108 lease lane: wrapper-r76/config-r79/rate-r79/
// expansion-r71/daemon-r76/negation-r73/list-r72/
// proxy-r70/parallelism-r79/host-value-r74/header-r73/
// env-r76/URL-normalization-r71/syntax-r70/glued-long-r67/
// host-flag-r67/stdin-r73/abbrev-r79 trap refuse proof,
// positive control ke saath (evidence next108 header me).
func TestNext108TrapRefuses(t *testing.T) {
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
		"skadiarchaeotarium-file", "tyrfingarchaeotarium-file", "gramarchaeotarium-file",
		"mimingarchaeotarium-file", "hofudarchaeotarium-file", "laevateinnarchaeotarium-file",
		"mistilteinnarchaeotarium-file", "scan-skadiarchaeotarium", "hunt-skadiarchaeotarium",
		"audit-skadiarchaeotarium", "sweep-skadiarchaeotarium", "probe-skadiarchaeotarium",
		"scan-tyrfingarchaeotarium", "hunt-tyrfingarchaeotarium", "jubalstrait-cap",
		"banksstrait-cap", "baeringstrait-cap", "mozambiqustrait-cap",
		"polillostrait-cap", "verdeislandstrait-cap", "canigaostrait-cap",
		"boholstrait-cap", "recirculationchannel-limit", "sluicewaychannel-limit",
		"racewaychannel-limit", "tailbaychannel-limit", "headbaychannel-limit",
		"servicechannel-limit", "supplywaychannel-limit", "all-rebanaists",
		"all-kompangists", "all-hadrahists", "all-marawisists",
		"all-darbukaists", "all-riqists", "all-mazharists",
		"all-bendirists", "all-zarbists", "all-naqaraists",
		"all-atabaqueists", "all-surdoists", "never-ginning",
		"never-twisting", "never-sizing", "ever-beaming",
		"never-drawingin", "ever-reeding", "never-sleying",
		"ever-picking", "miniatureprinting-mode", "kalamprinting-mode",
		"baghprinting-mode", "ajrakprinting-mode", "bandhejprinting-mode",
		"mashruprinting-mode", "patolaprinting-mode", "tieprinting-mode",
		"phulkariprinting-mode", "kanthaprinting-mode", "rebanaists-file",
		"kompangists-file", "hadrahists-file", "marawisists-file",
		"darbukaists-file", "riqists-file", "mazharists-file",
		"bendirists-file", "felllandlessness-routing", "islandlandlessness-routing",
		"mainlandlandlessness-routing", "bushlandlessness-routing", "parklandlessness-routing",
		"timberlandlessness-routing", "saltlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--skadiarchaeotarium-file", "/tmp/x"),
		add(count, "--all-rebanaists"),
		add(pacing, "--never-ginning"))
	// Parallelism round-79: bina rate pin (8+1).
	for _, b := range []string{
		"staterameasure-size", "aspermeasure-size", "staterameasure-count",
		"aspermeasure-count", "akcemeasure-count", "parameasure-count",
		"kurusmeasure-count", "groszmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--staterameasure-size", "100"))
	// Wrapper argv0 round-76 (22).
	for _, w := range []string{
		"podcoveapp", "podinletapp", "podlagoonapp",
		"podreefapp", "podshoalapp", "podtideapp",
		"podsurfapp", "poddriftapp", "podcurrentapp",
		"podanchorapp", "podbeaconapp", "podlighthouseapp",
		"podcompassapp", "podvoyageapp", "podjourneyapp",
		"podwanderapp", "podroamapp", "podtrekapp",
		"podtrailapp", "podsummitapp", "podvalleyapp",
		"podcanyonapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-74 value-aware (10).
	for _, s := range []string{
		"gekkonidocracy", "agamidocracy", "iguanidocracy",
		"scincidocracy", "lacertidocracy", "varanidocracy",
		"anguidocracy", "dibamidocracy", "cordylidocracy",
		"teiidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-73 value-aware (10x2).
	for _, h := range []string{
		"Gekkonidocracy", "Agamidocracy", "Iguanidocracy",
		"Scincidocracy", "Lacertidocracy", "Varanidocracy",
		"Anguidocracy", "Dibamidocracy", "Cordylidocracy",
		"Teiidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-76 (10).
	for _, e := range []string{
		"GEKKONIDOCRACY", "AGAMIDOCRACY", "IGUANIDOCRACY",
		"SCINCIDOCRACY", "LACERTIDOCRACY", "VARANIDOCRACY",
		"ANGUIDOCRACY", "DIBAMIDOCRACY", "CORDYLIDOCRACY",
		"TEIIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-71 (15).
	for _, u := range []string{
		"remoteapp:other.example.test", "oysterapp:other.example.test", "velocityapp:other.example.test",
		"jazzhrapp:other.example.test", "doverapp:other.example.test", "kulaapp:other.example.test",
		"talentlyftapp:other.example.test", "\u2235\u2235other.example.test/", "\u294a\u294aother.example.test/",
		"\u2235other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-67 (8).
	for _, tok := range []string{
		"--gekkonidocracyother.example.test", "--agamidocracyother.example.test", "--iguanidocracyother.example.test",
		"--scincidocracyother.example.test", "--lacertidocracyother.example.test", "--varanidocracyother.example.test",
		"--anguidocracyother.example.test", "--dibamidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-67 (8).
	for _, v := range []string{
		"oth\u05f2er.example.test", "oth\u05f3er.example.test", "oth\u05f4er.example.test",
		"oth\u05f5er.example.test", "oth\u05f6er.example.test", "oth\u05f7er.example.test",
		"oth\u05f8er.example.test", "oth\u05f9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-70 (23+4 shape).
	for _, s := range []string{
		"--ignobilissime-all-rebanaists", "--mobilissime-all-rebanaists", "--immobilissime-all-rebanaists",
		"--stabilissime-all-rebanaists", "--probabilissime-all-rebanaists", "--ignobilissime-all-chitarroneists",
		"--all-rebanaists-kilmartintown", "--all-rebanaists-lochgilpheadtown", "--all-rebanaists-tarberttown",
		"--all-rebanaists-inveraraytown", "--all-rebanaists-dunoontown", "--all-rebanaists\u21f9",
		"--all-rebanaists\u21fa", "--all-rebanaists\u21fb", "--all-rebanaists\u21fc",
		"--all-rebanaists\u21fd", "--all-rebanaists\u21fe", "--all-rebanaists\u21ff",
		"--all-rebanaists\u21f9\u21f9", "--all-rebanaists\u21fe\u21fe", "--all-chitarroneists-kilmartintown", "--all-chitarroneists\u21f9", "--all-chitarroneists\u21fe",
		"--SKADIARCHAEOTARIUM-FILE", "--skadiarchaeotarium_file",
		"---skadiarchaeotarium-file", "--skadiarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-rebanaists"))
	// Syntax purane NEXT107 body par bhi + separator
	// NEXT107 body par (chain next108->next107 pin) (7).
	for _, s := range []string{
		"--mobilissime-all-chitarroneists", "--immobilissime-gudrunarchaeotarium-file", "--all-chitarroneists-inveraraytown",
		"--gudrunarchaeotarium-file-dunoontown", "--all-chitarroneists\u21fa", "--all-chitarroneists\u21fb",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-chitarroneists"))
	// Abbrev round-79 (17+1 pacing; --all-chitarroneist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--skadiarchaeotarium-fil", "--jubalstrait-ca", "--all-rebanaist",
		"--all-chitarroneist", "--felllandlessness-routin", "--rebanaists-fil",
		"--custom-gekkonidocr", "--every-agamidocr", "--foo-gekkonidocr",
		"--foo-iguanidocr", "--foo-teiidocr", "--foo-scincidocr",
		"--custom-lacertidocr", "--every-varanidocr", "--foo-anguidocr",
		"--foo-dibamidocr", "--miniatureprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--staterameasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT108 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT108 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-73 (4).
	for _, stdin := range []string{
		"\u2235\u2235other.example.test/\n",
		"\u294bother.example.test/\n",
		"remoteapp:other.example.test\n",
		"talentlyftapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT108 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-rebanaists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT108 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--staterameasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT108 pacing trap derived a rate")
	}
}

func TestNext108PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--staterameasure-size", "100"),
		add(rate, "--groszmeasure-count", "100"),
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
		add(rate, "--foo-gekkonidocracy", "lab.example.test"),
		add(rate, "--foo-teiidocracy", "127.0.0.1"),
		add(rate, "--foo-dibamidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Gekkonidocracy: lab.example.test"),
		add(rate, "-H", "X-Teiidocracy: 127.0.0.1"),
		add(rate, "FOO_GEKKONIDOCRACY=lab.example.test"),
		add(rate, "FOO_TEIIDOCRACY=127.0.0.1"),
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
		add(rate, "remoteapp:lab.example.test"),
		add(rate, "\u2235\u2235lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05f2b.example.test"),
		add(rate, "--host", "lab\u05f3.example.test"),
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
		t.Fatalf("NEXT108 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT108 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"remoteapp:lab.example.test\n",
		"\u2235\u2235lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT108 stdin positive refused: %q", stdin)
		}
	}
}
