package core

import (
	"strings"
	"testing"
)

// NEXT77 lease lane: wrapper-r45/config-r48/rate-r48/
// expansion-r40/daemon-r45/negation-r42/list-r41/
// proxy-r39/parallelism-r48/host-value-r43/header-r42/
// env-r45/URL-normalization-r40/syntax-r39/glued-long-r36/
// host-flag-r36/stdin-r42/abbrev-r48 trap refuse proof,
// positive control ke saath (evidence next77 header me).
func TestNext77TrapRefuses(t *testing.T) {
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
		"oceanarium-file", "dolphinarium-file", "penguinarium-file",
		"planetarium-file", "aquarium-file", "elephantarium-file",
		"hippopotamarium-file", "scan-oceanarium", "hunt-oceanarium",
		"audit-oceanarium", "sweep-oceanarium", "probe-oceanarium",
		"scan-dolphinarium", "hunt-dolphinarium", "amundsensea-cap",
		"bellingshausensea-cap", "mawsonsea-cap", "azovsea-cap",
		"caspiansea-cap", "blacksea-cap", "redsea-cap",
		"deadsea-cap", "hormuzstrait-limit", "foveauxstrait-limit",
		"mozambiquechannel-limit", "englishchannel-limit", "irishchannel-limit",
		"northchannel-limit", "saintgeorgechannel-limit", "all-sarodists",
		"all-veenaists", "all-mridangamists", "all-bansuriists",
		"all-shehnaiists", "all-sarangiists", "all-santoorists",
		"all-pakhawajists", "all-ghatamists", "all-kanjiraists",
		"all-morchangists", "all-ektaraists", "never-fluxing",
		"ever-tinning", "never-soldering", "ever-riveting",
		"never-annealing", "ever-stamping", "never-punching",
		"ever-milling", "liming-mode", "fleshing-mode",
		"shaving-mode", "toggling-mode", "graining-mode",
		"marbling-mode", "gilding-mode", "tooling-mode",
		"casingin-mode", "dyeing-mode", "sarodists-file",
		"veenaists-file", "mridangamists-file", "bansuriists-file",
		"shehnaiists-file", "sarangiists-file", "santoorists-file",
		"pakhawajists-file", "sunlightlessness-routing", "darknesslessness-routing",
		"nightlessness-routing", "brightnesslessness-routing", "dimnesslessness-routing",
		"murkinesslessness-routing", "obscuritylessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--oceanarium-file", "/tmp/x"),
		add(count, "--all-sarodists"),
		add(pacing, "--never-fluxing"))
	// Parallelism round-48: bina rate pin (8+1).
	for _, b := range []string{
		"pechysmeasure-size", "kondylosmeasure-size", "pechysmeasure-count",
		"kondylosmeasure-count", "palaistemeasure-count", "dichasmeasure-count",
		"lichasmeasure-count", "orthodoronmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--pechysmeasure-size", "100"))
	// Wrapper argv0 round-45 (22).
	for _, w := range []string{
		"xeroaccount", "quickbooksapp", "sageintacct",
		"netsuiteerp", "sapbusiness", "oraclefusion",
		"dynamics365", "freshbooksapp", "waveaccount",
		"zohobooksapp", "tallyprime", "busyaccounting",
		"margerp", "vyaparbilling", "khataapp",
		"profitbooks", "clearbooksapp", "zohoinventory",
		"odooaccounting", "myobaccount", "freeagentapp",
		"kashflowapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-43 value-aware (10).
	for _, s := range []string{
		"ichthyocracy", "ornithocracy", "herpetocracy",
		"batrachocracy", "cnidocracy", "cosmocracy",
		"mycocracy", "bryocracy", "cephalopodocracy",
		"gastropodocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-42 value-aware (10x2).
	for _, h := range []string{
		"Ichthyocracy", "Ornithocracy", "Herpetocracy",
		"Batrachocracy", "Cnidocracy", "Cosmocracy",
		"Mycocracy", "Bryocracy", "Cephalopodocracy",
		"Gastropodocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-45 (10).
	for _, e := range []string{
		"ICHTHYOCRACY", "ORNITHOCRACY", "HERPETOCRACY",
		"BATRACHOCRACY", "CNIDOCRACY", "COSMOCRACY",
		"MYCOCRACY", "BRYOCRACY", "CEPHALOPODOCRACY",
		"GASTROPODOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-40 (15).
	for _, u := range []string{
		"matrixchat:other.example.test", "discordapp:other.example.test", "slackapp:other.example.test",
		"fluffychat:other.example.test", "nhekochat:other.example.test", "gomuksapp:other.example.test",
		"cinnychat:other.example.test", "\u291f\u291fother.example.test/", "\u2920\u2920other.example.test/",
		"\u291fother.example.test/", "\u2920other.example.test/", "\u2921other.example.test/",
		"\u2922other.example.test/", "\u2923other.example.test/", "\u2924other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-36 (8).
	for _, tok := range []string{
		"--ichthyocracyother.example.test", "--ornithocracyother.example.test", "--herpetocracyother.example.test",
		"--batrachocracyother.example.test", "--cnidocracyother.example.test", "--cosmocracyother.example.test",
		"--mycocracyother.example.test", "--bryocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-36 (8).
	for _, v := range []string{
		"oth\u1dd8er.example.test", "oth\u1dd9er.example.test", "oth\u1ddaer.example.test",
		"oth\u1ddber.example.test", "oth\u1ddcer.example.test", "oth\u1ddder.example.test",
		"oth\u1ddeer.example.test", "oth\u1ddfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-39 (23+4 shape).
	for _, s := range []string{
		"--pauperrimi-all-sarodists", "--veterrimi-all-sarodists", "--macerrimi-all-sarodists",
		"--dissimillimi-all-sarodists", "--maximissimi-all-sarodists", "--pauperrimi-all-erhuists",
		"--all-sarodists-aberystwyth", "--all-sarodists-llandudno", "--all-sarodists-caernarfon",
		"--all-sarodists-conwycastle", "--all-sarodists-wrexhamtown", "--all-sarodists\u2e4d",
		"--all-sarodists\u2e4e", "--all-sarodists\u2e4f", "--all-sarodists\u2e50",
		"--all-sarodists\u2e51", "--all-sarodists\u2e52", "--all-sarodists\u2e53",
		"--all-sarodists\u2e4d\u2e4d", "--all-sarodists\u2e52\u2e52", "--all-erhuists-aberystwyth", "--all-erhuists\u2e4d", "--all-erhuists\u2e52",
		"--OCEANARIUM-FILE", "--oceanarium_file",
		"---oceanarium-file", "--oceanarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sarodists"))
	// Syntax purane NEXT76 body par bhi + separator
	// NEXT76 body par (chain next77->next76 pin) (7).
	for _, s := range []string{
		"--veterrimi-all-erhuists", "--macerrimi-lepidopterarium-file", "--all-erhuists-conwycastle",
		"--lepidopterarium-file-wrexhamtown", "--all-erhuists\u2e4e", "--all-erhuists\u2e4f",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-erhuists"))
	// Abbrev round-48 (17+1 pacing; --all-erhuist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--oceanarium-fil", "--amundsensea-ca", "--all-sarodist",
		"--all-erhuist", "--sunlightlessness-routin", "--sarodists-fil",
		"--custom-ichthyocr", "--every-ornitho", "--foo-ichthyocr",
		"--foo-herpetocr", "--foo-gastropod", "--foo-batrachoc",
		"--custom-cnidocr", "--every-cosmocr", "--foo-mycocra",
		"--foo-bryocra", "--liming-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--pechysmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT77 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT77 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-42 (4).
	for _, stdin := range []string{
		"\u291f\u291fother.example.test/\n",
		"\u2921other.example.test/\n",
		"matrixchat:other.example.test\n",
		"cinnychat:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT77 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-sarodists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT77 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--pechysmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT77 pacing trap derived a rate")
	}
}

func TestNext77PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--pechysmeasure-size", "100"),
		add(rate, "--orthodoronmeasure-count", "100"),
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
		add(rate, "--foo-ichthyocracy", "lab.example.test"),
		add(rate, "--foo-gastropodocracy", "127.0.0.1"),
		add(rate, "--foo-bryocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Ichthyocracy: lab.example.test"),
		add(rate, "-H", "X-Gastropodocracy: 127.0.0.1"),
		add(rate, "FOO_ICHTHYOCRACY=lab.example.test"),
		add(rate, "FOO_GASTROPODOCRACY=127.0.0.1"),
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
		add(rate, "matrixchat:lab.example.test"),
		add(rate, "\u291f\u291flab.example.test/"),
		add(rate, "\u2921lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1dd8b.example.test"),
		add(rate, "--host", "lab\u1dd9.example.test"),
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
		t.Fatalf("NEXT77 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT77 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"matrixchat:lab.example.test\n",
		"\u291f\u291flab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT77 stdin positive refused: %q", stdin)
		}
	}
}
