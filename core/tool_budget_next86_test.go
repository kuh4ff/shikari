package core

import (
	"strings"
	"testing"
)

// NEXT86 lease lane: wrapper-r54/config-r57/rate-r57/
// expansion-r49/daemon-r54/negation-r51/list-r50/
// proxy-r48/parallelism-r57/host-value-r52/header-r51/
// env-r54/URL-normalization-r49/syntax-r48/glued-long-r45/
// host-flag-r45/stdin-r51/abbrev-r57 trap refuse proof,
// positive control ke saath (evidence next86 header me).
func TestNext86TrapRefuses(t *testing.T) {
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
		"aphidarium-file", "centipedearium-file", "millipedearium-file",
		"pillbugarium-file", "woodlousearium-file", "silverfisharium-file",
		"booklousearium-file", "scan-aphidarium", "hunt-aphidarium",
		"audit-aphidarium", "sweep-aphidarium", "probe-aphidarium",
		"scan-centipedearium", "hunt-centipedearium", "penasgulf-cap",
		"corcovadogulf-cap", "tehuantepecgulf-cap", "spencergulf-cap",
		"thailandgulf-cap", "bathurstgulf-cap", "exmouthgulf-cap",
		"mainegulf-cap", "anchoragechannel-limit", "pilotchannel-limit",
		"dredgedchannel-limit", "markedchannel-limit", "buoyedchannel-limit",
		"lightedchannel-limit", "beaconchannel-limit", "all-ajaengists",
		"all-piriists", "all-taepyeongsoists", "all-sogeumists",
		"all-hyangbipaists", "all-danbauists", "all-dantranhists",
		"all-dannguyetists", "all-ranatists", "all-khimists",
		"all-dansenists", "all-sawduangists", "never-milling",
		"ever-deburring", "never-chamfering", "never-scraping",
		"ever-skiving", "ever-fluting", "never-gashing",
		"never-slotting", "aquatintengraving-mode", "softgroundetching-mode",
		"hardgroundetching-mode", "sugarliftetching-mode", "spitbiteetching-mode",
		"whitegroundetching-mode", "heliogravureprinting-mode", "collotypeprinting-mode",
		"letterpressprinting-mode", "flexographyprinting-mode", "ajaengists-file",
		"piriists-file", "taepyeongsoists-file", "sogeumists-file",
		"hyangbipaists-file", "danbauists-file", "dantranhists-file",
		"dannguyetists-file", "dreamlessness-routing", "selflessness-routing",
		"baselessness-routing", "thornlessness-routing", "leaflessness-routing",
		"branchlessness-routing", "stemlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--aphidarium-file", "/tmp/x"),
		add(count, "--all-ajaengists"),
		add(pacing, "--never-milling"))
	// Parallelism round-57: bina rate pin (8+1).
	for _, b := range []string{
		"solidusmeasure-size", "tremissismeasure-size", "solidusmeasure-count",
		"tremissismeasure-count", "follismeasure-count", "nummusmeasure-count",
		"antoninianusmeasure-count", "bezantmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--solidusmeasure-size", "100"))
	// Wrapper argv0 round-54 (22).
	for _, w := range []string{
		"trustwaveapp", "esentireapp", "tenableapp",
		"qualysapp", "darktraceapp", "vectraapp",
		"extrahopapp", "corelightapp", "zeekapp",
		"suricataapp", "snortapp", "wazuhapp",
		"graylogapp", "logrhythmapp", "exabeamapp",
		"securonixapp", "guruculapp", "fortinetapp",
		"paloaltoapp", "checkpointapp", "juniperapp",
		"aristaapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-52 value-aware (10).
	for _, s := range []string{
		"cuniculocracy", "caprocracy", "ovicracy",
		"cervocracy", "taurocracy", "porcinocracy",
		"murinocracy", "leporinocracy", "cervinocracy",
		"suidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-51 value-aware (10x2).
	for _, h := range []string{
		"Cuniculocracy", "Caprocracy", "Ovicracy",
		"Cervocracy", "Taurocracy", "Porcinocracy",
		"Murinocracy", "Leporinocracy", "Cervinocracy",
		"Suidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-54 (10).
	for _, e := range []string{
		"CUNICULOCRACY", "CAPROCRACY", "OVICRACY",
		"CERVOCRACY", "TAUROCRACY", "PORCINOCRACY",
		"MURINOCRACY", "LEPORINOCRACY", "CERVINOCRACY",
		"SUIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-49 (15).
	for _, u := range []string{
		"telegramchatapp:other.example.test", "whatsappchatapp:other.example.test", "signalchatapp:other.example.test",
		"discordchatapp:other.example.test", "slackchatapp:other.example.test", "viberchatapp:other.example.test",
		"linechatapp:other.example.test", "\u2955\u2955other.example.test/", "\u294a\u294aother.example.test/",
		"\u2955other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-45 (8).
	for _, tok := range []string{
		"--cuniculocracyother.example.test", "--caprocracyother.example.test", "--ovicracyother.example.test",
		"--cervocracyother.example.test", "--taurocracyother.example.test", "--porcinocracyother.example.test",
		"--murinocracyother.example.test", "--leporinocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-45 (8).
	for _, v := range []string{
		"oth\u0320er.example.test", "oth\u0321er.example.test", "oth\u0322er.example.test",
		"oth\u0323er.example.test", "oth\u0324er.example.test", "oth\u0325er.example.test",
		"oth\u0326er.example.test", "oth\u0327er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-48 (23+4 shape).
	for _, s := range []string{
		"--laetissime-all-ajaengists", "--tristissime-all-ajaengists", "--dulcissime-all-ajaengists",
		"--suavissime-all-ajaengists", "--mitissime-all-ajaengists", "--laetissime-all-pipaists",
		"--all-ajaengists-irvinetown", "--all-ajaengists-ayrshiretown", "--all-ajaengists-dumfriestown",
		"--all-ajaengists-galashielstown", "--all-ajaengists-hawicktown", "--all-ajaengists\u2e2a",
		"--all-ajaengists\u2e2b", "--all-ajaengists\u2e2c", "--all-ajaengists\u2e2d",
		"--all-ajaengists\u2e2e", "--all-ajaengists\u2e2f", "--all-ajaengists\u205f",
		"--all-ajaengists\u2e2a\u2e2a", "--all-ajaengists\u2e2f\u2e2f", "--all-pipaists-irvinetown", "--all-pipaists\u2e2a", "--all-pipaists\u2e2f",
		"--APHIDARIUM-FILE", "--aphidarium_file",
		"---aphidarium-file", "--aphidarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-ajaengists"))
	// Syntax purane NEXT85 body par bhi + separator
	// NEXT85 body par (chain next86->next85 pin) (7).
	for _, s := range []string{
		"--tristissime-all-pipaists", "--dulcissime-mantisarium-file", "--all-pipaists-galashielstown",
		"--mantisarium-file-hawicktown", "--all-pipaists\u2e2b", "--all-pipaists\u2e2c",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-pipaists"))
	// Abbrev round-57 (17+1 pacing; --all-pipaist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--aphidarium-fil", "--penasgulf-ca", "--all-ajaengist",
		"--all-pipaist", "--dreamlessness-routin", "--ajaengists-fil",
		"--custom-cuniculocr", "--every-caprocr", "--foo-cuniculocr",
		"--foo-ovicr", "--foo-suidocr", "--foo-cervocr",
		"--custom-taurocr", "--every-porcinocr", "--foo-murinocr",
		"--foo-leporinocr", "--aquatintengraving-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--solidusmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT86 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT86 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-51 (4).
	for _, stdin := range []string{
		"\u2955\u2955other.example.test/\n",
		"\u294bother.example.test/\n",
		"telegramchatapp:other.example.test\n",
		"linechatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT86 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-ajaengists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT86 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--solidusmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT86 pacing trap derived a rate")
	}
}

func TestNext86PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--solidusmeasure-size", "100"),
		add(rate, "--bezantmeasure-count", "100"),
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
		add(rate, "--foo-cuniculocracy", "lab.example.test"),
		add(rate, "--foo-suidocracy", "127.0.0.1"),
		add(rate, "--foo-leporinocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Cuniculocracy: lab.example.test"),
		add(rate, "-H", "X-Suidocracy: 127.0.0.1"),
		add(rate, "FOO_CUNICULOCRACY=lab.example.test"),
		add(rate, "FOO_SUIDOCRACY=127.0.0.1"),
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
		add(rate, "telegramchatapp:lab.example.test"),
		add(rate, "\u2955\u2955lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0320b.example.test"),
		add(rate, "--host", "lab\u0321.example.test"),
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
		t.Fatalf("NEXT86 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT86 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"telegramchatapp:lab.example.test\n",
		"\u2955\u2955lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT86 stdin positive refused: %q", stdin)
		}
	}
}
