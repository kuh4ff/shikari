package core

import (
	"strings"
	"testing"
)

// NEXT73 lease lane: wrapper-r41/config-r44/rate-r44/
// expansion-r36/daemon-r41/negation-r38/list-r37/
// proxy-r35/parallelism-r44/host-value-r39/header-r38/
// env-r41/URL-normalization-r36/syntax-r35/glued-long-r32/
// host-flag-r32/stdin-r38/abbrev-r44 trap refuse proof,
// positive control ke saath (evidence next73 header me).
func TestNext73TrapRefuses(t *testing.T) {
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
		"frigidarium-file", "apodyterium-file", "sacrarium-file",
		"terrarium-file", "vivarium-file", "insectarium-file",
		"serpentarium-file", "scan-frigidarium", "hunt-frigidarium",
		"audit-frigidarium", "sweep-frigidarium", "probe-frigidarium",
		"scan-apodyterium", "hunt-apodyterium", "tyrrheniansea-cap",
		"liguriansea-cap", "balearicsea-cap", "alboransea-cap",
		"marmarasea-cap", "balticsea-cap", "laptevsea-cap",
		"barentssea-cap", "bassstrait-limit", "cookstrait-limit",
		"gibraltarstrait-limit", "malaccastrait-limit", "sundastrait-limit",
		"torresstrait-limit", "hudsonstrait-limit", "all-kethukists",
		"all-kempyangists", "all-demungists", "all-gongists",
		"all-zitherists", "all-autoharpists", "all-dombraists",
		"all-dutarists", "all-tanburists", "all-mandolaists",
		"all-balalaikaists", "all-domraists", "never-titanizing",
		"never-casehardening", "ever-carbonitriding", "always-nitrocarburizing",
		"never-austempering", "ever-martempering", "always-galvannealing",
		"never-electroforming", "willowing-mode", "burling-mode",
		"perching-mode", "gigging-mode", "emerizing-mode",
		"pirning-mode", "quilling-mode", "douping-mode",
		"lenoing-mode", "seersuckering-mode", "kethukists-file",
		"kempyangists-file", "demungists-file", "gongists-file",
		"zitherists-file", "autoharpists-file", "dombraists-file",
		"dutarists-file", "windlessness-routing", "rainlessness-routing",
		"snowlessness-routing", "frostlessness-routing", "stormlessness-routing",
		"breezelessness-routing", "airlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--frigidarium-file", "/tmp/x"),
		add(count, "--all-kethukists"),
		add(pacing, "--never-titanizing"))
	// Parallelism round-44: bina rate pin (8+1).
	for _, b := range []string{
		"kapithe-size", "maris-size", "kapithe-count",
		"maris-count", "achane-count", "hekat-count",
		"oipe-count", "ephah-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--kapithe-size", "100"))
	// Wrapper argv0 round-41 (22).
	for _, w := range []string{
		"asana", "clickup", "notion",
		"airtable", "smartsheet", "wrike",
		"basecamp", "teamworkdotcom", "hiveapp",
		"ntask", "paymo", "flowlu",
		"mondaydotcom", "clockify", "harvestapp",
		"proofhub", "niftypm", "meistertask",
		"todoist", "ticktick", "milanote",
		"codaio",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-39 value-aware (10).
	for _, s := range []string{
		"geocracy", "nautocracy", "militocracy",
		"patriarchy", "matriarchy", "fratriarchy",
		"hagiarchy", "angelarchy", "cosmarchy",
		"demarchy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-38 value-aware (10x2).
	for _, h := range []string{
		"Geocracy", "Nautocracy", "Militocracy",
		"Patriarchy", "Matriarchy", "Fratriarchy",
		"Hagiarchy", "Angelarchy", "Cosmarchy",
		"Demarchy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-41 (10).
	for _, e := range []string{
		"GEOCRACY", "NAUTOCRACY", "MILITOCRACY",
		"PATRIARCHY", "MATRIARCHY", "FRATRIARCHY",
		"HAGIARCHY", "ANGELARCHY", "COSMARCHY",
		"DEMARCHY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-36 (15).
	for _, u := range []string{
		"elgg:other.example.test", "oxwall:other.example.test", "bbpress:other.example.test",
		"buddypress:other.example.test", "vanillaforums:other.example.test", "fudforum:other.example.test",
		"phorum:other.example.test", "\u2907\u2907other.example.test/", "\u2908\u2908other.example.test/",
		"\u2907other.example.test/", "\u2908other.example.test/", "\u2909other.example.test/",
		"\u290aother.example.test/", "\u290bother.example.test/", "\u290cother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-32 (8).
	for _, tok := range []string{
		"--geocracyother.example.test", "--nautocracyother.example.test", "--militocracyother.example.test",
		"--patriarchyother.example.test", "--matriarchyother.example.test", "--fratriarchyother.example.test",
		"--hagiarchyother.example.test", "--angelarchyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-32 (8).
	for _, v := range []string{
		"oth\u1ae0er.example.test", "oth\u1ae1er.example.test", "oth\u1ae2er.example.test",
		"oth\u1ae3er.example.test", "oth\u1ae4er.example.test", "oth\u1ae5er.example.test",
		"oth\u1ae6er.example.test", "oth\u1ae7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-35 (23+4 shape).
	for _, s := range []string{
		"--difficillimi-all-kethukists", "--simillimi-all-kethukists", "--humillimi-all-kethukists",
		"--gracillimi-all-kethukists", "--tenerrimi-all-kethukists", "--difficillimi-all-nyckelharpaists",
		"--all-kethukists-coire", "--all-kethukists-moel", "--all-kethukists-foel",
		"--all-kethukists-cadair", "--all-kethukists-bwlch", "--all-kethukists\u2e30",
		"--all-kethukists\u2e31", "--all-kethukists\u2e32", "--all-kethukists\u2e33",
		"--all-kethukists\u2e34", "--all-kethukists\u2e35", "--all-kethukists\u2e36",
		"--all-kethukists\u2e30\u2e30", "--all-kethukists\u2e35\u2e35", "--all-nyckelharpaists-coire", "--all-nyckelharpaists\u2e30", "--all-nyckelharpaists\u2e35",
		"--FRIGIDARIUM-FILE", "--frigidarium_file",
		"---frigidarium-file", "--frigidarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kethukists"))
	// Syntax purane NEXT71 body par bhi + separator
	// NEXT71 body par (chain next73->next71 pin) (7).
	for _, s := range []string{
		"--simillimi-all-nyckelharpaists", "--humillimi-ossuarium-file", "--all-nyckelharpaists-cadair",
		"--ossuarium-file-bwlch", "--all-nyckelharpaists\u2e31", "--all-nyckelharpaists\u2e32",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-nyckelharpaists"))
	// Abbrev round-44 (17+1 pacing; --all-angklungist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--frigidarium-fil", "--tyrrheniansea-ca", "--all-kethukist",
		"--all-nyckelharpaist", "--windlessness-routin", "--kethukists-fil",
		"--custom-geoc", "--every-nautoc", "--foo-geoc",
		"--foo-militoc", "--foo-demarch", "--foo-patriarch",
		"--custom-matriarch", "--every-fratriarch", "--foo-hagiarch",
		"--foo-angelarch", "--willowing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--kapithe-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT73 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT73 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-38 (4).
	for _, stdin := range []string{
		"\u2907\u2907other.example.test/\n",
		"\u2909other.example.test/\n",
		"elgg:other.example.test\n",
		"phorum:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT73 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-kethukists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT73 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--kapithe-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT73 pacing trap derived a rate")
	}
}

func TestNext73PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--kapithe-size", "100"),
		add(rate, "--ephah-count", "100"),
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
		add(rate, "--foo-geocracy", "lab.example.test"),
		add(rate, "--foo-demarchy", "127.0.0.1"),
		add(rate, "--foo-angelarchy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Geocracy: lab.example.test"),
		add(rate, "-H", "X-Demarchy: 127.0.0.1"),
		add(rate, "FOO_GEOCRACY=lab.example.test"),
		add(rate, "FOO_DEMARCHY=127.0.0.1"),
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
		add(rate, "elgg:lab.example.test"),
		add(rate, "\u2907\u2907lab.example.test/"),
		add(rate, "\u2909lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ae0b.example.test"),
		add(rate, "--host", "lab\u1ae1.example.test"),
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
		t.Fatalf("NEXT73 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT73 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"elgg:lab.example.test\n",
		"\u2907\u2907lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT73 stdin positive refused: %q", stdin)
		}
	}
}
