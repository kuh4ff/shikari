package core

import (
	"strings"
	"testing"
)

// NEXT67 lease lane: wrapper-r35/config-r38/rate-r38/
// expansion-r30/daemon-r35/negation-r32/list-r31/
// proxy-r29/parallelism-r38/host-value-r33/header-r32/
// env-r35/URL-normalization-r30/syntax-r29/glued-long-r26/
// host-flag-r26/stdin-r32/abbrev-r38 trap refuse proof,
// positive control ke saath (evidence next67 header me).
func TestNext67TrapRefuses(t *testing.T) {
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
		"evangeliarium-file", "epistolarium-file", "benedictionale-file",
		"pontificale-file", "ordinale-file", "customarium-file",
		"consuetudinary-file", "scan-evangeliarium", "hunt-evangeliarium",
		"audit-evangeliarium", "sweep-evangeliarium", "probe-evangeliarium",
		"scan-epistolarium", "hunt-epistolarium", "mozambique-cap",
		"somali-cap", "guianas-cap", "antilles-cap",
		"florida-cap", "alaska-cap", "aleutian-cap",
		"kamchatka-cap", "gibraltar-limit", "bosphorus-limit",
		"dardanelles-limit", "hormuz-limit", "kerch-limit",
		"tsushima-limit", "qiongzhou-limit", "all-mbirists",
		"all-kalimbists", "all-likembists", "all-sanzaists",
		"all-marimbists", "all-xylophonists", "all-vibraphonists",
		"all-glockenspielists", "all-celestists", "all-harpsichordists",
		"all-clavichordists", "all-virginalists", "never-boronizing",
		"ever-carburizing", "always-nitriding", "never-sulphurizing",
		"ever-tellurizing", "always-selenizing", "never-arsenizing",
		"ever-antimonizing", "carding-mode", "gilling-mode",
		"roving-mode", "tanning-mode", "currying-mode",
		"tawing-mode", "chamoising-mode", "glazing-mode",
		"boarding-mode", "staking-mode", "mbirists-file",
		"kalimbists-file", "likembists-file", "sanzaists-file",
		"marimbists-file", "xylophonists-file", "vibraphonists-file",
		"glockenspielists-file", "atramentousness-routing", "piceousness-routing",
		"nigrescence-routing", "umbrageousness-routing", "fuliginousness-routing",
		"caliginousness-routing", "eclipsedness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--evangeliarium-file", "/tmp/x"),
		add(count, "--all-mbirists"),
		add(pacing, "--never-boronizing"))
	// Parallelism round-38: bina rate pin (8+1).
	for _, b := range []string{
		"congius-size", "sextarius-size", "congius-count",
		"sextarius-count", "hemina-count", "cyathus-count",
		"ligula-count", "acetabulum-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--congius-size", "100"))
	// Wrapper argv0 round-35 (22).
	for _, w := range []string{
		"klaviyo", "braze", "iterable",
		"customerio", "onesignal", "pusher",
		"pubnub", "sendbird", "honeybadger",
		"appsignal", "scoutapm", "postmark",
		"sparkpost", "grooveapp", "uvdesk",
		"convertkit", "activecampaign", "getresponse",
		"aweber", "mailerlite", "omnisend",
		"yotpo",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-33 value-aware (10).
	for _, s := range []string{
		"christocracy", "kritocracy", "plantocracy",
		"petrocracy", "duocracy", "triocracy",
		"tetracracy", "pentacracy", "hexacracy",
		"heptacracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-32 value-aware (10x2).
	for _, h := range []string{
		"Christocracy", "Kritocracy", "Plantocracy",
		"Petrocracy", "Duocracy", "Triocracy",
		"Tetracracy", "Pentacracy", "Hexacracy",
		"Heptacracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-35 (10).
	for _, e := range []string{
		"CHRISTOCRACY", "KRITOCRACY", "PLANTOCRACY",
		"PETROCRACY", "DUOCRACY", "TRIOCRACY",
		"TETRACRACY", "PENTACRACY", "HEXACRACY",
		"HEPTACRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-30 (15).
	for _, u := range []string{
		"osada:other.example.test", "redmatrix:other.example.test", "kbin:other.example.test",
		"pleroma:other.example.test", "akkoma:other.example.test", "gotosocial:other.example.test",
		"patchwork:other.example.test", "\u27e3\u27e3other.example.test/", "\u27e4\u27e4other.example.test/",
		"\u27e3other.example.test/", "\u27e4other.example.test/", "\u27e5other.example.test/",
		"\u27e6other.example.test/", "\u27e7other.example.test/", "\u27e8other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-26 (8).
	for _, tok := range []string{
		"--christocracyother.example.test", "--kritocracyother.example.test", "--plantocracyother.example.test",
		"--petrocracyother.example.test", "--duocracyother.example.test", "--triocracyother.example.test",
		"--tetracracyother.example.test", "--pentacracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-26 (8).
	for _, v := range []string{
		"oth\u1ab0er.example.test", "oth\u1ab1er.example.test", "oth\u1ab2er.example.test",
		"oth\u1ab3er.example.test", "oth\u1ab4er.example.test", "oth\u1ab5er.example.test",
		"oth\u1ab6er.example.test", "oth\u1ab7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-29 (23+4 shape).
	for _, s := range []string{
		"--crassi-all-mbirists", "--tenui-all-mbirists", "--spissi-all-mbirists",
		"--tardi-all-mbirists", "--bassi-all-mbirists", "--crassi-all-bailaores",
		"--all-mbirists-mynydd", "--all-mbirists-coed", "--all-mbirists-glyn",
		"--all-mbirists-rhyd", "--all-mbirists-cwm", "--all-mbirists\u2026",
		"--all-mbirists\u00b7", "--all-mbirists\u203b", "--all-mbirists\u2042",
		"--all-mbirists\u2053", "--all-mbirists\u00a7", "--all-mbirists\u2020",
		"--all-mbirists\u2026\u2026", "--all-mbirists\u00a7\u00a7", "--all-bailaores-mynydd", "--all-bailaores\u2026", "--all-bailaores\u00a7",
		"--EVANGELIARIUM-FILE", "--evangeliarium_file",
		"---evangeliarium-file", "--evangeliarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-mbirists"))
	// Syntax purane NEXT66 body par bhi + separator
	// NEXT66 body par (chain next67->next66 pin) (7).
	for _, s := range []string{
		"--tenui-all-bailaores", "--spissi-antiphonale-file", "--all-bailaores-rhyd",
		"--antiphonale-file-cwm", "--all-bailaores\u00b7", "--all-bailaores\u203b",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-bailaores"))
	// Abbrev round-38 (17+1 pacing; --all-bailaore pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--evangeliarium-fil", "--mozambique-ca", "--all-mbirist",
		"--all-bailaore", "--atramentousness-routin", "--mbirists-fil",
		"--custom-christocr", "--every-kritocr", "--foo-christocr",
		"--foo-plantocr", "--foo-heptacrac", "--foo-petrocrac",
		"--custom-duocrac", "--every-triocrac", "--foo-tetracrac",
		"--foo-pentacrac", "--carding-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--congius-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT67 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT67 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-32 (4).
	for _, stdin := range []string{
		"\u27e3\u27e3other.example.test/\n",
		"\u27e5other.example.test/\n",
		"osada:other.example.test\n",
		"patchwork:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT67 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-mbirists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT67 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--congius-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT67 pacing trap derived a rate")
	}
}

func TestNext67PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--congius-size", "100"),
		add(rate, "--acetabulum-count", "100"),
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
		add(rate, "--foo-christocracy", "lab.example.test"),
		add(rate, "--foo-heptacracy", "127.0.0.1"),
		add(rate, "--foo-pentacracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Christocracy: lab.example.test"),
		add(rate, "-H", "X-Heptacracy: 127.0.0.1"),
		add(rate, "FOO_CHRISTOCRACY=lab.example.test"),
		add(rate, "FOO_HEPTACRACY=127.0.0.1"),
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
		add(rate, "osada:lab.example.test"),
		add(rate, "\u27e3\u27e3lab.example.test/"),
		add(rate, "\u27e5lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ab0b.example.test"),
		add(rate, "--host", "lab\u1ab1.example.test"),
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
		t.Fatalf("NEXT67 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT67 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"osada:lab.example.test\n",
		"\u27e3\u27e3lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT67 stdin positive refused: %q", stdin)
		}
	}
}
