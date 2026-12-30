package core

import (
	"strings"
	"testing"
)

// NEXT95 lease lane: wrapper-r63/config-r66/rate-r66/
// expansion-r58/daemon-r63/negation-r60/list-r59/
// proxy-r57/parallelism-r66/host-value-r61/header-r60/
// env-r63/URL-normalization-r58/syntax-r57/glued-long-r54/
// host-flag-r54/stdin-r60/abbrev-r66 trap refuse proof,
// positive control ke saath (evidence next95 header me).
func TestNext95TrapRefuses(t *testing.T) {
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
		"chloroflexetarium-file", "nitrospinetarium-file", "thermodesulfobacteriarium-file",
		"dictyoglometarium-file", "fibrobacteretarium-file", "caldisericetarium-file",
		"chrysiogenetarium-file", "scan-chloroflexetarium", "hunt-chloroflexetarium",
		"audit-chloroflexetarium", "sweep-chloroflexetarium", "probe-chloroflexetarium",
		"scan-nitrospinetarium", "hunt-nitrospinetarium", "mannergulf-cap",
		"bonegulf-cap", "patraikosgulf-cap", "euboicgulf-cap",
		"maliangulf-cap", "strymoniangulf-cap", "singitikosgulf-cap",
		"cassandraikosgulf-cap", "estuarinechannel-limit", "straightchannel-limit",
		"sinuouschannel-limit", "wanderingchannel-limit", "anabranchingchannel-limit",
		"reticulatechannel-limit", "labyrinthchannel-limit", "all-rankettists",
		"all-pommerists", "all-zinkists", "all-ophicleidists",
		"all-uilleannists", "all-northumbrianists", "all-saxophonists",
		"all-trombonists", "all-flautists", "all-englishhornists",
		"all-contrabassoonists", "all-heckelphonists", "ever-fulling",
		"never-tucking", "ever-waulking", "never-carding",
		"ever-combing", "never-hackling", "ever-scutching",
		"never-retting", "gelatinobromideprinting-mode", "carbontransferprinting-mode",
		"gumdichromateprinting-mode", "bromoiltransferprinting-mode", "albumensilverprinting-mode",
		"gelatinsilverprinting-mode", "collodionsilverprinting-mode", "silvergelatinprinting-mode",
		"vandykebrownprinting-mode", "diazoprinting-mode", "rankettists-file",
		"pommerists-file", "zinkists-file", "ophicleidists-file",
		"uilleannists-file", "northumbrianists-file", "saxophonists-file",
		"trombonists-file", "headlandlessness-routing", "promontorylessness-routing",
		"capelessness-routing", "pointlessness-routing", "spitlessness-routing",
		"barlessness-routing", "shoallessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--chloroflexetarium-file", "/tmp/x"),
		add(count, "--all-rankettists"),
		add(pacing, "--ever-fulling"))
	// Parallelism round-66: bina rate pin (8+1).
	for _, b := range []string{
		"drammeasure-size", "larimeasure-size", "drammeasure-count",
		"larimeasure-count", "ngultrummeasure-count", "patacameasure-count",
		"kwachameasure-count", "meticalmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--drammeasure-size", "100"))
	// Wrapper argv0 round-63 (22).
	for _, w := range []string{
		"liveagentapp", "tawktoapp", "crispchatapp",
		"driftchatapp", "olarkchatapp", "fullstoryapp",
		"logrocketapp", "heapapp", "rudderstackapp",
		"snowplowapp", "matomoapp", "plausibleapp",
		"simpleanalyticsapp", "freshsalesapp", "teamworkapp",
		"proofhubapp", "ntaskapp", "quireapp",
		"paymoapp", "redboothapp", "freedcampapp",
		"bitrixapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-61 value-aware (10).
	for _, s := range []string{
		"tenrecidocracy", "solenodontidocracy", "nesophontidocracy",
		"erinaceidocracy", "talpidocracy", "soricidocracy",
		"macroscelididocracy", "tupaiidocracy", "cynocephalidocracy",
		"chrysochloridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-60 value-aware (10x2).
	for _, h := range []string{
		"Tenrecidocracy", "Solenodontidocracy", "Nesophontidocracy",
		"Erinaceidocracy", "Talpidocracy", "Soricidocracy",
		"Macroscelididocracy", "Tupaiidocracy", "Cynocephalidocracy",
		"Chrysochloridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-63 (10).
	for _, e := range []string{
		"TENRECIDOCRACY", "SOLENODONTIDOCRACY", "NESOPHONTIDOCRACY",
		"ERINACEIDOCRACY", "TALPIDOCRACY", "SORICIDOCRACY",
		"MACROSCELIDIDOCRACY", "TUPAIIDOCRACY", "CYNOCEPHALIDOCRACY",
		"CHRYSOCHLORIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-58 (15).
	for _, u := range []string{
		"fluffychatapp:other.example.test", "linphoneapp:other.example.test", "baresipapp:other.example.test",
		"mumbleapp:other.example.test", "teamspeakapp:other.example.test", "ventriloapp:other.example.test",
		"raidcallapp:other.example.test", "\u298b\u298bother.example.test/", "\u294a\u294aother.example.test/",
		"\u298bother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-54 (8).
	for _, tok := range []string{
		"--tenrecidocracyother.example.test", "--solenodontidocracyother.example.test", "--nesophontidocracyother.example.test",
		"--erinaceidocracyother.example.test", "--talpidocracyother.example.test", "--soricidocracyother.example.test",
		"--macroscelididocracyother.example.test", "--tupaiidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-54 (8).
	for _, v := range []string{
		"oth\u0369er.example.test", "oth\u036aer.example.test", "oth\u036ber.example.test",
		"oth\u036cer.example.test", "oth\u036der.example.test", "oth\u036eer.example.test",
		"oth\u036fer.example.test", "oth\u0591er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-57 (23+4 shape).
	for _, s := range []string{
		"--nitidissime-all-rankettists", "--candidissime-all-rankettists", "--purissime-all-rankettists",
		"--fortunatissime-all-rankettists", "--piissime-all-rankettists", "--nitidissime-all-curtalists",
		"--all-rankettists-cupartown", "--all-rankettists-standrewstown", "--all-rankettists-anstruthertown",
		"--all-rankettists-pittenweemtown", "--all-rankettists-crailtown", "--all-rankettists\u219e",
		"--all-rankettists\u219f", "--all-rankettists\u21a0", "--all-rankettists\u21a1",
		"--all-rankettists\u21a2", "--all-rankettists\u21a3", "--all-rankettists\u21a4",
		"--all-rankettists\u219e\u219e", "--all-rankettists\u21a3\u21a3", "--all-curtalists-cupartown", "--all-curtalists\u219e", "--all-curtalists\u21a3",
		"--CHLOROFLEXETARIUM-FILE", "--chloroflexetarium_file",
		"---chloroflexetarium-file", "--chloroflexetarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-rankettists"))
	// Syntax purane NEXT94 body par bhi + separator
	// NEXT94 body par (chain next95->next94 pin) (7).
	for _, s := range []string{
		"--candidissime-all-curtalists", "--purissime-thermotogetarium-file", "--all-curtalists-pittenweemtown",
		"--thermotogetarium-file-crailtown", "--all-curtalists\u219f", "--all-curtalists\u21a0",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-curtalists"))
	// Abbrev round-66 (17+1 pacing; --all-curtalist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--chloroflexetarium-fil", "--mannergulf-ca", "--all-rankettist",
		"--all-curtalist", "--headlandlessness-routin", "--rankettists-fil",
		"--custom-tenrecidocr", "--every-solenodontidocr", "--foo-tenrecidocr",
		"--foo-nesophontidocr", "--foo-chrysochloridocr", "--foo-erinaceidocr",
		"--custom-talpidocr", "--every-soricidocr", "--foo-macroscelididocr",
		"--foo-tupaiidocr", "--gelatinobromideprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--drammeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT95 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT95 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-60 (4).
	for _, stdin := range []string{
		"\u298b\u298bother.example.test/\n",
		"\u294bother.example.test/\n",
		"fluffychatapp:other.example.test\n",
		"raidcallapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT95 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-rankettists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT95 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--drammeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT95 pacing trap derived a rate")
	}
}

func TestNext95PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--drammeasure-size", "100"),
		add(rate, "--meticalmeasure-count", "100"),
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
		add(rate, "--foo-tenrecidocracy", "lab.example.test"),
		add(rate, "--foo-chrysochloridocracy", "127.0.0.1"),
		add(rate, "--foo-tupaiidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Tenrecidocracy: lab.example.test"),
		add(rate, "-H", "X-Chrysochloridocracy: 127.0.0.1"),
		add(rate, "FOO_TENRECIDOCRACY=lab.example.test"),
		add(rate, "FOO_CHRYSOCHLORIDOCRACY=127.0.0.1"),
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
		add(rate, "fluffychatapp:lab.example.test"),
		add(rate, "\u298b\u298blab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0369b.example.test"),
		add(rate, "--host", "lab\u036a.example.test"),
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
		t.Fatalf("NEXT95 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT95 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"fluffychatapp:lab.example.test\n",
		"\u298b\u298blab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT95 stdin positive refused: %q", stdin)
		}
	}
}
