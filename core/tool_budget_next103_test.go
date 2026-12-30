package core

import (
	"strings"
	"testing"
)

// NEXT103 lease lane: wrapper-r71/config-r74/rate-r74/
// expansion-r66/daemon-r71/negation-r68/list-r67/
// proxy-r65/parallelism-r74/host-value-r69/header-r68/
// env-r71/URL-normalization-r66/syntax-r65/glued-long-r62/
// host-flag-r62/stdin-r68/abbrev-r74 trap refuse proof,
// positive control ke saath (evidence next103 header me).
func TestNext103TrapRefuses(t *testing.T) {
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
		"hermodarchaeotarium-file", "magniarchaeotarium-file", "modiarchaeotarium-file",
		"eirarchaeotarium-file", "gefjunarchaeotarium-file", "sjofnarchaeotarium-file",
		"nannaarchaeotarium-file", "scan-hermodarchaeotarium", "hunt-hermodarchaeotarium",
		"audit-hermodarchaeotarium", "sweep-hermodarchaeotarium", "probe-hermodarchaeotarium",
		"scan-magniarchaeotarium", "hunt-magniarchaeotarium", "osumistrait-cap",
		"kiistrait-cap", "bungostrait-cap", "kanmonstrait-cap",
		"narutostrait-cap", "akashistrait-cap", "jacintostrait-cap",
		"verdestrait-cap", "capillarychannel-limit", "artesianchannel-limit",
		"quickflowchannel-limit", "stemflowchannel-limit", "overlandchannel-limit",
		"preferentialchannel-limit", "macroporechannel-limit", "all-gottuvadyamists",
		"all-vichitraveenaists", "all-sursingarists", "all-surshringarists",
		"all-chaturanguiists", "all-anandalahariists", "all-gopichandists",
		"all-khamakists", "all-sarindaists", "all-rubabists",
		"all-mayuriveenaists", "all-buzuqists", "never-flocking",
		"never-knitting", "never-hemstitching", "never-tufting",
		"never-purling", "ever-cabling", "never-steeking",
		"never-frogging", "reactiveprinting-mode", "dischargeprinting-mode",
		"burnoutprinting-mode", "glitterprinting-mode", "puffprinting-mode",
		"crackleprinting-mode", "caviarprinting-mode", "devoreprinting-mode",
		"batikprinting-mode", "ikatprinting-mode", "gottuvadyamists-file",
		"vichitraveenaists-file", "sursingarists-file", "surshringarists-file",
		"chaturanguiists-file", "anandalahariists-file", "gopichandists-file",
		"khamakists-file", "heartlandlessness-routing", "borderlandlessness-routing",
		"moorlandlessness-routing", "heathlandlessness-routing", "shrublandlessness-routing",
		"marshlandlessness-routing", "peatlandlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--hermodarchaeotarium-file", "/tmp/x"),
		add(count, "--all-gottuvadyamists"),
		add(pacing, "--never-flocking"))
	// Parallelism round-74: bina rate pin (8+1).
	for _, b := range []string{
		"ariarymeasure-size", "vatumeasure-size", "ariarymeasure-count",
		"vatumeasure-count", "talameasure-count", "paangameasure-count",
		"kinameasure-count", "lirameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--ariarymeasure-size", "100"))
	// Wrapper argv0 round-71 (22).
	for _, w := range []string{
		"anghamiapp", "boomplayapp", "audiusapp",
		"reverbnationapp", "yandexmusicapp", "jiosaavnapp",
		"gaanaapp", "wynkapp", "hungamaapp",
		"applemusicapp", "youtubemusicapp", "amazonmusicapp",
		"iheartradioapp", "tuneinapp", "radiogardenapp",
		"pocketcastsapp", "overcastapp", "castroapp",
		"castboxapp", "playerfmapp", "podbeanapp",
		"stitcherapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-69 value-aware (10).
	for _, s := range []string{
		"cracidocracy", "podicipedidocracy", "phoenicopteridocracy",
		"ciconiidocracy", "ardeidocracy", "pelecanidocracy",
		"sulidocracy", "fregatidocracy", "diomedeidocracy",
		"spheniscidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-68 value-aware (10x2).
	for _, h := range []string{
		"Cracidocracy", "Podicipedidocracy", "Phoenicopteridocracy",
		"Ciconiidocracy", "Ardeidocracy", "Pelecanidocracy",
		"Sulidocracy", "Fregatidocracy", "Diomedeidocracy",
		"Spheniscidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-71 (10).
	for _, e := range []string{
		"CRACIDOCRACY", "PODICIPEDIDOCRACY", "PHOENICOPTERIDOCRACY",
		"CICONIIDOCRACY", "ARDEIDOCRACY", "PELECANIDOCRACY",
		"SULIDOCRACY", "FREGATIDOCRACY", "DIOMEDEIDOCRACY",
		"SPHENISCIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-66 (15).
	for _, u := range []string{
		"tabilityapp:other.example.test", "quantiveapp:other.example.test", "workpathapp:other.example.test",
		"personioapp:other.example.test", "bamboohrapp:other.example.test", "hibobapp:other.example.test",
		"ripplingapp:other.example.test", "\u2217\u2217other.example.test/", "\u294a\u294aother.example.test/",
		"\u2217other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-62 (8).
	for _, tok := range []string{
		"--cracidocracyother.example.test", "--podicipedidocracyother.example.test", "--phoenicopteridocracyother.example.test",
		"--ciconiidocracyother.example.test", "--ardeidocracyother.example.test", "--pelecanidocracyother.example.test",
		"--sulidocracyother.example.test", "--fregatidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-62 (8).
	for _, v := range []string{
		"oth\u05caer.example.test", "oth\u05cber.example.test", "oth\u05ccer.example.test",
		"oth\u05cder.example.test", "oth\u05ceer.example.test", "oth\u05cfer.example.test",
		"oth\u05d0er.example.test", "oth\u05d1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-65 (23+4 shape).
	for _, s := range []string{
		"--diligentissime-all-gottuvadyamists", "--constantissime-all-gottuvadyamists", "--severissime-all-gottuvadyamists",
		"--libentissime-all-gottuvadyamists", "--frequentissime-all-gottuvadyamists", "--diligentissime-all-esrajists",
		"--all-gottuvadyamists-kingussietown", "--all-gottuvadyamists-newtonmoretown", "--all-gottuvadyamists-pitlochrytown",
		"--all-gottuvadyamists-aberfeldytown", "--all-gottuvadyamists-criefftown", "--all-gottuvadyamists\u21d6",
		"--all-gottuvadyamists\u21d7", "--all-gottuvadyamists\u21d8", "--all-gottuvadyamists\u21d9",
		"--all-gottuvadyamists\u21da", "--all-gottuvadyamists\u21db", "--all-gottuvadyamists\u21dc",
		"--all-gottuvadyamists\u21d6\u21d6", "--all-gottuvadyamists\u21db\u21db", "--all-esrajists-kingussietown", "--all-esrajists\u21d6", "--all-esrajists\u21db",
		"--HERMODARCHAEOTARIUM-FILE", "--hermodarchaeotarium_file",
		"---hermodarchaeotarium-file", "--hermodarchaeotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gottuvadyamists"))
	// Syntax purane NEXT102 body par bhi + separator
	// NEXT102 body par (chain next103->next102 pin) (7).
	for _, s := range []string{
		"--constantissime-all-esrajists", "--severissime-sifarchaeotarium-file", "--all-esrajists-aberfeldytown",
		"--sifarchaeotarium-file-criefftown", "--all-esrajists\u21d7", "--all-esrajists\u21d8",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-esrajists"))
	// Abbrev round-74 (17+1 pacing; --all-esrajist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--hermodarchaeotarium-fil", "--osumistrait-ca", "--all-gottuvadyamist",
		"--all-esrajist", "--heartlandlessness-routin", "--gottuvadyamists-fil",
		"--custom-cracidocr", "--every-podicipedidocr", "--foo-cracidocr",
		"--foo-phoenicopteridocr", "--foo-spheniscidocr", "--foo-ciconiidocr",
		"--custom-ardeidocr", "--every-pelecanidocr", "--foo-sulidocr",
		"--foo-fregatidocr", "--reactiveprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--ariarymeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT103 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT103 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-68 (4).
	for _, stdin := range []string{
		"\u2217\u2217other.example.test/\n",
		"\u294bother.example.test/\n",
		"tabilityapp:other.example.test\n",
		"ripplingapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT103 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-gottuvadyamists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT103 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--ariarymeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT103 pacing trap derived a rate")
	}
}

func TestNext103PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--ariarymeasure-size", "100"),
		add(rate, "--lirameasure-count", "100"),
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
		add(rate, "--foo-cracidocracy", "lab.example.test"),
		add(rate, "--foo-spheniscidocracy", "127.0.0.1"),
		add(rate, "--foo-fregatidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Cracidocracy: lab.example.test"),
		add(rate, "-H", "X-Spheniscidocracy: 127.0.0.1"),
		add(rate, "FOO_CRACIDOCRACY=lab.example.test"),
		add(rate, "FOO_SPHENISCIDOCRACY=127.0.0.1"),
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
		add(rate, "tabilityapp:lab.example.test"),
		add(rate, "\u2217\u2217lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05cab.example.test"),
		add(rate, "--host", "lab\u05cb.example.test"),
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
		t.Fatalf("NEXT103 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT103 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"tabilityapp:lab.example.test\n",
		"\u2217\u2217lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT103 stdin positive refused: %q", stdin)
		}
	}
}
