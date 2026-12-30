package core

import (
	"strings"
	"testing"
)

// NEXT72 lease lane: wrapper-r40/config-r43/rate-r43/
// expansion-r35/daemon-r40/negation-r37/list-r36/
// proxy-r34/parallelism-r43/host-value-r38/header-r37/
// env-r40/URL-normalization-r35/syntax-r34/glued-long-r31/
// host-flag-r31/stdin-r37/abbrev-r43 trap refuse proof,
// positive control ke saath (evidence next72 header me).
func TestNext72TrapRefuses(t *testing.T) {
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
		"ossuarium-file", "reliquarium-file", "ciborium-file",
		"ostensorium-file", "aviarium-file", "tepidarium-file",
		"caldarium-file", "scan-ossuarium", "hunt-ossuarium",
		"audit-ossuarium", "sweep-ossuarium", "probe-ossuarium",
		"scan-reliquarium", "hunt-reliquarium", "greenlandsea-cap",
		"norwegiansea-cap", "karasea-cap", "whitesea-cap",
		"davissea-cap", "ioniansea-cap", "aegeansea-cap",
		"adriaticsea-cap", "jamesrossstrait-limit", "byamchannel-limit",
		"gerlachestrait-limit", "lemairestrait-limit", "beaglechannel-limit",
		"magellanstrait-limit", "drakepassage-limit", "all-nyckelharpaists",
		"all-hardingfeleists", "all-jouhikkoists", "all-talharpaists",
		"all-morinkhuurists", "all-tovshuurists", "all-baglamaists",
		"all-bouzoukiists", "all-citternists", "all-theorboists",
		"all-vihuelaists", "all-archluteists", "never-anodizing",
		"ever-tumbling", "always-passivating", "never-burnishing",
		"ever-molybdenizing", "always-deburring", "never-siliciding",
		"ever-tantalizing", "appliqueing-mode", "patchworking-mode",
		"embroidering-mode", "crocheting-mode", "waulking-mode",
		"calendering-mode", "desizing-mode", "scouring-mode",
		"felting-mode", "tatting-mode", "nyckelharpaists-file",
		"hardingfeleists-file", "jouhikkoists-file", "talharpaists-file",
		"morinkhuurists-file", "tovshuurists-file", "baglamaists-file",
		"bouzoukiists-file", "shadelessness-routing", "penumbranness-routing",
		"antumbranness-routing", "vespertineness-routing", "cloudlessness-routing",
		"brightnessness-routing", "dimnessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--ossuarium-file", "/tmp/x"),
		add(count, "--all-nyckelharpaists"),
		add(pacing, "--never-anodizing"))
	// Parallelism round-43: bina rate pin (8+1).
	for _, b := range []string{
		"cotyla-size", "artaba-size", "cotyla-count",
		"artaba-count", "barrique-count", "leaguer-count",
		"choeus-count", "xestes-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--cotyla-size", "100"))
	// Wrapper argv0 round-40 (22).
	for _, w := range []string{
		"typeform", "jotform", "tallyforms",
		"fillout", "paperform", "formstack",
		"wufoo", "surveymonkey", "qualtrics",
		"beehiiv", "buttondown", "campaignmonitor",
		"constantcontact", "substack", "cognitoforms",
		"formsite", "surveygizmo", "alchemer",
		"questionpro", "sogosurvey", "zohoforms",
		"formsapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-38 value-aware (10).
	for _, s := range []string{
		"xanthocracy", "melanocracy", "leukocracy",
		"porphyrocracy", "chronocracy", "topocracy",
		"dendrocracy", "phytocracy", "thalassarchy",
		"hydrarchy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-37 value-aware (10x2).
	for _, h := range []string{
		"Xanthocracy", "Melanocracy", "Leukocracy",
		"Porphyrocracy", "Chronocracy", "Topocracy",
		"Dendrocracy", "Phytocracy", "Thalassarchy",
		"Hydrarchy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-40 (10).
	for _, e := range []string{
		"XANTHOCRACY", "MELANOCRACY", "LEUKOCRACY",
		"PORPHYROCRACY", "CHRONOCRACY", "TOPOCRACY",
		"DENDROCRACY", "PHYTOCRACY", "THALASSARCHY",
		"HYDRARCHY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-35 (15).
	for _, u := range []string{
		"talkyard:other.example.test", "esotalk:other.example.test", "punbb:other.example.test",
		"fluxbb:other.example.test", "mybb:other.example.test", "phpbb:other.example.test",
		"humhub:other.example.test", "\u2901\u2901other.example.test/", "\u2902\u2902other.example.test/",
		"\u2901other.example.test/", "\u2902other.example.test/", "\u2903other.example.test/",
		"\u2904other.example.test/", "\u2905other.example.test/", "\u2906other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-31 (8).
	for _, tok := range []string{
		"--xanthocracyother.example.test", "--melanocracyother.example.test", "--leukocracyother.example.test",
		"--porphyrocracyother.example.test", "--chronocracyother.example.test", "--topocracyother.example.test",
		"--dendrocracyother.example.test", "--phytocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-31 (8).
	for _, v := range []string{
		"oth\u1ad8er.example.test", "oth\u1ad9er.example.test", "oth\u1adaer.example.test",
		"oth\u1adber.example.test", "oth\u1adcer.example.test", "oth\u1adder.example.test",
		"oth\u1adeer.example.test", "oth\u1adfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-34 (23+4 shape).
	for _, s := range []string{
		"--plenissimi-all-nyckelharpaists", "--latissimi-all-nyckelharpaists", "--fortissimi-all-nyckelharpaists",
		"--celerrimi-all-nyckelharpaists", "--facillimi-all-nyckelharpaists", "--plenissimi-all-angklungists",
		"--all-nyckelharpaists-creag", "--all-nyckelharpaists-stob", "--all-nyckelharpaists-sron",
		"--all-nyckelharpaists-lochan", "--all-nyckelharpaists-allt", "--all-nyckelharpaists\u2050",
		"--all-nyckelharpaists\u2051", "--all-nyckelharpaists\u2052", "--all-nyckelharpaists\u2054",
		"--all-nyckelharpaists\u2055", "--all-nyckelharpaists\u2058", "--all-nyckelharpaists\u2059",
		"--all-nyckelharpaists\u2050\u2050", "--all-nyckelharpaists\u2058\u2058", "--all-angklungists-creag", "--all-angklungists\u2050", "--all-angklungists\u2058",
		"--OSSUARIUM-FILE", "--ossuarium_file",
		"---ossuarium-file", "--ossuarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-nyckelharpaists"))
	// Syntax purane NEXT71 body par bhi + separator
	// NEXT71 body par (chain next72->next71 pin) (7).
	for _, s := range []string{
		"--latissimi-all-angklungists", "--fortissimi-evangelistarium-file", "--all-angklungists-lochan",
		"--evangelistarium-file-allt", "--all-angklungists\u2051", "--all-angklungists\u2052",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-angklungists"))
	// Abbrev round-43 (17+1 pacing; --all-angklungist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--ossuarium-fil", "--greenlandsea-ca", "--all-nyckelharpaist",
		"--all-angklungist", "--shadelessness-routin", "--nyckelharpaists-fil",
		"--custom-xanthoc", "--every-melanoc", "--foo-xanthoc",
		"--foo-leukoc", "--foo-hydrarch", "--foo-porphyroc",
		"--custom-chronoc", "--every-topoc", "--foo-dendroc",
		"--foo-phytoc", "--appliqueing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--cotyla-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT72 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT72 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-37 (4).
	for _, stdin := range []string{
		"\u2901\u2901other.example.test/\n",
		"\u2903other.example.test/\n",
		"talkyard:other.example.test\n",
		"humhub:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT72 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-nyckelharpaists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT72 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--cotyla-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT72 pacing trap derived a rate")
	}
}

func TestNext72PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--cotyla-size", "100"),
		add(rate, "--xestes-count", "100"),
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
		add(rate, "--foo-xanthocracy", "lab.example.test"),
		add(rate, "--foo-hydrarchy", "127.0.0.1"),
		add(rate, "--foo-phytocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Xanthocracy: lab.example.test"),
		add(rate, "-H", "X-Hydrarchy: 127.0.0.1"),
		add(rate, "FOO_XANTHOCRACY=lab.example.test"),
		add(rate, "FOO_HYDRARCHY=127.0.0.1"),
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
		add(rate, "talkyard:lab.example.test"),
		add(rate, "\u2901\u2901lab.example.test/"),
		add(rate, "\u2903lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ad8b.example.test"),
		add(rate, "--host", "lab\u1ad9.example.test"),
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
		t.Fatalf("NEXT72 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT72 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"talkyard:lab.example.test\n",
		"\u2901\u2901lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT72 stdin positive refused: %q", stdin)
		}
	}
}
