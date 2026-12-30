package core

import (
	"strings"
	"testing"
)

// NEXT71 lease lane: wrapper-r39/config-r42/rate-r42/
// expansion-r34/daemon-r39/negation-r36/list-r35/
// proxy-r33/parallelism-r42/host-value-r37/header-r36/
// env-r39/URL-normalization-r34/syntax-r33/glued-long-r30/
// host-flag-r30/stdin-r36/abbrev-r42 trap refuse proof,
// positive control ke saath (evidence next71 header me).
func TestNext71TrapRefuses(t *testing.T) {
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
		"evangelistarium-file", "consuetudinarium-file", "antidotarium-file",
		"promptuarium-file", "receptarium-file", "dispensatorium-file",
		"columbarium-file", "scan-evangelistarium", "hunt-evangelistarium",
		"audit-evangelistarium", "sweep-evangelistarium", "probe-evangelistarium",
		"scan-consuetudinarium", "hunt-consuetudinarium", "scotia-cap",
		"wandel-cap", "pechora-cap", "bothnian-cap",
		"somov-cap", "kinghaakon-cap", "cooperationsea-cap",
		"lincolnsea-cap", "bransfield-limit", "frobisher-limit",
		"lancastersound-limit", "barrowstrait-limit", "dolphinunion-limit",
		"coronationgulf-limit", "queenmaudgulf-limit", "all-angklungists",
		"all-kolintangists", "all-sasandoists", "all-kecapiists",
		"all-sulingists", "all-rebabists", "all-tarompetists",
		"all-kendangists", "all-bonangists", "all-saronists",
		"all-kempulists", "all-kenongists", "never-austenitizing",
		"ever-spheroidizing", "always-electroplating", "never-hotdipping",
		"ever-powdercoating", "always-cryotreating", "never-shotpeening",
		"ever-vibropolishing", "topstitching-mode", "edgestitching-mode",
		"understitching-mode", "staystitching-mode", "overcasting-mode",
		"catchstitching-mode", "herringboning-mode", "featherstitching-mode",
		"darting-mode", "gusseting-mode", "angklungists-file",
		"kolintangists-file", "sasandoists-file", "kecapiists-file",
		"sulingists-file", "rebabists-file", "tarompetists-file",
		"kendangists-file", "shadowlessness-routing", "gloomlessness-routing",
		"murklessness-routing", "dimlessness-routing", "dusklessness-routing",
		"sombeness-routing", "shadowfulness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--evangelistarium-file", "/tmp/x"),
		add(count, "--all-angklungists"),
		add(pacing, "--never-austenitizing"))
	// Parallelism round-42: bina rate pin (8+1).
	for _, b := range []string{
		"medimnos-size", "choinix-size", "medimnos-count",
		"choinix-count", "oxybaphon-count", "metretes-count",
		"modius-count", "culleus-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--medimnos-size", "100"))
	// Wrapper argv0 round-39 (22).
	for _, w := range []string{
		"calendly", "acuityscheduling", "simplybook",
		"setmore", "booksy", "fresha",
		"vagaro", "zenoti", "phorest",
		"schedulista", "appointy", "youcanbookme",
		"gymdesk", "mindbody", "classpass",
		"wellhub", "treatwell", "crispchat",
		"chatwoot", "helpscout", "groovehq",
		"userlike",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-37 value-aware (10).
	for _, s := range []string{
		"sycophantocracy", "argyrocracy", "siderocracy",
		"chalcocracy", "lithocracy", "astrocracy",
		"heliocracy", "selenocracy", "galactocracy",
		"mythocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-36 value-aware (10x2).
	for _, h := range []string{
		"Sycophantocracy", "Argyrocracy", "Siderocracy",
		"Chalcocracy", "Lithocracy", "Astrocracy",
		"Heliocracy", "Selenocracy", "Galactocracy",
		"Mythocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-39 (10).
	for _, e := range []string{
		"SYCOPHANTOCRACY", "ARGYROCRACY", "SIDEROCRACY",
		"CHALCOCRACY", "LITHOCRACY", "ASTROCRACY",
		"HELIOCRACY", "SELENOCRACY", "GALACTOCRACY",
		"MYTHOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-34 (15).
	for _, u := range []string{
		"owncast:other.example.test", "gancio:other.example.test", "vernissage:other.example.test",
		"piefed:other.example.test", "nodebb:other.example.test", "flarum:other.example.test",
		"xenforo:other.example.test", "\u27fb\u27fbother.example.test/", "\u27fc\u27fcother.example.test/",
		"\u27fbother.example.test/", "\u27fcother.example.test/", "\u27fdother.example.test/",
		"\u27feother.example.test/", "\u27ffother.example.test/", "\u2900other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-30 (8).
	for _, tok := range []string{
		"--sycophantocracyother.example.test", "--argyrocracyother.example.test", "--siderocracyother.example.test",
		"--chalcocracyother.example.test", "--lithocracyother.example.test", "--astrocracyother.example.test",
		"--heliocracyother.example.test", "--selenocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-30 (8).
	for _, v := range []string{
		"oth\u1ad0er.example.test", "oth\u1ad1er.example.test", "oth\u1ad2er.example.test",
		"oth\u1ad3er.example.test", "oth\u1ad4er.example.test", "oth\u1ad5er.example.test",
		"oth\u1ad6er.example.test", "oth\u1ad7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-33 (23+4 shape).
	for _, s := range []string{
		"--longissimi-all-angklungists", "--brevissimi-all-angklungists", "--altissimi-all-angklungists",
		"--profundissimi-all-angklungists", "--angustissimi-all-angklungists", "--longissimi-all-atumpanists",
		"--all-angklungists-morfa", "--all-angklungists-carnedd", "--all-angklungists-glyder",
		"--all-angklungists-ynys", "--all-angklungists-traeth", "--all-angklungists\u2049",
		"--all-angklungists\u204a", "--all-angklungists\u204b", "--all-angklungists\u204c",
		"--all-angklungists\u204d", "--all-angklungists\u204e", "--all-angklungists\u204f",
		"--all-angklungists\u2049\u2049", "--all-angklungists\u204e\u204e", "--all-atumpanists-morfa", "--all-atumpanists\u2049", "--all-atumpanists\u204e",
		"--EVANGELISTARIUM-FILE", "--evangelistarium_file",
		"---evangelistarium-file", "--evangelistarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-angklungists"))
	// Syntax purane NEXT69 body par bhi + separator
	// NEXT69 body par (chain next71->next69 pin) (7).
	for _, s := range []string{
		"--brevissimi-all-atumpanists", "--altissimi-antiphonarium-file", "--all-atumpanists-ynys",
		"--antiphonarium-file-traeth", "--all-atumpanists\u204a", "--all-atumpanists\u204b",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-atumpanists"))
	// Abbrev round-42 (17+1 pacing; --all-atumpanist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--evangelistarium-fil", "--scotia-ca", "--all-angklungist",
		"--all-atumpanist", "--shadowlessness-routin", "--angklungists-fil",
		"--custom-sycophantoc", "--every-argyroc", "--foo-sycophantoc",
		"--foo-sideroc", "--foo-mythoc", "--foo-chalcoc",
		"--custom-lithoc", "--every-astroc", "--foo-helioc",
		"--foo-selenoc", "--topstitching-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--medimnos-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT71 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT71 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-36 (4).
	for _, stdin := range []string{
		"\u27fb\u27fbother.example.test/\n",
		"\u27fdother.example.test/\n",
		"owncast:other.example.test\n",
		"xenforo:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT71 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-angklungists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT71 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--medimnos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT71 pacing trap derived a rate")
	}
}

func TestNext71PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--medimnos-size", "100"),
		add(rate, "--culleus-count", "100"),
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
		add(rate, "--foo-sycophantocracy", "lab.example.test"),
		add(rate, "--foo-mythocracy", "127.0.0.1"),
		add(rate, "--foo-selenocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Sycophantocracy: lab.example.test"),
		add(rate, "-H", "X-Mythocracy: 127.0.0.1"),
		add(rate, "FOO_SYCOPHANTOCRACY=lab.example.test"),
		add(rate, "FOO_MYTHOCRACY=127.0.0.1"),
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
		add(rate, "owncast:lab.example.test"),
		add(rate, "\u27fb\u27fblab.example.test/"),
		add(rate, "\u27fdlab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ad0b.example.test"),
		add(rate, "--host", "lab\u1ad1.example.test"),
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
		t.Fatalf("NEXT71 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT71 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"owncast:lab.example.test\n",
		"\u27fb\u27fblab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT71 stdin positive refused: %q", stdin)
		}
	}
}
