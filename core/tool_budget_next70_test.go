package core

import (
	"strings"
	"testing"
)

// NEXT70 lease lane: wrapper-r38/config-r41/rate-r41/
// expansion-r33/daemon-r38/negation-r35/list-r34/
// proxy-r32/parallelism-r41/host-value-r36/header-r35/
// env-r38/URL-normalization-r33/syntax-r32/glued-long-r29/
// host-flag-r29/stdin-r35/abbrev-r41 trap refuse proof,
// positive control ke saath (evidence next70 header me).
func TestNext70TrapRefuses(t *testing.T) {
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
		"antiphonarium-file", "missale-file", "breviarium-file",
		"psalterium-file", "processionale-file", "rituale-file",
		"ceremoniale-file", "scan-antiphonarium", "hunt-antiphonarium",
		"audit-antiphonarium", "sweep-antiphonarium", "probe-antiphonarium",
		"scan-missale", "hunt-missale", "weddell-cap",
		"amundsen-cap", "bellingshausen-cap", "mawson-cap",
		"dumont-cap", "cosmonauts-cap", "lazarev-cap",
		"riserlarsen-cap", "karimata-limit", "luzon-limit",
		"mindoro-limit", "balabac-limit", "sibutu-limit",
		"balintang-limit", "babuyan-limit", "all-atumpanists",
		"all-fontomfromists", "all-gyilists", "all-kalimbaists",
		"all-likembeists", "all-akadindaists", "all-amadindaists",
		"all-ennangaists", "all-adunguists", "all-endongoists",
		"all-akogoists", "all-endingidiists", "never-carburizing",
		"ever-nitriding", "always-sherardizing", "ever-boriding",
		"always-siliconizing", "ever-vanadizing", "never-chromizing",
		"always-carbiding", "basting-mode", "overlocking-mode",
		"serging-mode", "felling-mode", "whipping-mode",
		"blanketstitching-mode", "chainstitching-mode", "backstitching-mode",
		"blindstitching-mode", "padstitching-mode", "atumpanists-file",
		"fontomfromists-file", "gyilists-file", "kalimbaists-file",
		"likembeists-file", "akadindaists-file", "amadindaists-file",
		"ennangaists-file", "antumbralness-routing", "raylessness-routing",
		"beamlessness-routing", "glowlessness-routing", "gleamlessness-routing",
		"sheenlessness-routing", "lustrelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--antiphonarium-file", "/tmp/x"),
		add(count, "--all-atumpanists"),
		add(pacing, "--never-carburizing"))
	// Parallelism round-41: bina rate pin (8+1).
	for _, b := range []string{
		"wey-size", "boll-size", "wey-count",
		"boll-count", "firlot-count", "chaldron-count",
		"lippie-count", "keelvat-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--wey-size", "100"))
	// Wrapper argv0 round-38 (22).
	for _, w := range []string{
		"kayako", "liveagent", "smartsupp",
		"tawkto", "olark", "snapengage",
		"comm100", "purechat", "chatra",
		"jivochat", "freshbooks", "xero",
		"quickbooks", "waveapps", "myob",
		"kashoo", "zipbooks", "invoicely",
		"honeybook", "dubsado", "bonsai",
		"pancakeapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-36 value-aware (10).
	for _, s := range []string{
		"nomarchy", "chiliarchy", "hecatontarchy",
		"myriarchy", "pantarchy", "polyarchy",
		"stratarchy", "gynarchy", "andrarchy",
		"ecclesiarchy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-35 value-aware (10x2).
	for _, h := range []string{
		"Nomarchy", "Chiliarchy", "Hecatontarchy",
		"Myriarchy", "Pantarchy", "Polyarchy",
		"Stratarchy", "Gynarchy", "Andrarchy",
		"Ecclesiarchy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-38 (10).
	for _, e := range []string{
		"NOMARCHY", "CHILIARCHY", "HECATONTARCHY",
		"MYRIARCHY", "PANTARCHY", "POLYARCHY",
		"STRATARCHY", "GYNARCHY", "ANDRARCHY",
		"ECCLESIARCHY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-33 (15).
	for _, u := range []string{
		"sublinks:other.example.test", "bonfire:other.example.test", "smithereen:other.example.test",
		"lotide:other.example.test", "plume:other.example.test", "microdotblog:other.example.test",
		"writeas:other.example.test", "\u27f5\u27f5other.example.test/", "\u27f6\u27f6other.example.test/",
		"\u27f5other.example.test/", "\u27f6other.example.test/", "\u27f7other.example.test/",
		"\u27f8other.example.test/", "\u27f9other.example.test/", "\u27faother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-29 (8).
	for _, tok := range []string{
		"--nomarchyother.example.test", "--chiliarchyother.example.test", "--hecatontarchyother.example.test",
		"--myriarchyother.example.test", "--pantarchyother.example.test", "--polyarchyother.example.test",
		"--stratarchyother.example.test", "--gynarchyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-29 (8).
	for _, v := range []string{
		"oth\u1ac8er.example.test", "oth\u1ac9er.example.test", "oth\u1acaer.example.test",
		"oth\u1acber.example.test", "oth\u1accer.example.test", "oth\u1acder.example.test",
		"oth\u1aceer.example.test", "oth\u1acfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-32 (23+4 shape).
	for _, s := range []string{
		"--frigidi-all-atumpanists", "--calidi-all-atumpanists", "--humidi-all-atumpanists",
		"--sicci-all-atumpanists", "--madidi-all-atumpanists", "--frigidi-all-koraists",
		"--all-atumpanists-sgurr", "--all-atumpanists-penrhyn", "--all-atumpanists-meall",
		"--all-atumpanists-bealach", "--all-atumpanists-druim", "--all-atumpanists\u203f",
		"--all-atumpanists\u2040", "--all-atumpanists\u2041", "--all-atumpanists\u2043",
		"--all-atumpanists\u2046", "--all-atumpanists\u2047", "--all-atumpanists\u2048",
		"--all-atumpanists\u203f\u203f", "--all-atumpanists\u2047\u2047", "--all-koraists-sgurr", "--all-koraists\u203f", "--all-koraists\u2047",
		"--ANTIPHONARIUM-FILE", "--antiphonarium_file",
		"---antiphonarium-file", "--antiphonarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-atumpanists"))
	// Syntax purane NEXT69 body par bhi + separator
	// NEXT69 body par (chain next70->next69 pin) (7).
	for _, s := range []string{
		"--calidi-all-koraists", "--humidi-collectarium-file", "--all-koraists-bealach",
		"--collectarium-file-druim", "--all-koraists\u2040", "--all-koraists\u2041",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-koraists"))
	// Abbrev round-41 (17+1 pacing; --all-dulcimerist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--antiphonarium-fil", "--weddell-ca", "--all-atumpanist",
		"--all-koraist", "--antumbralness-routin", "--atumpanists-fil",
		"--custom-nomarc", "--every-chiliarc", "--foo-nomarc",
		"--foo-hecatontarc", "--foo-ecclesiarch", "--foo-myriarc",
		"--custom-pantarc", "--every-polyarc", "--foo-stratarc",
		"--foo-gynarc", "--basting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--wey-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT70 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT70 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-35 (4).
	for _, stdin := range []string{
		"\u27f5\u27f5other.example.test/\n",
		"\u27f7other.example.test/\n",
		"sublinks:other.example.test\n",
		"writeas:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT70 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-atumpanists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT70 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--wey-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT70 pacing trap derived a rate")
	}
}

func TestNext70PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--wey-size", "100"),
		add(rate, "--keelvat-count", "100"),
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
		add(rate, "--foo-nomarchy", "lab.example.test"),
		add(rate, "--foo-ecclesiarchy", "127.0.0.1"),
		add(rate, "--foo-gynarchy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Nomarchy: lab.example.test"),
		add(rate, "-H", "X-Ecclesiarchy: 127.0.0.1"),
		add(rate, "FOO_NOMARCHY=lab.example.test"),
		add(rate, "FOO_ECCLESIARCHY=127.0.0.1"),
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
		add(rate, "sublinks:lab.example.test"),
		add(rate, "\u27f5\u27f5lab.example.test/"),
		add(rate, "\u27f7lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ac8b.example.test"),
		add(rate, "--host", "lab\u1ac9.example.test"),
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
		t.Fatalf("NEXT70 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT70 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"sublinks:lab.example.test\n",
		"\u27f5\u27f5lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT70 stdin positive refused: %q", stdin)
		}
	}
}
