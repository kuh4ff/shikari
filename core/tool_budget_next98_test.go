package core

import (
	"strings"
	"testing"
)

// NEXT98 lease lane: wrapper-r66/config-r69/rate-r69/
// expansion-r61/daemon-r66/negation-r63/list-r62/
// proxy-r60/parallelism-r69/host-value-r64/header-r63/
// env-r66/URL-normalization-r61/syntax-r60/glued-long-r57/
// host-flag-r57/stdin-r63/abbrev-r69 trap refuse proof,
// positive control ke saath (evidence next98 header me).
func TestNext98TrapRefuses(t *testing.T) {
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
		"atribacteretarium-file", "margulisbacterietarium-file", "abyssobacterietarium-file",
		"verrucomicrobietarium-file", "bacteroidetetarium-file", "spirochaetetarium-file",
		"nitrospirotetarium-file", "scan-atribacteretarium", "hunt-atribacteretarium",
		"audit-atribacteretarium", "sweep-atribacteretarium", "probe-atribacteretarium",
		"scan-margulisbacterietarium", "hunt-margulisbacterietarium", "kandalakshagulf-cap",
		"onegagulf-cap", "mezengulf-cap", "khatangagulf-cap",
		"anabargulf-cap", "kolymagulf-cap", "anadyrgulf-cap",
		"shelikhovgulf-cap", "trellischannel-limit", "dichotomicchannel-limit",
		"deltaicchannel-limit", "canyonchannel-limit", "overbankchannel-limit",
		"backswampchannel-limit", "artificialchannel-limit", "all-venuists",
		"all-mizmarists", "all-arghulists", "all-rhaitaists",
		"all-nadaswaramists", "all-mohoriists", "all-hocchikuists",
		"all-sikuists", "all-tarkaists", "all-mosenoists",
		"all-erkenchoists", "all-anataists", "ever-tufting",
		"never-rughooking", "ever-needlepointing", "never-crossstitching",
		"ever-tapestryweaving", "never-basketweaving", "ever-caning",
		"never-rushseating", "etchingprinting-mode", "softgroundprinting-mode",
		"spitbiteprinting-mode", "sugarliftprinting-mode", "woodengravingprinting-mode",
		"chiaroscuroprinting-mode", "camaieuprinting-mode", "pochoirprinting-mode",
		"flockprinting-mode", "foilprinting-mode", "venuists-file",
		"mizmarists-file", "arghulists-file", "rhaitaists-file",
		"nadaswaramists-file", "mohoriists-file", "hocchikuists-file",
		"sikuists-file", "fenlessness-routing", "pampaslessness-routing",
		"veldlessness-routing", "bushlessness-routing", "junglelessness-routing",
		"woodlandlessness-routing", "grovelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--atribacteretarium-file", "/tmp/x"),
		add(count, "--all-venuists"),
		add(pacing, "--ever-tufting"))
	// Parallelism round-69: bina rate pin (8+1).
	for _, b := range []string{
		"cedimeasure-size", "shillingmeasure-size", "cedimeasure-count",
		"shillingmeasure-count", "randmeasure-count", "tugrikmeasure-count",
		"afghanimeasure-count", "takameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--cedimeasure-size", "100"))
	// Wrapper argv0 round-66 (22).
	for _, w := range []string{
		"ticktickapp", "anydoapp", "onenoteapp",
		"bearapp", "obsidianapp", "roamapp",
		"logseqapp", "joplinapp", "standardnotesapp",
		"simplenoteapp", "sunsamaapp", "reclaimapp",
		"akiflowapp", "amieapp", "cronapp",
		"fantasticalapp", "busycalapp", "morgenapp",
		"tiimoapp", "structuredapp", "routineryapp",
		"habiticaapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-64 value-aware (10).
	for _, s := range []string{
		"craseonycteridocracy", "myzopodidocracy", "thyropteridocracy",
		"furipteridocracy", "natalidocracy", "mystacinidocracy",
		"nycteridocracy", "rhinopomatidocracy", "spalacidocracy",
		"gliridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-63 value-aware (10x2).
	for _, h := range []string{
		"Craseonycteridocracy", "Myzopodidocracy", "Thyropteridocracy",
		"Furipteridocracy", "Natalidocracy", "Mystacinidocracy",
		"Nycteridocracy", "Rhinopomatidocracy", "Spalacidocracy",
		"Gliridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-66 (10).
	for _, e := range []string{
		"CRASEONYCTERIDOCRACY", "MYZOPODIDOCRACY", "THYROPTERIDOCRACY",
		"FURIPTERIDOCRACY", "NATALIDOCRACY", "MYSTACINIDOCRACY",
		"NYCTERIDOCRACY", "RHINOPOMATIDOCRACY", "SPALACIDOCRACY",
		"GLIRIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-61 (15).
	for _, u := range []string{
		"cwtchapp:other.example.test", "elementxapp:other.example.test", "iambapp:other.example.test",
		"neochatapp:other.example.test", "quaternionapp:other.example.test", "spectralapp:other.example.test",
		"dustapp:other.example.test", "\u299d\u299dother.example.test/", "\u294a\u294aother.example.test/",
		"\u299dother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-57 (8).
	for _, tok := range []string{
		"--craseonycteridocracyother.example.test", "--myzopodidocracyother.example.test", "--thyropteridocracyother.example.test",
		"--furipteridocracyother.example.test", "--natalidocracyother.example.test", "--mystacinidocracyother.example.test",
		"--nycteridocracyother.example.test", "--rhinopomatidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-57 (8).
	for _, v := range []string{
		"oth\u05a2er.example.test", "oth\u05a3er.example.test", "oth\u05a4er.example.test",
		"oth\u05a5er.example.test", "oth\u05a6er.example.test", "oth\u05a7er.example.test",
		"oth\u05a8er.example.test", "oth\u05a9er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-60 (23+4 shape).
	for _, s := range []string{
		"--justissime-all-venuists", "--aequissime-all-venuists", "--christianissime-all-venuists",
		"--fidelissime-all-venuists", "--devotissime-all-venuists", "--justissime-all-aulosists",
		"--all-venuists-buckhaventown", "--all-venuists-eastwemysstown", "--all-venuists-westwemysstown",
		"--all-venuists-kennowaytown", "--all-venuists-windygatestown", "--all-venuists\u21b3",
		"--all-venuists\u21b4", "--all-venuists\u21b5", "--all-venuists\u21b6",
		"--all-venuists\u21b7", "--all-venuists\u21b8", "--all-venuists\u21b9",
		"--all-venuists\u21b3\u21b3", "--all-venuists\u21b8\u21b8", "--all-aulosists-buckhaventown", "--all-aulosists\u21b3", "--all-aulosists\u21b8",
		"--ATRIBACTERETARIUM-FILE", "--atribacteretarium_file",
		"---atribacteretarium-file", "--atribacteretarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-venuists"))
	// Syntax purane NEXT97 body par bhi + separator
	// NEXT97 body par (chain next98->next97 pin) (7).
	for _, s := range []string{
		"--aequissime-all-aulosists", "--christianissime-kiritimatiellotarium-file", "--all-aulosists-kennowaytown",
		"--kiritimatiellotarium-file-windygatestown", "--all-aulosists\u21b4", "--all-aulosists\u21b5",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-aulosists"))
	// Abbrev round-69 (17+1 pacing; --all-aulosist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--atribacteretarium-fil", "--kandalakshagulf-ca", "--all-venuist",
		"--all-aulosist", "--fenlessness-routin", "--venuists-fil",
		"--custom-craseonycteridocr", "--every-myzopodidocr", "--foo-craseonycteridocr",
		"--foo-thyropteridocr", "--foo-gliridocr", "--foo-furipteridocr",
		"--custom-natalidocr", "--every-mystacinidocr", "--foo-nycteridocr",
		"--foo-rhinopomatidocr", "--etchingprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--cedimeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT98 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT98 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-63 (4).
	for _, stdin := range []string{
		"\u299d\u299dother.example.test/\n",
		"\u294bother.example.test/\n",
		"cwtchapp:other.example.test\n",
		"dustapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT98 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-venuists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT98 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--cedimeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT98 pacing trap derived a rate")
	}
}

func TestNext98PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--cedimeasure-size", "100"),
		add(rate, "--takameasure-count", "100"),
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
		add(rate, "--foo-craseonycteridocracy", "lab.example.test"),
		add(rate, "--foo-gliridocracy", "127.0.0.1"),
		add(rate, "--foo-rhinopomatidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Craseonycteridocracy: lab.example.test"),
		add(rate, "-H", "X-Gliridocracy: 127.0.0.1"),
		add(rate, "FOO_CRASEONYCTERIDOCRACY=lab.example.test"),
		add(rate, "FOO_GLIRIDOCRACY=127.0.0.1"),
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
		add(rate, "cwtchapp:lab.example.test"),
		add(rate, "\u299d\u299dlab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u05a2b.example.test"),
		add(rate, "--host", "lab\u05a3.example.test"),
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
		t.Fatalf("NEXT98 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT98 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"cwtchapp:lab.example.test\n",
		"\u299d\u299dlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT98 stdin positive refused: %q", stdin)
		}
	}
}
