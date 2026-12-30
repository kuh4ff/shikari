package core

import (
	"strings"
	"testing"
)

// NEXT92 lease lane: wrapper-r60/config-r63/rate-r63/
// expansion-r55/daemon-r60/negation-r57/list-r56/
// proxy-r54/parallelism-r63/host-value-r58/header-r57/
// env-r60/URL-normalization-r55/syntax-r54/glued-long-r51/
// host-flag-r51/stdin-r57/abbrev-r63 trap refuse proof,
// positive control ke saath (evidence next92 header me).
func TestNext92TrapRefuses(t *testing.T) {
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
		"charophytarium-file", "chlorophytarium-file", "rhodophytarium-file",
		"phaeophytarium-file", "cyanobacteriarium-file", "proteobacteriarium-file",
		"firmicutarium-file", "scan-charophytarium", "hunt-charophytarium",
		"audit-charophytarium", "sweep-charophytarium", "probe-charophytarium",
		"scan-chlorophytarium", "hunt-chlorophytarium", "liongulf-cap",
		"manfredoniagulf-cap", "squillacegulf-cap", "policastrogulf-cap",
		"cagliarigulf-cap", "vascongulf-cap", "castellammaregulf-cap",
		"termeligulf-cap", "sidechannel-limit", "backchannel-limit",
		"crosschannel-limit", "cutoffchannel-limit", "tailracechannel-limit",
		"penstockchannel-limit", "forebaychannel-limit", "all-cornettoists",
		"all-lituusists", "all-buccinists", "all-salpinxists",
		"all-carnyxists", "all-lurists", "all-naturaltrumpetists",
		"all-baritonehornists", "all-tenorhornists", "all-recorderists",
		"all-heliconists", "all-cornopeanists", "never-boring",
		"never-broaching", "ever-weaving", "ever-knitting",
		"never-crocheting", "ever-embroidering", "never-quilting",
		"ever-darning", "daguerreotypeprinting-mode", "calotypeprinting-mode",
		"talbotypeprinting-mode", "carbroprinting-mode", "woodburytypeprinting-mode",
		"ferrotypeprinting-mode", "melainotypeprinting-mode", "pannotypeprinting-mode",
		"opaltypeprinting-mode", "crystoleumprinting-mode", "cornettoists-file",
		"lituusists-file", "buccinists-file", "salpinxists-file",
		"carnyxists-file", "lurists-file", "naturaltrumpetists-file",
		"baritonehornists-file", "savannalessness-routing", "prairielessness-routing",
		"canyonlessness-routing", "cavelessness-routing", "grottolessness-routing",
		"wetlandlessness-routing", "glacierlessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--charophytarium-file", "/tmp/x"),
		add(count, "--all-cornettoists"),
		add(pacing, "--never-boring"))
	// Parallelism round-63: bina rate pin (8+1).
	for _, b := range []string{
		"talermeasure-size", "guldenmeasure-size", "talermeasure-count",
		"guldenmeasure-count", "forintmeasure-count", "zlotymeasure-count",
		"statermeasure-count", "kronemeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--talermeasure-size", "100"))
	// Wrapper argv0 round-60 (22).
	for _, w := range []string{
		"driftapp", "crispapp", "tawkapp",
		"livechatapp", "helpscoutapp", "missiveapp",
		"kayakoapp", "olarkapp", "snapengageapp",
		"userlikeapp", "chatraapp", "smartsuppapp",
		"jivochatapp", "tidioapp", "manychatapp",
		"chatfuelapp", "landbotapp", "boldchatapp",
		"purechatapp", "salesloftapp", "outreachapp",
		"apolloapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-58 value-aware (10).
	for _, s := range []string{
		"peramelidocracy", "thylacomyidocracy", "notoryctidocracy",
		"dasyuridocracy", "myrmecobiidocracy", "macropodidocracy",
		"phalangeridocracy", "pseudocheiridocracy", "acrobatidocracy",
		"vombatidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-57 value-aware (10x2).
	for _, h := range []string{
		"Peramelidocracy", "Thylacomyidocracy", "Notoryctidocracy",
		"Dasyuridocracy", "Myrmecobiidocracy", "Macropodidocracy",
		"Phalangeridocracy", "Pseudocheiridocracy", "Acrobatidocracy",
		"Vombatidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-60 (10).
	for _, e := range []string{
		"PERAMELIDOCRACY", "THYLACOMYIDOCRACY", "NOTORYCTIDOCRACY",
		"DASYURIDOCRACY", "MYRMECOBIIDOCRACY", "MACROPODIDOCRACY",
		"PHALANGERIDOCRACY", "PSEUDOCHEIRIDOCRACY", "ACROBATIDOCRACY",
		"VOMBATIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-55 (15).
	for _, u := range []string{
		"conversechatapp:other.example.test", "gitterchatapp:other.example.test", "tangochatapp:other.example.test",
		"kikchatapp:other.example.test", "imochatapp:other.example.test", "snapchatapp:other.example.test",
		"clubhousechatapp:other.example.test", "\u2979\u2979other.example.test/", "\u294a\u294aother.example.test/",
		"\u2979other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-51 (8).
	for _, tok := range []string{
		"--peramelidocracyother.example.test", "--thylacomyidocracyother.example.test", "--notoryctidocracyother.example.test",
		"--dasyuridocracyother.example.test", "--myrmecobiidocracyother.example.test", "--macropodidocracyother.example.test",
		"--phalangeridocracyother.example.test", "--pseudocheiridocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-51 (8).
	for _, v := range []string{
		"oth\u0351er.example.test", "oth\u0352er.example.test", "oth\u0353er.example.test",
		"oth\u0354er.example.test", "oth\u0355er.example.test", "oth\u0356er.example.test",
		"oth\u0357er.example.test", "oth\u0358er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-54 (23+4 shape).
	for _, s := range []string{
		"--angustissime-all-cornettoists", "--profundissime-all-cornettoists", "--certissime-all-cornettoists",
		"--verissime-all-cornettoists", "--falsissime-all-cornettoists", "--angustissime-all-cornettists",
		"--all-cornettoists-arbroathtown", "--all-cornettoists-elgintown", "--all-cornettoists-forfartown",
		"--all-cornettoists-montrosetown", "--all-cornettoists-peterheadtown", "--all-cornettoists\u201c",
		"--all-cornettoists\u201d", "--all-cornettoists\u201e", "--all-cornettoists\u201f",
		"--all-cornettoists\u2021", "--all-cornettoists\u2022", "--all-cornettoists\u2023",
		"--all-cornettoists\u201c\u201c", "--all-cornettoists\u2022\u2022", "--all-cornettists-arbroathtown", "--all-cornettists\u201c", "--all-cornettists\u2022",
		"--CHAROPHYTARIUM-FILE", "--charophytarium_file",
		"---charophytarium-file", "--charophytarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cornettoists"))
	// Syntax purane NEXT91 body par bhi + separator
	// NEXT91 body par (chain next92->next91 pin) (7).
	for _, s := range []string{
		"--profundissime-all-cornettists", "--certissime-bryophytarium-file", "--all-cornettists-montrosetown",
		"--bryophytarium-file-peterheadtown", "--all-cornettists\u201d", "--all-cornettists\u201e",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cornettists"))
	// Abbrev round-63 (17+1 pacing; --all-cornettist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--charophytarium-fil", "--liongulf-ca", "--all-cornettoist",
		"--all-cornettist", "--savannalessness-routin", "--cornettoists-fil",
		"--custom-peramelidocr", "--every-thylacomyidocr", "--foo-peramelidocr",
		"--foo-notoryctidocr", "--foo-vombatidocr", "--foo-dasyuridocr",
		"--custom-myrmecobiidocr", "--every-macropodidocr", "--foo-phalangeridocr",
		"--foo-pseudocheiridocr", "--daguerreotypeprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--talermeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT92 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT92 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-57 (4).
	for _, stdin := range []string{
		"\u2979\u2979other.example.test/\n",
		"\u294bother.example.test/\n",
		"conversechatapp:other.example.test\n",
		"clubhousechatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT92 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-cornettoists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT92 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--talermeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT92 pacing trap derived a rate")
	}
}

func TestNext92PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--talermeasure-size", "100"),
		add(rate, "--kronemeasure-count", "100"),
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
		add(rate, "--foo-peramelidocracy", "lab.example.test"),
		add(rate, "--foo-vombatidocracy", "127.0.0.1"),
		add(rate, "--foo-pseudocheiridocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Peramelidocracy: lab.example.test"),
		add(rate, "-H", "X-Vombatidocracy: 127.0.0.1"),
		add(rate, "FOO_PERAMELIDOCRACY=lab.example.test"),
		add(rate, "FOO_VOMBATIDOCRACY=127.0.0.1"),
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
		add(rate, "conversechatapp:lab.example.test"),
		add(rate, "\u2979\u2979lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0351b.example.test"),
		add(rate, "--host", "lab\u0352.example.test"),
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
		t.Fatalf("NEXT92 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT92 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"conversechatapp:lab.example.test\n",
		"\u2979\u2979lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT92 stdin positive refused: %q", stdin)
		}
	}
}
