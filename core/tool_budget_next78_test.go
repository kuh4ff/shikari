package core

import (
	"strings"
	"testing"
)

// NEXT78 lease lane: wrapper-r46/config-r49/rate-r49/
// expansion-r41/daemon-r46/negation-r43/list-r42/
// proxy-r40/parallelism-r49/host-value-r44/header-r43/
// env-r46/URL-normalization-r41/syntax-r40/glued-long-r37/
// host-flag-r37/stdin-r43/abbrev-r49 trap refuse proof,
// positive control ke saath (evidence next78 header me).
func TestNext78TrapRefuses(t *testing.T) {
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
		"testudinarium-file", "crocodylarium-file", "gavialarium-file",
		"alligatorarium-file", "caimanarium-file", "varanarium-file",
		"iguanarium-file", "scan-testudinarium", "hunt-testudinarium",
		"audit-testudinarium", "sweep-testudinarium", "probe-testudinarium",
		"scan-crocodylarium", "hunt-crocodylarium", "ceramsea-cap",
		"halmaherasea-cap", "sibuyansea-cap", "visayansea-cap",
		"boholsea-cap", "mindanaosea-cap", "celebessea-cap",
		"floressea-cap", "vitiazstrait-limit", "ombaistrait-limit",
		"dampierstrait-limit", "menaistrait-limit", "pentlandfirth-limit",
		"solentchannel-limit", "solwayfirth-limit", "all-celloists",
		"all-violaists", "all-oboeists", "all-bassoonists",
		"all-clarinetists", "all-fluteists", "all-hornists",
		"all-tromboneists", "all-tubaists", "all-organists",
		"all-pianoists", "all-violinists", "never-welding",
		"ever-bolting", "never-screwing", "ever-nailing",
		"never-gluing", "ever-sanding", "never-polishing",
		"ever-varnishing", "beating-mode", "couching-mode",
		"folding-mode", "binding-mode", "sheeting-mode",
		"deckling-mode", "collating-mode", "backing-mode",
		"lining-mode", "headbanding-mode", "celloists-file",
		"violaists-file", "oboeists-file", "bassoonists-file",
		"clarinetists-file", "fluteists-file", "hornists-file",
		"tromboneists-file", "soundlessness-routing", "voicelessness-routing",
		"noiselessness-routing", "speechlessness-routing", "wordlessness-routing",
		"breathlessness-routing", "sleeplessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--testudinarium-file", "/tmp/x"),
		add(count, "--all-celloists"),
		add(pacing, "--never-welding"))
	// Parallelism round-49: bina rate pin (8+1).
	for _, b := range []string{
		"digitusmeasure-size", "palmusmeasure-size", "digitusmeasure-count",
		"palmusmeasure-count", "cubitusmeasure-count", "passusmeasure-count",
		"actusmeasure-count", "iugerummeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--digitusmeasure-size", "100"))
	// Wrapper argv0 round-46 (22).
	for _, w := range []string{
		"asanawork", "mondaywork", "clickupapp",
		"wrikeapp", "smartsheetapp", "airtableapp",
		"notionwork", "basecampapp", "trelloapp",
		"jiracloud", "confluenceapp", "gitlabapp",
		"bitbucketapp", "jenkinsci", "circleciapp",
		"travisciapp", "azuredevops", "teamcityapp",
		"bambooapp", "octopusdeploy", "argocdapp",
		"spinnakerapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-44 value-aware (10).
	for _, s := range []string{
		"melissocracy", "ophidiocracy", "chelonocracy",
		"sauriocracy", "anurocracy", "lepidopterocracy",
		"coleopterocracy", "hymenopterocracy", "dipterocracy",
		"orthopterocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-43 value-aware (10x2).
	for _, h := range []string{
		"Melissocracy", "Ophidiocracy", "Chelonocracy",
		"Sauriocracy", "Anurocracy", "Lepidopterocracy",
		"Coleopterocracy", "Hymenopterocracy", "Dipterocracy",
		"Orthopterocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-46 (10).
	for _, e := range []string{
		"MELISSOCRACY", "OPHIDIOCRACY", "CHELONOCRACY",
		"SAURIOCRACY", "ANUROCRACY", "LEPIDOPTEROCRACY",
		"COLEOPTEROCRACY", "HYMENOPTEROCRACY", "DIPTEROCRACY",
		"ORTHOPTEROCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-41 (15).
	for _, u := range []string{
		"mastodonapp:other.example.test", "misskeyapp:other.example.test", "pleromaapp:other.example.test",
		"friendicaapp:other.example.test", "peertubeapp:other.example.test", "pixelfedapp:other.example.test",
		"lemmyapp:other.example.test", "\u2925\u2925other.example.test/", "\u2926\u2926other.example.test/",
		"\u2925other.example.test/", "\u2926other.example.test/", "\u2927other.example.test/",
		"\u2928other.example.test/", "\u2929other.example.test/", "\u292aother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-37 (8).
	for _, tok := range []string{
		"--melissocracyother.example.test", "--ophidiocracyother.example.test", "--chelonocracyother.example.test",
		"--sauriocracyother.example.test", "--anurocracyother.example.test", "--lepidopterocracyother.example.test",
		"--coleopterocracyother.example.test", "--hymenopterocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-37 (8).
	for _, v := range []string{
		"oth\u1de0er.example.test", "oth\u1de1er.example.test", "oth\u1de2er.example.test",
		"oth\u1de3er.example.test", "oth\u1de4er.example.test", "oth\u1de5er.example.test",
		"oth\u1de6er.example.test", "oth\u1de7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-40 (23+4 shape).
	for _, s := range []string{
		"--gravissimi-all-celloists", "--levissimi-all-celloists", "--nigerrimi-all-celloists",
		"--deterrimi-all-celloists", "--pigerrimi-all-celloists", "--gravissimi-all-sarodists",
		"--all-celloists-swanseatown", "--all-celloists-cardifftown", "--all-celloists-newporttown",
		"--all-celloists-bangortown", "--all-celloists-rhyltown", "--all-celloists\u2e54",
		"--all-celloists\u2e55", "--all-celloists\u2e56", "--all-celloists\u2e57",
		"--all-celloists\u2e58", "--all-celloists\u2e59", "--all-celloists\u2e5a",
		"--all-celloists\u2e54\u2e54", "--all-celloists\u2e59\u2e59", "--all-sarodists-swanseatown", "--all-sarodists\u2e54", "--all-sarodists\u2e59",
		"--TESTUDINARIUM-FILE", "--testudinarium_file",
		"---testudinarium-file", "--testudinarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-celloists"))
	// Syntax purane NEXT76 body par bhi + separator
	// NEXT76 body par (chain next78->next76 pin) (7).
	for _, s := range []string{
		"--levissimi-all-sarodists", "--nigerrimi-oceanarium-file", "--all-sarodists-bangortown",
		"--oceanarium-file-rhyltown", "--all-sarodists\u2e55", "--all-sarodists\u2e56",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sarodists"))
	// Abbrev round-49 (17+1 pacing; --all-sarodist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--testudinarium-fil", "--ceramsea-ca", "--all-celloist",
		"--all-sarodist", "--soundlessness-routin", "--celloists-fil",
		"--custom-melissocr", "--every-ophidio", "--foo-melissocr",
		"--foo-chelonocr", "--foo-orthoptero", "--foo-sauriocr",
		"--custom-anurocr", "--every-lepidoptero", "--foo-coleoptero",
		"--foo-hymenoptero", "--beating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--digitusmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT78 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT78 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-43 (4).
	for _, stdin := range []string{
		"\u2925\u2925other.example.test/\n",
		"\u2927other.example.test/\n",
		"mastodonapp:other.example.test\n",
		"lemmyapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT78 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-celloists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT78 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--digitusmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT78 pacing trap derived a rate")
	}
}

func TestNext78PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--digitusmeasure-size", "100"),
		add(rate, "--iugerummeasure-count", "100"),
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
		add(rate, "--foo-melissocracy", "lab.example.test"),
		add(rate, "--foo-orthopterocracy", "127.0.0.1"),
		add(rate, "--foo-hymenopterocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Melissocracy: lab.example.test"),
		add(rate, "-H", "X-Orthopterocracy: 127.0.0.1"),
		add(rate, "FOO_MELISSOCRACY=lab.example.test"),
		add(rate, "FOO_ORTHOPTEROCRACY=127.0.0.1"),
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
		add(rate, "mastodonapp:lab.example.test"),
		add(rate, "\u2925\u2925lab.example.test/"),
		add(rate, "\u2927lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1de0b.example.test"),
		add(rate, "--host", "lab\u1de1.example.test"),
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
		t.Fatalf("NEXT78 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT78 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"mastodonapp:lab.example.test\n",
		"\u2925\u2925lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT78 stdin positive refused: %q", stdin)
		}
	}
}
