package core

import (
	"strings"
	"testing"
)

// NEXT50 lease lane: wrapper-r18/config-r21/rate-r21/
// expansion-r13/daemon-r18/negation-r15/list-r14/
// proxy-r12/parallelism-r21/host-value-r16/header-r15/
// env-r18/URL-normalization-r13/syntax-r12/glued-long-r9/
// host-flag-r9/stdin-r15/abbrev-r21 trap refuse proof,
// positive control ke saath (evidence next49 header me).
func TestNext50TrapRefuses(t *testing.T) {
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
		"codex-file", "scroll-file", "tablet-file",
		"parchment-file", "manuscript-file", "portfolio-file",
		"compendium-file", "gazette-file", "bulletin-file",
		"scan-codex", "hunt-codex", "audit-codex",
		"sweep-codex", "probe-codex", "whirlpool-cap",
		"eddy-cap", "swell-cap", "breaker-cap",
		"undertow-cap", "riptide-cap", "backwash-cap",
		"spindrift-cap", "waterspout-cap", "whirlpool-limit",
		"eddy-limit", "swell-limit", "breaker-limit",
		"undertow-limit", "riptide-limit", "all-audiences",
		"all-readers", "all-viewers", "all-visitors",
		"all-guests", "all-patrons", "all-shoppers",
		"all-buyers", "all-sellers", "all-suppliers",
		"all-distributors", "all-retailers", "never-tired",
		"always-tireless", "never-weary", "always-observant",
		"never-inattentive", "ever-attentive", "always-attentive",
		"never-distracted", "insurgence-mode", "insurgency-mode",
		"subversion-mode", "treason-mode", "betrayal-mode",
		"defection-mode", "desertion-mode", "rabble-mode",
		"rioting-mode", "looting-mode", "audiences-file",
		"readers-file", "viewers-file", "visitors-file",
		"guests-file", "patrons-file", "shoppers-file",
		"buyers-file", "shrouded-routing", "concealed-routing",
		"camouflaged-routing", "disguised-routing", "shielded-routing",
		"stealthy-routing", "shadowy-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--codex-file", "/tmp/x"),
		add(count, "--all-audiences"),
		add(pacing, "--never-tired"))
	// Parallelism round-21: bina rate pin (8+1).
	for _, b := range []string{
		"hamper-size", "basket-size", "hamper-count",
		"basket-count", "pail-count", "vat-count",
		"tank-count", "silo-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--hamper-size", "100"))
	// Wrapper argv0 round-18 (22).
	for _, w := range []string{
		"tfenv", "tgenv", "terragrunt", "atmos",
		"chamber", "sops", "crossplane", "argocd",
		"flux", "buildkit", "kaniko", "devpod",
		"coder", "envconsul", "levant", "openshift",
		"rancher", "gardener", "loft", "vcluster",
		"kubefirst", "gardenctl",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-16 value-aware (10).
	for _, s := range []string{
		"federation", "confederation", "monarchy", "sultanate",
		"emirate", "caliphate", "khanate", "shogunate",
		"tsardom", "chiefdom",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-15 value-aware (10x2).
	for _, h := range []string{
		"Federation", "Confederation", "Monarchy", "Sultanate",
		"Emirate", "Caliphate", "Khanate", "Shogunate",
		"Tsardom", "Chiefdom",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-18 (10; _EMIRATE pehle se band tha,
	// probe named, pin yahan bhi).
	for _, e := range []string{
		"FEDERATION", "CONFEDERATION", "MONARCHY", "SULTANATE",
		"EMIRATE", "CALIPHATE", "KHANATE", "SHOGUNATE",
		"TSARDOM", "CHIEFDOM",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-13 (15).
	for _, u := range []string{
		"coaps:other.example.test",
		"dtls:other.example.test",
		"pulsar:other.example.test",
		"activemq:other.example.test",
		"rabbitmq:other.example.test",
		"zeromq:other.example.test",
		"capnp:other.example.test",
		"\u29f0\u29f0other.example.test/",
		"\u29f1\u29f1other.example.test/",
		"\u29f0other.example.test/",
		"\u29f1other.example.test/",
		"\u29f2other.example.test/",
		"\u29f3other.example.test/",
		"\u2afbother.example.test/",
		"\u2afdother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-9 (8).
	for _, tok := range []string{
		"--federationother.example.test",
		"--confederationother.example.test",
		"--monarchyother.example.test",
		"--sultanateother.example.test",
		"--emirateother.example.test",
		"--caliphateother.example.test",
		"--khanateother.example.test",
		"--shogunateother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-9 (8; U+0585 pehle se band tha,
	// probe named, pin yahan bhi).
	for _, v := range []string{
		"oth\u206ber.example.test",
		"oth\u206cer.example.test",
		"oth\u206der.example.test",
		"oth\u206eer.example.test",
		"oth\u206fer.example.test",
		"oth\u2065er.example.test",
		"oth\u0585er.example.test",
		"oth\u1d10er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-12 (19+1 separator+4 shape).
	for _, s := range []string{
		"--ante-all-audiences", "--peri-all-audiences",
		"--epi-all-audiences", "--hypo-all-audiences",
		"--para-all-audiences", "--ante-all-subscribers",
		"--all-audiences-thing", "--all-audiences-stuff",
		"--all-audiences-piece", "--all-audiences-part",
		"--all-audiences-segment", "--all-audiences.",
		"--all-audiences:", "--all-audiences/",
		"--all-audiences=", "--all-audiences_",
		"--all-audiences-", "--all-audiences..",
		"--all-audiences::", "--CODEX-FILE",
		"--codex_file", "---codex-file",
		"--codex-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-audiences"))
	// Syntax purane NEXT49 body par bhi + separator
	// NEXT49 body par (chain next50->next49 pin) (7).
	for _, s := range []string{
		"--ante-all-subscribers", "--para-codex-file",
		"--all-subscribers-thing", "--almanac-file-piece",
		"--all-subscribers.", "--all-subscribers:",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-subscribers"))
	// Abbrev round-21 (17+1 pacing; --foo-fed/--foo-chi
	// trap band, seeded --disable-progress-bar/--skip-dom
	// exact exempt positive me hai).
	for _, s := range []string{
		"--codex-fil", "--whirlpool-ca",
		"--all-audience", "--never-tire",
		"--shrouded-routin", "--audiences-fil",
		"--custom-fed", "--every-mon",
		"--foo-fed", "--foo-sul",
		"--foo-emi", "--foo-cal",
		"--custom-kha", "--every-sho",
		"--foo-tsa", "--foo-chi",
		"--insurgence-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--hamper-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT50 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT50 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-15 (4).
	for _, stdin := range []string{
		"\u29f0\u29f0other.example.test/\n",
		"\u29f2other.example.test/\n",
		"coaps:other.example.test\n",
		"pulsar:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT50 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-audiences")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT50 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--hamper-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT50 pacing trap derived a rate")
	}
}

func TestNext50PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--hamper-size", "100"),
		add(rate, "--pail-count", "100"),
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
		add(rate, "--foo-monarchy", "lab.example.test"),
		add(rate, "--foo-chiefdom", "127.0.0.1"),
		add(rate, "--foo-federation", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Monarchy: lab.example.test"),
		add(rate, "-H", "X-Chiefdom: 127.0.0.1"),
		add(rate, "FOO_MONARCHY=lab.example.test"),
		add(rate, "FOO_CHIEFDOM=127.0.0.1"),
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
		add(rate, "coaps:lab.example.test"),
		add(rate, "\u29f0\u29f0lab.example.test/"),
		add(rate, "\u29f2lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u206bb.example.test"),
		add(rate, "--host", "lab\u206c.example.test"),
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
		t.Fatalf("NEXT50 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT50 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"coaps:lab.example.test\n",
		"\u29f0\u29f0lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT50 stdin positive refused: %q", stdin)
		}
	}
}
