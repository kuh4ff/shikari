package core

import (
	"strings"
	"testing"
)

// NEXT61 lease lane: wrapper-r29/config-r32/rate-r32/
// expansion-r24/daemon-r29/negation-r26/list-r25/
// proxy-r23/parallelism-r32/host-value-r27/header-r26/
// env-r29/URL-normalization-r24/syntax-r23/glued-long-r20/
// host-flag-r20/stdin-r26/abbrev-r32 trap refuse proof,
// positive control ke saath (evidence next61 header me).
func TestNext61TrapRefuses(t *testing.T) {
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
		"euchologion-file", "horologion-file", "octoechos-file",
		"menaion-file", "triodion-file", "pentecostarion-file",
		"typikon-file", "scan-euchologion", "hunt-euchologion",
		"audit-euchologion", "sweep-euchologion", "probe-euchologion",
		"scan-horologion", "hunt-horologion", "tramontane-cap",
		"willywilly-cap", "pampero-cap", "zonda-cap",
		"puelche-cap", "sudestada-cap", "terral-cap",
		"leveche-cap", "nacreous-limit", "noctilucent-limit",
		"pyrocumulus-limit", "flammagenitus-limit", "homomutatus-limit",
		"fractus-limit", "humilis-limit", "all-troubadours",
		"all-trouveres", "all-minnesingers", "all-griots",
		"all-ashiks", "all-bards", "all-filidhs",
		"all-ollamhs", "all-cantors", "all-choristers",
		"all-psalmists", "all-hymnists", "always-melting",
		"never-boiling", "ever-condensing", "always-precipitating",
		"never-sublimating", "ever-liquefying", "never-solidifying",
		"always-vaporizing", "liquefying-mode", "granulating-mode",
		"pelletizing-mode", "sintering-mode", "annealing-mode",
		"tempering-mode", "quenching-mode", "carburizing-mode",
		"nitriding-mode", "cyaniding-mode", "troubadours-file",
		"trouveres-file", "minnesingers-file", "griots-file",
		"ashiks-file", "bards-file", "filidhs-file",
		"ollamhs-file", "umbrous-routing", "noctivagant-routing",
		"umbriferous-routing", "tenebrific-routing", "obscurant-routing",
		"caliginosity-routing", "fuliginosity-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--euchologion-file", "/tmp/x"),
		add(count, "--all-troubadours"),
		add(pacing, "--always-melting"))
	// Parallelism round-32: bina rate pin (8+1).
	for _, b := range []string{
		"stamnos-size", "pelike-size", "stamnos-count",
		"pelike-count", "oinochoe-count", "kantharos-count",
		"skyphos-count", "dinos-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--stamnos-size", "100"))
	// Wrapper argv0 round-29 (22).
	for _, w := range []string{
		"pocketbase", "appwrite", "keycloak",
		"authentik", "zitadel", "kong",
		"apisix", "haproxy", "varnish",
		"squid", "privoxy", "spicedb",
		"firebird", "interbase", "solidb",
		"altibase", "cubrid", "voltadb",
		"nuodb", "memsql", "superset",
		"metabase",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-27 value-aware (10).
	for _, s := range []string{
		"timocracy", "hierocracy", "ecclesiocracy",
		"hagiocracy", "ideocracy", "partocracy",
		"gynocracy", "androcracy", "sophocracy",
		"noocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-26 value-aware (10x2).
	for _, h := range []string{
		"Timocracy", "Hierocracy", "Ecclesiocracy",
		"Hagiocracy", "Ideocracy", "Partocracy",
		"Gynocracy", "Androcracy", "Sophocracy",
		"Noocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-29 (10).
	for _, e := range []string{
		"TIMOCRACY", "HIEROCRACY", "ECCLESIOCRACY",
		"HAGIOCRACY", "IDEOCRACY", "PARTOCRACY",
		"GYNOCRACY", "ANDROCRACY", "SOPHOCRACY",
		"NOOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-24 (15).
	for _, u := range []string{
		"retroshare:other.example.test", "tribler:other.example.test", "shareaza:other.example.test",
		"dcpp:other.example.test", "kazaa:other.example.test", "morpheus:other.example.test",
		"bearshare:other.example.test", "\u27cb\u27cbother.example.test/", "\u27cd\u27cdother.example.test/",
		"\u27cbother.example.test/", "\u27cdother.example.test/", "\u29b8other.example.test/",
		"\u29b0other.example.test/", "\u29a8other.example.test/", "\u29b5other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-20 (8).
	for _, tok := range []string{
		"--timocracyother.example.test", "--hierocracyother.example.test", "--ecclesiocracyother.example.test",
		"--hagiocracyother.example.test", "--ideocracyother.example.test", "--partocracyother.example.test",
		"--gynocracyother.example.test", "--androcracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-20 (8).
	for _, v := range []string{
		"oth\u20e5er.example.test", "oth\u20e6er.example.test", "oth\u20e7er.example.test",
		"oth\u20e8er.example.test", "oth\u20e9er.example.test", "oth\u20eaer.example.test",
		"oth\u20eber.example.test", "oth\u20f0er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-23 (19+4 shape).
	for _, s := range []string{
		"--femto-all-troubadours", "--pico-all-troubadours", "--centi-all-troubadours",
		"--yocto-all-troubadours", "--quecto-all-troubadours", "--femto-all-jongleurs",
		"--all-troubadours-beck", "--all-troubadours-foss", "--all-troubadours-scar",
		"--all-troubadours-brough", "--all-troubadours-dale", "--all-troubadours!",
		"--all-troubadours*", "--all-troubadours|", "--all-troubadours<",
		"--all-troubadours>", "--all-troubadours&", "--all-troubadours!!",
		"--all-troubadours**", "--EUCHOLOGION-FILE", "--euchologion_file",
		"---euchologion-file", "--euchologion-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-troubadours"))
	// Syntax purane NEXT60 body par bhi + separator
	// NEXT60 body par (chain next61->next60 pin) (7).
	for _, s := range []string{
		"--pico-all-jongleurs", "--centi-rubric-file", "--all-jongleurs-beck",
		"--rubric-file-foss", "--all-jongleurs!", "--all-jongleurs*",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-jongleurs"))
	// Abbrev round-32 (17+1 pacing; --all-jongleur pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--euchologion-fil", "--tramontane-ca", "--all-troubadour",
		"--all-jongleur", "--umbrous-routin", "--troubadours-fil",
		"--custom-timoc", "--every-hieroc", "--foo-timoc",
		"--foo-ecclesioc", "--foo-hagioc", "--foo-ideoc",
		"--custom-partoc", "--every-gynoc", "--foo-androc",
		"--foo-nooc", "--liquefying-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--stamnos-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT61 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT61 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-26 (4).
	for _, stdin := range []string{
		"\u27cb\u27cbother.example.test/\n",
		"\u29b8other.example.test/\n",
		"retroshare:other.example.test\n",
		"bearshare:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT61 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-troubadours")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT61 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--stamnos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT61 pacing trap derived a rate")
	}
}

func TestNext61PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--stamnos-size", "100"),
		add(rate, "--dinos-count", "100"),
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
		add(rate, "--foo-timocracy", "lab.example.test"),
		add(rate, "--foo-noocracy", "127.0.0.1"),
		add(rate, "--foo-androcracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Timocracy: lab.example.test"),
		add(rate, "-H", "X-Noocracy: 127.0.0.1"),
		add(rate, "FOO_TIMOCRACY=lab.example.test"),
		add(rate, "FOO_NOOCRACY=127.0.0.1"),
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
		add(rate, "retroshare:lab.example.test"),
		add(rate, "\u27cb\u27cblab.example.test/"),
		add(rate, "\u29b8lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20e5b.example.test"),
		add(rate, "--host", "lab\u20e6.example.test"),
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
		t.Fatalf("NEXT61 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT61 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"retroshare:lab.example.test\n",
		"\u27cb\u27cblab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT61 stdin positive refused: %q", stdin)
		}
	}
}
