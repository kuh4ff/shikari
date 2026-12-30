package core

import (
	"strings"
	"testing"
)

// NEXT59 lease lane: wrapper-r27/config-r30/rate-r30/
// expansion-r22/daemon-r27/negation-r24/list-r23/
// proxy-r21/parallelism-r30/host-value-r25/header-r24/
// env-r27/URL-normalization-r22/syntax-r21/glued-long-r18/
// host-flag-r18/stdin-r24/abbrev-r30 trap refuse proof,
// positive control ke saath (evidence next59 header me).
func TestNext59TrapRefuses(t *testing.T) {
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
		"colophon-file", "bifolium-file", "stenogram-file",
		"phonogram-file", "radiogram-file", "cablegram-file",
		"offprint-file", "scan-colophon", "hunt-colophon",
		"audit-colophon", "sweep-colophon", "probe-colophon",
		"scan-bifolium", "hunt-bifolium", "thunderburst-cap",
		"thunderbolt-cap", "thunderhead-cap", "cumulonimbus-cap",
		"mammatus-cap", "lenticular-cap", "asperitas-cap",
		"cavum-cap", "fluctus-limit", "undulatus-limit",
		"lacunosus-limit", "vertebratus-limit", "intortus-limit",
		"perlucidus-limit", "spissatus-limit", "all-cutpurses",
		"all-pickpockets", "all-poachers", "all-smugglers",
		"all-bootleggers", "all-rumrunners", "all-moonshiners",
		"all-counterfeiters", "all-mountebanks", "all-costermongers",
		"all-ragpickers", "all-bindlestiffs", "never-thawing",
		"ever-melting", "never-freezing", "always-boiling",
		"never-simmering", "ever-steaming", "never-evaporating",
		"always-condensing", "mutilating-mode", "shackling-mode",
		"fettering-mode", "manacling-mode", "banishing-mode",
		"deporting-mode", "evicting-mode", "ousting-mode",
		"toppling-mode", "sabotaging-mode", "cutpurses-file",
		"pickpockets-file", "poachers-file", "smugglers-file",
		"bootleggers-file", "rumrunners-file", "moonshiners-file",
		"counterfeiters-file", "cadaverous-routing", "tartarean-routing",
		"baleful-routing", "baneful-routing", "pernicious-routing",
		"deleterious-routing", "execrable-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--colophon-file", "/tmp/x"),
		add(count, "--all-cutpurses"),
		add(pacing, "--never-thawing"))
	// Parallelism round-30: bina rate pin (8+1).
	for _, b := range []string{
		"midas-size", "solomon-size", "midas-count",
		"solomon-count", "nabuchodonosor-count", "bota-count",
		"wineskin-count", "waterskin-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--midas-size", "100"))
	// Wrapper argv0 round-27 (22).
	for _, w := range []string{
		"milvus", "weaviate", "qdrant",
		"chroma", "blazegraph", "virtuoso",
		"graphdb", "stardog", "pinecone",
		"aerospike", "dragonfly", "keydb",
		"garnet", "valkey", "hazelcast",
		"gridgain", "coherence", "gemfire",
		"geode", "infinispan", "ehcache",
		"terracotta",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-25 value-aware (10).
	for _, s := range []string{
		"arrondissement", "departement", "governorship",
		"alcaldia", "cabildo", "ayuntamiento",
		"concejo", "diputacion", "generalitat",
		"corregimiento",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-24 value-aware (10x2).
	for _, h := range []string{
		"Arrondissement", "Departement", "Governorship",
		"Alcaldia", "Cabildo", "Ayuntamiento",
		"Concejo", "Diputacion", "Generalitat",
		"Corregimiento",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-27 (10).
	for _, e := range []string{
		"ARRONDISSEMENT", "DEPARTEMENT", "GOVERNORSHIP",
		"ALCALDIA", "CABILDO", "AYUNTAMIENTO",
		"CONCEJO", "DIPUTACION", "GENERALITAT",
		"CORREGIMIENTO",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-22 (15).
	for _, u := range []string{
		"sntp:other.example.test", "scuttlebutt:other.example.test", "earthstar:other.example.test",
		"threema:other.example.test", "h323:other.example.test", "mgcp:other.example.test",
		"megaco:other.example.test", "\u29c6\u29c6other.example.test/", "\u29c7\u29c7other.example.test/",
		"\u29c6other.example.test/", "\u29c7other.example.test/", "\u29c8other.example.test/",
		"\u29c9other.example.test/", "\u29caother.example.test/", "\u29cbother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-18 (8).
	for _, tok := range []string{
		"--arrondissementother.example.test", "--departementother.example.test", "--governorshipother.example.test",
		"--alcaldiaother.example.test", "--cabildoother.example.test", "--ayuntamientoother.example.test",
		"--concejoother.example.test", "--diputacionother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-18 (8).
	for _, v := range []string{
		"oth\ufe20er.example.test", "oth\ufe21er.example.test", "oth\ufe22er.example.test",
		"oth\ufe23er.example.test", "oth\ufe24er.example.test", "oth\ufe25er.example.test",
		"oth\ufe26er.example.test", "oth\ufe27er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-21 (19+4 shape).
	for _, s := range []string{
		"--hepta-all-cutpurses", "--octa-all-cutpurses", "--ennea-all-cutpurses",
		"--deca-all-cutpurses", "--zetta-all-cutpurses", "--hepta-all-outlaws",
		"--all-cutpurses-worth", "--all-cutpurses-burgh", "--all-cutpurses-chester",
		"--all-cutpurses-bury", "--all-cutpurses-caster", "--all-cutpurses;",
		"--all-cutpurses,", "--all-cutpurses'", "--all-cutpurses(",
		"--all-cutpurses)", "--all-cutpurses$", "--all-cutpurses;;",
		"--all-cutpurses,,", "--COLOPHON-FILE", "--colophon_file",
		"---colophon-file", "--colophon-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cutpurses"))
	// Syntax purane NEXT58 body par bhi + separator
	// NEXT58 body par (chain next59->next58 pin) (7).
	for _, s := range []string{
		"--octa-all-outlaws", "--deca-sacramentary-file", "--all-outlaws-burgh",
		"--sacramentary-file-chester", "--all-outlaws;", "--all-outlaws,",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-outlaws"))
	// Abbrev round-30 (17+1 pacing; --all-outlaw pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--colophon-fil", "--thunderburst-ca", "--all-cutpurse",
		"--all-outlaw", "--cadaverous-routin", "--cutpurses-fil",
		"--custom-arrond", "--every-governor", "--foo-arrond",
		"--foo-ayuntam", "--foo-cabild", "--foo-concej",
		"--custom-alcald", "--every-diputac", "--foo-generalit",
		"--foo-corregim", "--mutilating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--midas-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT59 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT59 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-24 (4).
	for _, stdin := range []string{
		"\u29c6\u29c6other.example.test/\n",
		"\u29c8other.example.test/\n",
		"sntp:other.example.test\n",
		"megaco:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT59 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-cutpurses")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT59 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--midas-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT59 pacing trap derived a rate")
	}
}

func TestNext59PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--midas-size", "100"),
		add(rate, "--waterskin-count", "100"),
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
		add(rate, "--foo-arrondissement", "lab.example.test"),
		add(rate, "--foo-corregimiento", "127.0.0.1"),
		add(rate, "--foo-ayuntamiento", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Arrondissement: lab.example.test"),
		add(rate, "-H", "X-Corregimiento: 127.0.0.1"),
		add(rate, "FOO_ARRONDISSEMENT=lab.example.test"),
		add(rate, "FOO_CORREGIMIENTO=127.0.0.1"),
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
		add(rate, "sntp:lab.example.test"),
		add(rate, "\u29c6\u29c6lab.example.test/"),
		add(rate, "\u29c8lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe20b.example.test"),
		add(rate, "--host", "lab\ufe21.example.test"),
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
		t.Fatalf("NEXT59 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT59 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"sntp:lab.example.test\n",
		"\u29c6\u29c6lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT59 stdin positive refused: %q", stdin)
		}
	}
}
