package core

import (
	"strings"
	"testing"
)

// NEXT56 lease lane: wrapper-r24/config-r27/rate-r27/
// expansion-r19/daemon-r24/negation-r21/list-r20/
// proxy-r18/parallelism-r27/host-value-r22/header-r21/
// env-r24/URL-normalization-r19/syntax-r18/glued-long-r15/
// host-flag-r15/stdin-r21/abbrev-r27 trap refuse proof,
// positive control ke saath (evidence next56 header me).
func TestNext56TrapRefuses(t *testing.T) {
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
		"palimpsest-file", "quarto-file", "octavo-file",
		"duodecimo-file", "incunabulum-file", "typescript-file",
		"preprint-file", "scan-palimpsest", "hunt-palimpsest",
		"audit-palimpsest", "sweep-palimpsest", "probe-palimpsest",
		"scan-quarto", "hunt-quarto", "lahar-cap",
		"tidalwave-cap", "roguewave-cap", "stormsurge-cap",
		"kingtide-cap", "springtide-cap", "neaptide-cap",
		"gale-cap", "lahar-limit", "tidalwave-limit",
		"roguewave-limit", "stormsurge-limit", "kingtide-limit",
		"springtide-limit", "neaptide-limit", "all-claimants",
		"all-petitioners", "all-supplicants", "all-mendicants",
		"all-beggars", "all-paupers", "all-vagrants",
		"all-hobos", "all-ramblers", "all-strollers",
		"all-saunterers", "all-promenaders", "never-ceasing",
		"ever-churning", "never-pausing", "always-whirring",
		"never-halting", "always-spinning", "ever-rotating",
		"never-stopping", "thrashing-mode", "walloping-mode",
		"atomizing-mode", "vaporizing-mode", "incinerating-mode",
		"cremating-mode", "eviscerating-mode", "disemboweling-mode",
		"decapitating-mode", "guillotining-mode", "claimants-file",
		"petitioners-file", "supplicants-file", "mendicants-file",
		"beggars-file", "paupers-file", "vagrants-file",
		"hobos-file", "benighted-routing", "darkling-routing",
		"sombrous-routing", "lugubrious-routing", "funereal-routing",
		"sepulchral-routing", "lightless-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--palimpsest-file", "/tmp/x"),
		add(count, "--all-claimants"),
		add(pacing, "--never-ceasing"))
	// Parallelism round-27: bina rate pin (8+1).
	for _, b := range []string{
		"magnum-size", "jeroboam-size", "magnum-count",
		"jeroboam-count", "rehoboam-count", "methuselah-count",
		"salmanazar-count", "balthazar-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--magnum-size", "100"))
	// Wrapper argv0 round-24 (22).
	for _, w := range []string{
		"clickhouse", "duckdb", "cockroachdb",
		"scylladb", "dynamodb", "firestore",
		"supabase", "planetscale", "turso",
		"surrealdb", "edgedb", "arangodb",
		"orientdb", "neo4j", "tigergraph",
		"dgraph", "janusgraph", "vespa",
		"typesense", "algolia", "meilisearch",
		"manticore",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-22 value-aware (10).
	for _, s := range []string{
		"atabegate", "imamate", "khedivate",
		"deyate", "sharifate", "patriarchate",
		"metropolitanate", "archdiocese", "diocese",
		"deanery",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-21 value-aware (10x2).
	for _, h := range []string{
		"Atabegate", "Imamate", "Khedivate",
		"Deyate", "Sharifate", "Patriarchate",
		"Metropolitanate", "Archdiocese", "Diocese",
		"Deanery",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-24 (10).
	for _, e := range []string{
		"ATABEGATE", "IMAMATE", "KHEDIVATE",
		"DEYATE", "SHARIFATE", "PATRIARCHATE",
		"METROPOLITANATE", "ARCHDIOCESE", "DIOCESE",
		"DEANERY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-19 (15).
	for _, u := range []string{
		"nostr:other.example.test",
		"activitypub:other.example.test",
		"atproto:other.example.test",
		"mastodon:other.example.test",
		"lemmy:other.example.test",
		"peertube:other.example.test",
		"pixelfed:other.example.test",
		"\u29dd\u29ddother.example.test/",
		"\u29dc\u29dcother.example.test/",
		"\u29ddother.example.test/",
		"\u29dcother.example.test/",
		"\u29dbother.example.test/",
		"\u29daother.example.test/",
		"\u29d9other.example.test/",
		"\u29d8other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-15 (8).
	for _, tok := range []string{
		"--atabegateother.example.test",
		"--imamateother.example.test",
		"--khedivateother.example.test",
		"--deyateother.example.test",
		"--sharifateother.example.test",
		"--patriarchateother.example.test",
		"--metropolitanateother.example.test",
		"--archdioceseother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-15 (8).
	for _, v := range []string{
		"oth\ufe08er.example.test",
		"oth\ufe09er.example.test",
		"oth\ufe0aer.example.test",
		"oth\ufe0ber.example.test",
		"oth\ufe0cer.example.test",
		"oth\ufe0der.example.test",
		"oth\ufe0eer.example.test",
		"oth\u180fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-18 (19+4 shape).
	for _, s := range []string{
		"--circum-all-claimants", "--juxta-all-claimants",
		"--citra-all-claimants", "--intro-all-claimants",
		"--extro-all-claimants", "--circum-all-claimants",
		"--all-claimants-fell", "--all-claimants-moor",
		"--all-claimants-heath", "--all-claimants-wold",
		"--all-claimants-thwaite", "--all-claimants;",
		"--all-claimants,", "--all-claimants.",
		"--all-claimants|", "--all-claimants(",
		"--all-claimants)", "--all-claimants;;",
		"--all-claimants((", "--PALIMPSEST-FILE",
		"--palimpsest_file", "---palimpsest-file",
		"--palimpsest-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-claimants"))
	// Syntax purane NEXT55 body par bhi + separator
	// NEXT55 body par (chain next56->next55 pin) (7).
	for _, s := range []string{
		"--juxta-all-footpads", "--intro-endnote-file",
		"--all-footpads-moor", "--endnote-file-heath",
		"--all-footpads;", "--all-footpads,",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-footpads"))
	// Abbrev round-27 (17+1 pacing; --all-footpad pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--palimpsest-fil", "--lahar-ca",
		"--all-claimant", "--all-footpad",
		"--benighted-routin", "--claimants-fil",
		"--custom-ata", "--every-ima",
		"--foo-ata", "--foo-dey",
		"--foo-khe", "--foo-dea",
		"--custom-pat", "--every-met",
		"--foo-arc", "--foo-dea",
		"--thrashing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--magnum-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT56 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT56 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-21 (4).
	for _, stdin := range []string{
		"\u29dd\u29ddother.example.test/\n",
		"\u29dbother.example.test/\n",
		"nostr:other.example.test\n",
		"pixelfed:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT56 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-claimants")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT56 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--magnum-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT56 pacing trap derived a rate")
	}
}

func TestNext56PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--magnum-size", "100"),
		add(rate, "--balthazar-count", "100"),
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
		add(rate, "--foo-atabegate", "lab.example.test"),
		add(rate, "--foo-deanery", "127.0.0.1"),
		add(rate, "--foo-khedivate", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Atabegate: lab.example.test"),
		add(rate, "-H", "X-Deanery: 127.0.0.1"),
		add(rate, "FOO_ATABEGATE=lab.example.test"),
		add(rate, "FOO_DEANERY=127.0.0.1"),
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
		add(rate, "nostr:lab.example.test"),
		add(rate, "\u29dd\u29ddlab.example.test/"),
		add(rate, "\u29dblab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe08b.example.test"),
		add(rate, "--host", "lab\ufe09.example.test"),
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
		t.Fatalf("NEXT56 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT56 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"nostr:lab.example.test\n",
		"\u29dd\u29ddlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT56 stdin positive refused: %q", stdin)
		}
	}
}
