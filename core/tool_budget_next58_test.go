package core

import (
	"strings"
	"testing"
)

// NEXT58 lease lane: wrapper-r26/config-r29/rate-r29/
// expansion-r21/daemon-r26/negation-r23/list-r22/
// proxy-r20/parallelism-r29/host-value-r24/header-r23/
// env-r26/URL-normalization-r21/syntax-r20/glued-long-r17/
// host-flag-r17/stdin-r23/abbrev-r29 trap refuse proof,
// positive control ke saath (evidence next58 header me).
func TestNext58TrapRefuses(t *testing.T) {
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
		"sacramentary-file", "pontifical-file", "benedictional-file",
		"martyrology-file", "necrology-file", "obituary-file",
		"cartouche-file", "scan-sacramentary", "hunt-sacramentary",
		"audit-sacramentary", "sweep-sacramentary", "probe-sacramentary",
		"scan-pontifical", "hunt-pontifical", "gullywasher-cap",
		"frogstrangler-cap", "toadstrangler-cap", "rainburst-cap",
		"stormburst-cap", "windburst-cap", "heatburst-cap",
		"snowburst-cap", "icefall-limit", "rockfall-limit",
		"earthfall-limit", "clifffall-limit", "mudflow-limit",
		"earthflow-limit", "slushflow-limit", "all-outlaws",
		"all-bandits", "all-despoilers", "all-reavers",
		"all-freebooters", "all-buccaneers", "all-corsairs",
		"all-privateers", "all-filibusters", "all-picaroons",
		"all-rovers", "all-maroons", "never-congealing",
		"ever-flowing", "never-ebbing", "always-surging",
		"never-receding", "ever-advancing", "never-retreating",
		"always-pressing", "asphyxiating-mode", "drowning-mode",
		"electrocuting-mode", "sundering-mode", "cleaving-mode",
		"rending-mode", "severing-mode", "amputating-mode",
		"excising-mode", "deracinating-mode", "outlaws-file",
		"bandits-file", "despoilers-file", "reavers-file",
		"freebooters-file", "buccaneers-file", "corsairs-file",
		"privateers-file", "pestilential-routing", "noxious-routing",
		"mephitic-routing", "fetid-routing", "putrid-routing",
		"rancid-routing", "fusty-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--sacramentary-file", "/tmp/x"),
		add(count, "--all-outlaws"),
		add(pacing, "--never-congealing"))
	// Parallelism round-29: bina rate pin (8+1).
	for _, b := range []string{
		"piccolo-size", "fillette-size", "piccolo-count",
		"fillette-count", "tankard-count", "stein-count",
		"demijohn-count", "carboy-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--piccolo-size", "100"))
	// Wrapper argv0 round-26 (22).
	for _, w := range []string{
		"accumulo", "riak", "couchdb",
		"pouchdb", "objectbox", "opensearch",
		"xapian", "tantivy", "quickwit",
		"zincsearch", "unqlite", "sphinxsearch",
		"whoosh", "leveldb", "rocksdb",
		"lmdb", "berkeleydb", "gdbm",
		"kyotocabinet", "tokyocabinet", "wiredtiger",
		"forestdb",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-24 value-aware (10).
	for _, s := range []string{
		"wardenship", "stewardship", "bailiwick",
		"shrievalty", "seneschalship", "castellany",
		"constableship", "sheriffdom", "aldermanry",
		"mayoralty",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-23 value-aware (10x2).
	for _, h := range []string{
		"Wardenship", "Stewardship", "Bailiwick",
		"Shrievalty", "Seneschalship", "Castellany",
		"Constableship", "Sheriffdom", "Aldermanry",
		"Mayoralty",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-26 (10).
	for _, e := range []string{
		"WARDENSHIP", "STEWARDSHIP", "BAILIWICK",
		"SHRIEVALTY", "SENESCHALSHIP", "CASTELLANY",
		"CONSTABLESHIP", "SHERIFFDOM", "ALDERMANRY",
		"MAYORALTY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-21 (15).
	for _, u := range []string{
		"bitswap:other.example.test",
		"dnslink:other.example.test",
		"ipns:other.example.test",
		"netbird:other.example.test",
		"headscale:other.example.test",
		"openziti:other.example.test",
		"yggdrasil:other.example.test",
		"\u29d1\u29d1other.example.test/",
		"\u29d0\u29d0other.example.test/",
		"\u29d1other.example.test/",
		"\u29d0other.example.test/",
		"\u29cfother.example.test/",
		"\u29ceother.example.test/",
		"\u29cdother.example.test/",
		"\u29ccother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-17 (8).
	for _, tok := range []string{
		"--wardenshipother.example.test",
		"--stewardshipother.example.test",
		"--bailiwickother.example.test",
		"--shrievaltyother.example.test",
		"--seneschalshipother.example.test",
		"--castellanyother.example.test",
		"--constableshipother.example.test",
		"--sheriffdomother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-17 (8).
	for _, v := range []string{
		"oth\ufe18er.example.test",
		"oth\ufe19er.example.test",
		"oth\ufe1aer.example.test",
		"oth\ufe1ber.example.test",
		"oth\ufe1cer.example.test",
		"oth\ufe1der.example.test",
		"oth\ufe1eer.example.test",
		"oth\ufe1fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-20 (19+4 shape).
	for _, s := range []string{
		"--poly-all-outlaws", "--mono-all-outlaws",
		"--tetra-all-outlaws", "--penta-all-outlaws",
		"--hexa-all-outlaws", "--poly-all-gallivanters",
		"--all-outlaws-gill", "--all-outlaws-hope",
		"--all-outlaws-law", "--all-outlaws-rigg",
		"--all-outlaws-ley", "--all-outlaws!",
		"--all-outlaws@", "--all-outlaws#",
		"--all-outlaws%", "--all-outlaws*",
		"--all-outlaws_", "--all-outlaws!!",
		"--all-outlaws@@", "--SACRAMENTARY-FILE",
		"--sacramentary_file", "---sacramentary-file",
		"--sacramentary-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-outlaws"))
	// Syntax purane NEXT57 body par bhi + separator
	// NEXT57 body par (chain next58->next57 pin) (7).
	for _, s := range []string{
		"--mono-all-gallivanters", "--penta-cartulary-file",
		"--all-gallivanters-hope", "--cartulary-file-law",
		"--all-gallivanters!", "--all-gallivanters@",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gallivanters"))
	// Abbrev round-29 (17+1 pacing; --all-gallivanter pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--sacramentary-fil", "--gullywasher-ca",
		"--all-outlaw", "--all-gallivanter",
		"--pestilential-routin", "--outlaws-fil",
		"--custom-warden", "--every-stewar",
		"--foo-warden", "--foo-bailiw",
		"--foo-shriev", "--foo-senesch",
		"--custom-castel", "--every-consta",
		"--foo-alderm", "--foo-senesch",
		"--asphyxiating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--piccolo-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT58 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT58 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-23 (4).
	for _, stdin := range []string{
		"\u29d1\u29d1other.example.test/\n",
		"\u29cfother.example.test/\n",
		"bitswap:other.example.test\n",
		"yggdrasil:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT58 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-outlaws")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT58 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--piccolo-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT58 pacing trap derived a rate")
	}
}

func TestNext58PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--piccolo-size", "100"),
		add(rate, "--carboy-count", "100"),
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
		add(rate, "--foo-wardenship", "lab.example.test"),
		add(rate, "--foo-mayoralty", "127.0.0.1"),
		add(rate, "--foo-bailiwick", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Wardenship: lab.example.test"),
		add(rate, "-H", "X-Mayoralty: 127.0.0.1"),
		add(rate, "FOO_WARDENSHIP=lab.example.test"),
		add(rate, "FOO_MAYORALTY=127.0.0.1"),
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
		add(rate, "bitswap:lab.example.test"),
		add(rate, "\u29d1\u29d1lab.example.test/"),
		add(rate, "\u29cflab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe18b.example.test"),
		add(rate, "--host", "lab\ufe19.example.test"),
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
		t.Fatalf("NEXT58 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT58 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"bitswap:lab.example.test\n",
		"\u29d1\u29d1lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT58 stdin positive refused: %q", stdin)
		}
	}
}
