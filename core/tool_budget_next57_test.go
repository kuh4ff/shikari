package core

import (
	"strings"
	"testing"
)

// NEXT57 lease lane: wrapper-r25/config-r28/rate-r28/
// expansion-r20/daemon-r25/negation-r22/list-r21/
// proxy-r19/parallelism-r28/host-value-r23/header-r22/
// env-r25/URL-normalization-r20/syntax-r19/glued-long-r16/
// host-flag-r16/stdin-r22/abbrev-r28 trap refuse proof,
// positive control ke saath (evidence next57 header me).
func TestNext57TrapRefuses(t *testing.T) {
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
		"cartulary-file", "breviary-file", "lectionary-file",
		"antiphonary-file", "psalter-file", "missal-file",
		"gradual-file", "scan-cartulary", "hunt-cartulary",
		"audit-cartulary", "sweep-cartulary", "probe-cartulary",
		"scan-breviary", "hunt-breviary", "mudslide-cap",
		"rockslide-cap", "snowslide-cap", "debrisflow-cap",
		"flashflood-cap", "freshet-cap", "spate-cap",
		"inundation-cap", "mudslide-limit", "rockslide-limit",
		"snowslide-limit", "debrisflow-limit", "flashflood-limit",
		"freshet-limit", "spate-limit", "all-gallivanters",
		"all-globetrotters", "all-jetsetters", "all-backpackers",
		"all-hitchhikers", "all-runaways", "all-deserters",
		"all-mutineers", "all-itinerants", "all-peripatetics",
		"all-absconders", "all-escapees", "never-languishing",
		"ever-simmering", "never-cooling", "always-seething",
		"never-settling", "ever-rippling", "never-stagnating",
		"always-circulating", "dismembering-mode", "quartering-mode",
		"flaying-mode", "skinning-mode", "scalping-mode",
		"impaling-mode", "crucifying-mode", "garroting-mode",
		"strangling-mode", "suffocating-mode", "gallivanters-file",
		"globetrotters-file", "jetsetters-file", "backpackers-file",
		"hitchhikers-file", "runaways-file", "deserters-file",
		"mutineers-file", "atramentous-routing", "fuliginous-routing",
		"nebulous-routing", "brumous-routing", "vaporous-routing",
		"exhalatory-routing", "miasmic-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--cartulary-file", "/tmp/x"),
		add(count, "--all-gallivanters"),
		add(pacing, "--never-languishing"))
	// Parallelism round-28: bina rate pin (8+1).
	for _, b := range []string{
		"nebuchadnezzar-size", "melchior-size", "nebuchadnezzar-count",
		"melchior-count", "primat-count", "melchizedek-count",
		"sovereign-count", "clavelin-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--nebuchadnezzar-size", "100"))
	// Wrapper argv0 round-25 (22).
	for _, w := range []string{
		"yugabytedb", "vitess", "tidb",
		"singlestore", "ferretdb", "questdb",
		"influxdb", "timescale", "materialize",
		"risingwave", "druid", "pinot",
		"kudu", "impala", "presto",
		"trino", "starrocks", "doris",
		"greenplum", "spanner", "bigtable",
		"hbase",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-23 value-aware (10).
	for _, s := range []string{
		"archdeaconry", "prebend", "canonry",
		"benefice", "vicarage", "parsonage",
		"curacy", "chaplaincy", "burgraviate",
		"countship",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-22 value-aware (10x2).
	for _, h := range []string{
		"Archdeaconry", "Prebend", "Canonry",
		"Benefice", "Vicarage", "Parsonage",
		"Curacy", "Chaplaincy", "Burgraviate",
		"Countship",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-25 (10).
	for _, e := range []string{
		"ARCHDEACONRY", "PREBEND", "CANONRY",
		"BENEFICE", "VICARAGE", "PARSONAGE",
		"CURACY", "CHAPLAINCY", "BURGRAVIATE",
		"COUNTSHIP",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-20 (15).
	for _, u := range []string{
		"veilid:other.example.test",
		"hypercore:other.example.test",
		"orbitdb:other.example.test",
		"willow:other.example.test",
		"iroh:other.example.test",
		"libp2p:other.example.test",
		"gossipsub:other.example.test",
		"\u29d7\u29d7other.example.test/",
		"\u29d6\u29d6other.example.test/",
		"\u29d7other.example.test/",
		"\u29d6other.example.test/",
		"\u29d5other.example.test/",
		"\u29d4other.example.test/",
		"\u29d3other.example.test/",
		"\u29d2other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-16 (8).
	for _, tok := range []string{
		"--archdeaconryother.example.test",
		"--prebendother.example.test",
		"--canonryother.example.test",
		"--beneficeother.example.test",
		"--vicarageother.example.test",
		"--parsonageother.example.test",
		"--curacyother.example.test",
		"--chaplaincyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-16 (8).
	for _, v := range []string{
		"oth\ufe10er.example.test",
		"oth\ufe11er.example.test",
		"oth\ufe12er.example.test",
		"oth\ufe13er.example.test",
		"oth\ufe14er.example.test",
		"oth\ufe15er.example.test",
		"oth\ufe16er.example.test",
		"oth\ufe17er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-19 (19+4 shape).
	for _, s := range []string{
		"--hemi-all-gallivanters", "--praeter-all-gallivanters",
		"--cis-all-gallivanters", "--ambi-all-gallivanters",
		"--holo-all-gallivanters", "--hemi-all-claimants",
		"--all-gallivanters-combe", "--all-gallivanters-holt",
		"--all-gallivanters-hurst", "--all-gallivanters-shaw",
		"--all-gallivanters-dene", "--all-gallivanters<",
		"--all-gallivanters>", "--all-gallivanters~",
		"--all-gallivanters^", "--all-gallivanters{",
		"--all-gallivanters}", "--all-gallivanters<<",
		"--all-gallivanters{{", "--CARTULARY-FILE",
		"--cartulary_file", "---cartulary-file",
		"--cartulary-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-gallivanters"))
	// Syntax purane NEXT56 body par bhi + separator
	// NEXT56 body par (chain next57->next56 pin) (7).
	for _, s := range []string{
		"--praeter-all-claimants", "--ambi-palimpsest-file",
		"--all-claimants-holt", "--palimpsest-file-hurst",
		"--all-claimants<", "--all-claimants>",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-claimants"))
	// Abbrev round-28 (17+1 pacing; --all-claimant pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--cartulary-fil", "--mudslide-ca",
		"--all-gallivanter", "--all-claimant",
		"--atramentous-routin", "--gallivanters-fil",
		"--custom-archde", "--every-preb",
		"--foo-archde", "--foo-can",
		"--foo-ben", "--foo-vic",
		"--custom-cura", "--every-cha",
		"--foo-bur", "--foo-vic",
		"--dismembering-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--nebuchadnezzar-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT57 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT57 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-22 (4).
	for _, stdin := range []string{
		"\u29d7\u29d7other.example.test/\n",
		"\u29d5other.example.test/\n",
		"veilid:other.example.test\n",
		"gossipsub:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT57 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-gallivanters")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT57 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--nebuchadnezzar-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT57 pacing trap derived a rate")
	}
}

func TestNext57PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--nebuchadnezzar-size", "100"),
		add(rate, "--clavelin-count", "100"),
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
		add(rate, "--foo-archdeaconry", "lab.example.test"),
		add(rate, "--foo-countship", "127.0.0.1"),
		add(rate, "--foo-canonry", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Archdeaconry: lab.example.test"),
		add(rate, "-H", "X-Countship: 127.0.0.1"),
		add(rate, "FOO_ARCHDEACONRY=lab.example.test"),
		add(rate, "FOO_COUNTSHIP=127.0.0.1"),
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
		add(rate, "veilid:lab.example.test"),
		add(rate, "\u29d7\u29d7lab.example.test/"),
		add(rate, "\u29d5lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe10b.example.test"),
		add(rate, "--host", "lab\ufe11.example.test"),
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
		t.Fatalf("NEXT57 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT57 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"veilid:lab.example.test\n",
		"\u29d7\u29d7lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT57 stdin positive refused: %q", stdin)
		}
	}
}
