package core

import (
	"strings"
	"testing"
)

// NEXT60 lease lane: wrapper-r28/config-r31/rate-r31/
// expansion-r23/daemon-r28/negation-r25/list-r24/
// proxy-r22/parallelism-r31/host-value-r26/header-r25/
// env-r28/URL-normalization-r23/syntax-r22/glued-long-r19/
// host-flag-r19/stdin-r25/abbrev-r31 trap refuse proof,
// positive control ke saath (evidence next60 header me).
func TestNext60TrapRefuses(t *testing.T) {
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
		"rubric-file", "incipit-file", "facsimile-file",
		"transcript-file", "songbook-file", "hymnbook-file",
		"memoir-file", "scan-rubric", "hunt-rubric",
		"audit-rubric", "sweep-rubric", "probe-rubric",
		"scan-incipit", "hunt-incipit", "khamsin-cap",
		"simoon-cap", "harmattan-cap", "levante-cap",
		"gregale-cap", "bise-cap", "meltemi-cap",
		"etesian-cap", "altocumulus-limit", "altostratus-limit",
		"cirrocumulus-limit", "cirrostratus-limit", "nimbostratus-limit",
		"stratocumulus-limit", "pileus-limit", "all-jongleurs",
		"all-gleemen", "all-skalds", "all-druids",
		"all-shamans", "all-fakirs", "all-dervishes",
		"all-penitents", "all-flagellants", "all-cenobites",
		"all-eremites", "all-stylites", "ever-heating",
		"never-drying", "always-soaking", "never-hardening",
		"ever-softening", "never-thickening", "always-thinning",
		"never-warming", "desiccating-mode", "mummifying-mode",
		"petrifying-mode", "ossifying-mode", "calcifying-mode",
		"vitrifying-mode", "carbonizing-mode", "immolating-mode",
		"beheading-mode", "bulldozing-mode", "jongleurs-file",
		"gleemen-file", "skalds-file", "druids-file",
		"shamans-file", "fakirs-file", "dervishes-file",
		"penitents-file", "piceous-routing", "nigrescent-routing",
		"swarthy-routing", "swart-routing", "ebon-routing",
		"inky-routing", "noisome-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--rubric-file", "/tmp/x"),
		add(count, "--all-jongleurs"),
		add(pacing, "--ever-heating"))
	// Parallelism round-31: bina rate pin (8+1).
	for _, b := range []string{
		"pithos-size", "krater-size", "pithos-count",
		"krater-count", "kylix-count", "lekythos-count",
		"aryballos-count", "hydria-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--pithos-size", "100"))
	// Wrapper argv0 round-28 (22).
	for _, w := range []string{
		"fauna", "convex", "sonic",
		"neon", "libsql", "rqlite",
		"dqlite", "badger", "snowflake",
		"bigquery", "redshift", "athena",
		"spark", "hadoop", "nanomsg",
		"traefik", "caddy", "tomcat",
		"jetty", "wildfly", "glassfish",
		"weblogic",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-26 value-aware (10).
	for _, s := range []string{
		"diarchy", "stratocracy", "gerontocracy",
		"technocracy", "monocracy", "isocracy",
		"nomocracy", "ochlocracy", "mobocracy",
		"kakistocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-25 value-aware (10x2).
	for _, h := range []string{
		"Diarchy", "Stratocracy", "Gerontocracy",
		"Technocracy", "Monocracy", "Isocracy",
		"Nomocracy", "Ochlocracy", "Mobocracy",
		"Kakistocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-28 (10).
	for _, e := range []string{
		"DIARCHY", "STRATOCRACY", "GERONTOCRACY",
		"TECHNOCRACY", "MONOCRACY", "ISOCRACY",
		"NOMOCRACY", "OCHLOCRACY", "MOBOCRACY",
		"KAKISTOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-23 (15).
	for _, u := range []string{
		"srt:other.example.test", "cjdns:other.example.test", "ed2k:other.example.test",
		"gnutella:other.example.test", "soulseek:other.example.test", "napster:other.example.test",
		"limewire:other.example.test", "\u27d0\u27d0other.example.test/", "\u27d1\u27d1other.example.test/",
		"\u27d0other.example.test/", "\u27d1other.example.test/", "\u27d2other.example.test/",
		"\u27d3other.example.test/", "\u27d4other.example.test/", "\u27d5other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-19 (8).
	for _, tok := range []string{
		"--diarchyother.example.test", "--stratocracyother.example.test", "--gerontocracyother.example.test",
		"--technocracyother.example.test", "--monocracyother.example.test", "--isocracyother.example.test",
		"--nomocracyother.example.test", "--ochlocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-19 (8).
	for _, v := range []string{
		"oth\u20d0er.example.test", "oth\u20d1er.example.test", "oth\u20d2er.example.test",
		"oth\u20d3er.example.test", "oth\u20d4er.example.test", "oth\u20d5er.example.test",
		"oth\u20d6er.example.test", "oth\u20d7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-22 (19+4 shape).
	for _, s := range []string{
		"--yotta-all-jongleurs", "--ronna-all-jongleurs", "--quetta-all-jongleurs",
		"--atto-all-jongleurs", "--zepto-all-jongleurs", "--yotta-all-cutpurses",
		"--all-jongleurs-minster", "--all-jongleurs-cester", "--all-jongleurs-bourne",
		"--all-jongleurs-leigh", "--all-jongleurs-kirk", "--all-jongleurs?",
		"--all-jongleurs#", "--all-jongleurs@", "--all-jongleurs%",
		"--all-jongleurs~", "--all-jongleurs^", "--all-jongleurs??",
		"--all-jongleurs##", "--RUBRIC-FILE", "--rubric_file",
		"---rubric-file", "--rubric-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-jongleurs"))
	// Syntax purane NEXT59 body par bhi + separator
	// NEXT59 body par (chain next60->next59 pin) (7).
	for _, s := range []string{
		"--ronna-all-cutpurses", "--quetta-colophon-file", "--all-cutpurses-minster",
		"--colophon-file-cester", "--all-cutpurses?", "--all-cutpurses#",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cutpurses"))
	// Abbrev round-31 (17+1 pacing; --all-cutpurse pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--rubric-fil", "--khamsin-ca", "--all-jongleur",
		"--all-cutpurse", "--piceous-routin", "--jongleurs-fil",
		"--custom-diarch", "--every-technoc", "--foo-diarch",
		"--foo-stratoc", "--foo-gerontoc", "--foo-monocra",
		"--custom-isocra", "--every-nomocra", "--foo-ochlocra",
		"--foo-kakistoc", "--desiccating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--pithos-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT60 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT60 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-25 (4).
	for _, stdin := range []string{
		"\u27d0\u27d0other.example.test/\n",
		"\u27d2other.example.test/\n",
		"srt:other.example.test\n",
		"limewire:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT60 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-jongleurs")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT60 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--pithos-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT60 pacing trap derived a rate")
	}
}

func TestNext60PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--pithos-size", "100"),
		add(rate, "--hydria-count", "100"),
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
		add(rate, "--foo-diarchy", "lab.example.test"),
		add(rate, "--foo-kakistocracy", "127.0.0.1"),
		add(rate, "--foo-ochlocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Diarchy: lab.example.test"),
		add(rate, "-H", "X-Kakistocracy: 127.0.0.1"),
		add(rate, "FOO_DIARCHY=lab.example.test"),
		add(rate, "FOO_KAKISTOCRACY=127.0.0.1"),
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
		add(rate, "srt:lab.example.test"),
		add(rate, "\u27d0\u27d0lab.example.test/"),
		add(rate, "\u27d2lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u20d0b.example.test"),
		add(rate, "--host", "lab\u20d1.example.test"),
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
		t.Fatalf("NEXT60 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT60 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"srt:lab.example.test\n",
		"\u27d0\u27d0lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT60 stdin positive refused: %q", stdin)
		}
	}
}
