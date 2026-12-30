package core

import (
	"strings"
	"testing"
)

// NEXT54 lease lane: wrapper-r22/config-r25/rate-r25/
// expansion-r17/daemon-r22/negation-r19/list-r18/
// proxy-r16/parallelism-r25/host-value-r20/header-r19/
// env-r22/URL-normalization-r17/syntax-r16/glued-long-r13/
// host-flag-r13/stdin-r19/abbrev-r25 trap refuse proof,
// positive control ke saath (evidence next54 header me).
func TestNext54TrapRefuses(t *testing.T) {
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
		"codicil-file", "addendum-file", "appendix-file",
		"errata-file", "corrigenda-file", "postscript-file",
		"footnote-file", "scan-codicil", "hunt-codicil",
		"audit-codicil", "sweep-codicil", "probe-codicil",
		"scan-addendum", "hunt-addendum", "haboob-cap",
		"sirocco-cap", "mistral-cap", "foehn-cap",
		"chinook-cap", "katabatic-cap", "anabatic-cap",
		"derecho-cap", "haboob-limit", "sirocco-limit",
		"mistral-limit", "foehn-limit", "chinook-limit",
		"katabatic-limit", "anabatic-limit", "all-strangers",
		"all-foreigners", "all-outsiders", "all-newcomers",
		"all-passersby", "all-stragglers", "all-stowaways",
		"all-castaways", "all-exiles", "all-emigrants",
		"all-immigrants", "all-fugitives", "never-blinking",
		"always-twitching", "ever-stirring", "never-dozing",
		"always-fluttering", "ever-quivering", "never-winking",
		"always-pulsing", "mangling-mode", "trampling-mode",
		"stomping-mode", "grinding-mode", "shredding-mode",
		"splitting-mode", "cracking-mode", "breaking-mode",
		"bursting-mode", "pulping-mode", "strangers-file",
		"foreigners-file", "outsiders-file", "newcomers-file",
		"passersby-file", "stragglers-file", "stowaways-file",
		"castaways-file", "tenebrous-routing", "caliginous-routing",
		"stygian-routing", "cimmerian-routing", "erebean-routing",
		"nocturnal-routing", "crepuscular-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--codicil-file", "/tmp/x"),
		add(count, "--all-strangers"),
		add(pacing, "--never-blinking"))
	// Parallelism round-25: bina rate pin (8+1).
	for _, b := range []string{
		"hogshead-size", "firkin-size", "hogshead-count",
		"firkin-count", "kilderkin-count", "anker-count",
		"goblet-count", "chalice-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--hogshead-size", "100"))
	// Wrapper argv0 round-22 (22).
	for _, w := range []string{
		"falco", "tetragon", "cilium",
		"istioctl", "rudder", "foreman",
		"katello", "awx", "rundeck",
		"cdktf", "driftctl", "cloudquery",
		"steampipe", "osquery", "velociraptor",
		"wazuh", "clamav", "rkhunter",
		"lynis", "aide", "tripwire",
		"samhain",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-20 value-aware (10).
	for _, s := range []string{
		"queendom", "oblast", "voivodeship",
		"hospodarate", "banovina", "zupanija",
		"megye", "powiat", "gmina",
		"raion",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-19 value-aware (10x2).
	for _, h := range []string{
		"Queendom", "Oblast", "Voivodeship",
		"Hospodarate", "Banovina", "Zupanija",
		"Megye", "Powiat", "Gmina",
		"Raion",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-22 (10).
	for _, e := range []string{
		"QUEENDOM", "OBLAST", "VOIVODESHIP",
		"HOSPODARATE", "BANOVINA", "ZUPANIJA",
		"MEGYE", "POWIAT", "GMINA",
		"RAION",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-17 (15).
	for _, u := range []string{
		"outline:other.example.test",
		"lantern:other.example.test",
		"psiphon:other.example.test",
		"gnunet:other.example.test",
		"lokinet:other.example.test",
		"cwtch:other.example.test",
		"briar:other.example.test",
		"\u29e9\u29e9other.example.test/",
		"\u29e8\u29e8other.example.test/",
		"\u29e9other.example.test/",
		"\u29e8other.example.test/",
		"\u29e7other.example.test/",
		"\u29e6other.example.test/",
		"\u29e5other.example.test/",
		"\u29e4other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-13 (8).
	for _, tok := range []string{
		"--queendomother.example.test",
		"--oblastother.example.test",
		"--voivodeshipother.example.test",
		"--hospodarateother.example.test",
		"--banovinaother.example.test",
		"--zupanijaother.example.test",
		"--megyeother.example.test",
		"--powiatother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-13 (8).
	for _, v := range []string{
		"oth\ufff0er.example.test",
		"oth\ufff1er.example.test",
		"oth\ufff2er.example.test",
		"oth\ufff3er.example.test",
		"oth\ufff4er.example.test",
		"oth\ufff5er.example.test",
		"oth\u0578er.example.test",
		"oth\ua64ber.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-16 (19+4 shape).
	for _, s := range []string{
		"--archi-all-strangers", "--endo-all-strangers",
		"--exo-all-strangers", "--amphi-all-strangers",
		"--dys-all-strangers", "--archi-all-pilgrims",
		"--all-strangers-haven", "--all-strangers-mill",
		"--all-strangers-stead", "--all-strangers-holm",
		"--all-strangers-ness", "--all-strangers<",
		"--all-strangers>", "--all-strangers!",
		"--all-strangers?", "--all-strangers~",
		"--all-strangers^", "--all-strangers<<",
		"--all-strangers^^", "--CODICIL-FILE",
		"--codicil_file", "---codicil-file",
		"--codicil-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-strangers"))
	// Syntax purane NEXT53 body par bhi + separator
	// NEXT53 body par (chain next54->next53 pin) (7).
	for _, s := range []string{
		"--endo-all-pilgrims", "--dys-circular-file",
		"--all-pilgrims-haven", "--circular-file-mill",
		"--all-pilgrims<", "--all-pilgrims>",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-pilgrims"))
	// Abbrev round-25 (17+1 pacing; --all-pilgrim pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--codicil-fil", "--haboob-ca",
		"--all-stranger", "--all-pilgrim",
		"--tenebrous-routin", "--strangers-fil",
		"--custom-que", "--every-obl",
		"--foo-que", "--foo-hos",
		"--foo-voi", "--foo-rai",
		"--custom-zup", "--every-meg",
		"--foo-pow", "--foo-rai",
		"--mangling-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--hogshead-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT54 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT54 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-19 (4).
	for _, stdin := range []string{
		"\u29e9\u29e9other.example.test/\n",
		"\u29e7other.example.test/\n",
		"outline:other.example.test\n",
		"briar:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT54 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-strangers")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT54 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--hogshead-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT54 pacing trap derived a rate")
	}
}

func TestNext54PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--hogshead-size", "100"),
		add(rate, "--chalice-count", "100"),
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
		add(rate, "--foo-queendom", "lab.example.test"),
		add(rate, "--foo-raion", "127.0.0.1"),
		add(rate, "--foo-voivodeship", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Queendom: lab.example.test"),
		add(rate, "-H", "X-Raion: 127.0.0.1"),
		add(rate, "FOO_QUEENDOM=lab.example.test"),
		add(rate, "FOO_RAION=127.0.0.1"),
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
		add(rate, "outline:lab.example.test"),
		add(rate, "\u29e9\u29e9lab.example.test/"),
		add(rate, "\u29e7lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufff0b.example.test"),
		add(rate, "--host", "lab\ufff1.example.test"),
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
		t.Fatalf("NEXT54 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT54 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"outline:lab.example.test\n",
		"\u29e9\u29e9lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT54 stdin positive refused: %q", stdin)
		}
	}
}
