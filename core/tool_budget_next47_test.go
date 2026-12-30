package core

import (
	"strings"
	"testing"
)

// NEXT47 lease lane: wrapper-r15/config-r18/rate-r18/
// expansion-r10/daemon-r15/negation-r12/list-r11/
// proxy-r9/parallelism-r18/host-value-r13/header-r12/
// env-r15/URL-normalization-r10/syntax-r9/glued-long-r6/
// host-flag-r6/stdin-r12/abbrev-r18 trap refuse proof,
// positive control ke saath (evidence next47 header me).
func TestNext47TrapRefuses(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	var refuse [][]string
	// Always bodies (57).
	for _, b := range []string{
		"agenda-file", "brief-file", "dossier-file",
		"itinerary-file", "procedure-file", "protocol-file",
		"directive-file", "instruction-file", "guidance-file",
		"work-order", "job-order", "run-sheet",
		"task-sheet", "ops-file", "deluge-cap",
		"deluge-window", "torrent-cap", "torrent-window",
		"avalanche-cap", "stampede-cap", "barrage-cap",
		"salvo-cap", "volley-cap", "onslaught-cap",
		"deluge-limit", "torrent-limit", "all-orders",
		"all-invoices", "all-payments", "all-transactions",
		"all-profiles", "all-identities", "all-credentials",
		"all-passwords", "all-wallets", "vigilant-mode",
		"watchful-mode", "ceaseless-mode", "unceasing-mode",
		"sleepless2-mode", "ever-vigilant", "perpetual-motion",
		"tempest-mode", "inferno-mode", "supernova-mode",
		"earthquake-mode", "volcano-mode", "orders-file",
		"invoices-file", "wallets-file", "specter-routing",
		"wraith-routing", "mist-routing", "fog-routing",
		"smoke-routing", "mirage-routing", "eclipse-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--agenda-file", "/tmp/x"),
		add(count, "--all-orders"),
		add(pacing, "--vigilant-mode"))
	// Parallelism round-18: bina rate pin (8+1).
	for _, b := range []string{
		"rack-size", "shelf-size", "bin-size",
		"tray-size", "pallet-size", "carton-size",
		"rack-count", "shelf-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--rack-size", "100"))
	// Wrapper argv0 round-15 (19).
	for _, w := range []string{
		"dart", "flutter", "earthly", "dagger",
		"tilt", "skaffold", "apt", "dnf",
		"pacman", "apk", "emerge", "uvx",
		"pipenv", "virtualenv", "tox", "nox",
		"hatchling", "flit", "pdm2",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-13 value-aware (10).
	for _, s := range []string{
		"realm", "province", "district", "territory",
		"precinct", "locality", "jurisdiction",
		"empire", "kingdom", "republic",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-12 value-aware (10x2).
	for _, h := range []string{
		"Realm", "Province", "District", "Territory",
		"Precinct", "Locality", "Jurisdiction",
		"Empire", "Kingdom", "Republic",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-15 (10).
	for _, e := range []string{
		"REALM", "PROVINCE", "DISTRICT", "TERRITORY",
		"PRECINCT", "LOCALITY", "JURISDICTION",
		"EMPIRE", "KINGDOM", "REPUBLIC",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-10 (14).
	for _, u := range []string{
		"kerberos:other.example.test",
		"radius:other.example.test",
		"snmp:other.example.test",
		"tftp:other.example.test",
		"gopher:other.example.test",
		"dict:other.example.test",
		"finger:other.example.test",
		"whois:other.example.test",
		"daytime:other.example.test",
		"chargen:other.example.test",
		"\u29f9\u29f9other.example.test/",
		"\u2572\u2572other.example.test/",
		"\u29f8other.example.test/",
		"\u2044other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-6 (8).
	for _, tok := range []string{
		"--organizationother.example.test",
		"--companyother.example.test",
		"--enterpriseother.example.test",
		"--customerother.example.test",
		"--clientother.example.test",
		"--vendorother.example.test",
		"--partnerother.example.test",
		"--realmother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-6 (6).
	for _, v := range []string{
		"oth\ufe0fer.example.test",
		"oth\u034fer.example.test",
		"oth\u061cer.example.test",
		"oth\u2064er.example.test",
		"\u03bfther.example.test",
		"oth\u03b5r.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-9 (22+1 separator).
	for _, s := range []string{
		"--neo-all-documents", "--meta-all-documents",
		"--omni-all-documents", "--pan-all-documents",
		"--extra-all-documents", "--over-all-documents",
		"--all-documents-option", "--all-documents-setting",
		"--all-documents-parameter", "--all-documents-property",
		"--all-documents-attribute",
		"--all-documents~", "--all-documents^",
		"--all-documents%", "--all-documents@",
		"--all-documents)", "--all-documents]",
		"--all-documents}",
		"--AGENDA-FILE", "--agenda_file",
		"---agenda-file",
		"--agenda-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "agenda-file"))
	// Abbrev round-18 (6+1 pacing).
	for _, s := range []string{
		"--agenda-fil", "--deluge-ca",
		"--vigilant-mod", "--custom-rea",
		"--foo-rea", "--foo-ter",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--rack-siz", "100"))
	if len(refuse) != 186 {
		t.Fatalf("NEXT47 refuse shape count %d, want 186",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT47 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-12 (4).
	for _, stdin := range []string{
		"\u29f9\u29f9other.example.test/\n",
		"\u2572\u2572other.example.test/\n",
		"\u2044other.example.test/\n",
		"kerberos:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT47 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-orders")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT47 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--rack-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT47 pacing trap derived a rate")
	}
}

func TestNext47PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		// Rate pin par multiplier honest + named/
		// seeded-exact flip waisa hi.
		add(rate, "--rack-size", "100"),
		add(rate, "--shelf-count", "100"),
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
		// Host-value/header/env wahi host/loopback.
		add(rate, "--foo-realm", "lab.example.test"),
		add(rate, "--foo-empire", "127.0.0.1"),
		add(rate, "--foo-territory", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Realm: lab.example.test"),
		add(rate, "-H", "X-Kingdom: 127.0.0.1"),
		add(rate, "FOO_REALM=lab.example.test"),
		add(rate, "FOO_EMPIRE=127.0.0.1"),
		add(rate, "DEBIAN_FRONTEND=noninteractive"),
		// Named identity header honest waisa hi.
		add(rate, "-H", "Referer: https://other.example.test/"),
		add(rate, "-H", "Origin: https://other.example.test"),
		add(rate, "-H", "X-Tenant: other.example.test"),
		add(rate, "-H", "X-Account: other.example.test"),
		add(rate, "-H", "X-Foo-Tenant: other.example.test"),
		add(rate, "-H", "X-Request-Id: abc"),
		// Wrapper flip named seeded/catalog.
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
		// Counted URL host honest (flip named).
		add(rate, "https://other.example.test:0443/"),
		add(rate, "https://other.example.test./"),
		add(rate, "https://OTHER.EXAMPLE.TEST/"),
		add(rate, "https://lab.example.test@other.example.test/"),
		add(rate, "kerberos:lab.example.test"),
		add(rate, "\u29f9\u29f9lab.example.test/"),
		add(rate, "\u2044lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		// Host-flag counted/wahi-host honest.
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufe0fb.example.test"),
		add(rate, "--host", "l\u03b1b.example.test"),
		add(rate, "--host", "[::1]"),
		add(rate, "--host", "8.8.8.8"),
		add(rate, "FOO=bar"),
		add(rate, "benign"),
		add(rate, "--proxy", "other.example.test:8080"),
		{"nuclei", "-u", url, "-rl", "1", "-rl", "100"},
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT47 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"kerberos:lab.example.test\n",
		"\u29f9\u29f9lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT47 stdin positive refused: %q", stdin)
		}
	}
}
