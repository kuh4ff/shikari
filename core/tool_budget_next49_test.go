package core

import (
	"strings"
	"testing"
)

// NEXT49 lease lane: wrapper-r17/config-r20/rate-r20/
// expansion-r12/daemon-r17/negation-r14/list-r13/
// proxy-r11/parallelism-r20/host-value-r15/header-r14/
// env-r17/URL-normalization-r12/syntax-r11/glued-long-r8/
// host-flag-r8/stdin-r14/abbrev-r20 trap refuse proof,
// positive control ke saath (evidence next49 header me).
func TestNext49TrapRefuses(t *testing.T) {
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
		"almanac-file", "atlas-file", "register-file",
		"folio-file", "calendar-file", "journal-file",
		"diary-file", "chronicle-file", "annals-file",
		"scan-blueprint", "hunt-blueprint",
		"audit-blueprint", "sweep-blueprint",
		"probe-blueprint", "cascade-cap",
		"downpour-cap", "cloudburst-cap", "typhoon-cap",
		"hurricane-cap", "tornado-cap", "whirlwind-cap",
		"maelstrom-cap", "vortex-cap", "cascade-limit",
		"downpour-limit", "cloudburst-limit",
		"typhoon-limit", "hurricane-limit",
		"tornado-limit", "all-subscribers",
		"all-members", "all-employees", "all-staff",
		"all-departments", "all-divisions",
		"all-branches", "all-units", "all-segments",
		"all-territories", "all-faculties",
		"all-campuses", "always-vigilant",
		"never-dormant", "ever-alert", "always-alert",
		"never-sleeping", "ever-watchful",
		"always-watchful", "never-resting",
		"upheaval-mode", "commotion-mode",
		"disorder-mode", "unrest-mode",
		"insurrection-mode", "sedition-mode",
		"revolt-mode", "uprising-mode", "strife-mode",
		"discord-mode", "members-file",
		"departments-file", "employees-file",
		"subscribers-file", "staff-file",
		"divisions-file", "branches-file", "units-file",
		"invisible-routing", "discreet-routing",
		"undercover-routing", "incognito-routing",
		"anonymous-routing", "untraceable-routing",
		"unmarked-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--almanac-file", "/tmp/x"),
		add(count, "--all-subscribers"),
		add(pacing, "--always-vigilant"))
	// Parallelism round-20: bina rate pin (8+1).
	for _, b := range []string{
		"sack-size", "bag-size", "sack-count",
		"bag-count", "bin-count", "tub-count",
		"drum-count", "barrel-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--sack-size", "100"))
	// Wrapper argv0 round-17 (22).
	for _, w := range []string{
		"nodenv", "goenv", "moon", "garden",
		"devspace", "telepresence", "mirrord",
		"okteto", "werf", "ko", "microk8s",
		"k0s", "talos", "saltstack", "bcfg2",
		"mina", "deployer", "rocketeer", "envoy",
		"linkerd", "istio", "boundary",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-15 value-aware (10).
	for _, s := range []string{
		"principality", "duchy", "barony", "earldom",
		"fiefdom", "dominion", "protectorate",
		"colony", "settlement", "enclave",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-14 value-aware (10x2).
	for _, h := range []string{
		"Principality", "Duchy", "Barony", "Earldom",
		"Fiefdom", "Dominion", "Protectorate",
		"Colony", "Settlement", "Enclave",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-17 (10; _PROTECTORATE pehle se band tha,
	// probe named, pin yahan bhi).
	for _, e := range []string{
		"PRINCIPALITY", "DUCHY", "BARONY", "EARLDOM",
		"FIEFDOM", "DOMINION", "PROTECTORATE",
		"COLONY", "SETTLEMENT", "ENCLAVE",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-12 (15).
	for _, u := range []string{
		"git+ssh:other.example.test",
		"svn+ssh:other.example.test",
		"h2c:other.example.test",
		"web+demo:other.example.test",
		"diameter:other.example.test",
		"sctp:other.example.test",
		"dccp:other.example.test",
		"\u29fa\u29faother.example.test/",
		"\u29f4\u29f4other.example.test/",
		"\u29f5other.example.test/",
		"\u2215other.example.test/",
		"\u29faother.example.test/",
		"\u29f4other.example.test/",
		"\uff3cother.example.test/",
		"\uff0fother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-8 (8).
	for _, tok := range []string{
		"--principalityother.example.test",
		"--duchyother.example.test",
		"--baronyother.example.test",
		"--earldomother.example.test",
		"--fiefdomother.example.test",
		"--dominionother.example.test",
		"--protectorateother.example.test",
		"--colonyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-8 (8).
	for _, v := range []string{
		"oth\u2061er.example.test",
		"oth\u2062er.example.test",
		"oth\u206aer.example.test",
		"oth\ufff9er.example.test",
		"oth\u115fer.example.test",
		"oth\uffa0er.example.test",
		"oth\u00baer.example.test",
		"oth\u1d0fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-11 (22+1 separator).
	for _, s := range []string{
		"--re-all-subscribers", "--pro-all-subscribers",
		"--contra-all-subscribers",
		"--counter-all-subscribers",
		"--pseudo-all-subscribers",
		"--all-subscribers-detail",
		"--all-subscribers-record",
		"--all-subscribers-object",
		"--all-subscribers-element",
		"--all-subscribers-component",
		"--all-subscribers$", "--all-subscribers&",
		"--all-subscribers(", "--all-subscribers[",
		"--all-subscribers{", "--all-subscribers'",
		"--all-subscribers\"", "--all-subscribers`",
		"--ALMANAC-FILE", "--almanac_file",
		"---almanac-file",
		"--almanac-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-subscribers"))
	// Syntax purane NEXT48 body par bhi + separator
	// NEXT48 body par (chain next49->next48 pin) (7).
	for _, s := range []string{
		"--re-all-groups", "--pseudo-handbook-file",
		"--all-groups-detail", "--handbook-file-record",
		"--all-groups$", "--all-groups&",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-groups"))
	// Abbrev round-20 (17+1 pacing; --foo-bar/--foo-dom
	// trap band, seeded --disable-progress-bar/--skip-dom
	// exact exempt positive me hai).
	for _, s := range []string{
		"--almanac-fil", "--cascade-ca",
		"--all-subscriber", "--always-vigilan",
		"--invisible-routin", "--members-fil",
		"--custom-prin", "--every-duc",
		"--foo-duc", "--foo-col", "--foo-set",
		"--foo-enc", "--custom-bar", "--every-ear",
		"--foo-bar", "--foo-dom",
		"--upheaval-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--sack-siz", "100"))
	if len(refuse) != 227 {
		t.Fatalf("NEXT49 refuse shape count %d, want 227",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT49 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-14 (4).
	for _, stdin := range []string{
		"\u29fa\u29faother.example.test/\n",
		"\u29f5other.example.test/\n",
		"git+ssh:other.example.test\n",
		"diameter:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT49 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-subscribers")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT49 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--sack-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT49 pacing trap derived a rate")
	}
}

func TestNext49PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--sack-size", "100"),
		add(rate, "--bin-count", "100"),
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
		add(rate, "--foo-duchy", "lab.example.test"),
		add(rate, "--foo-enclave", "127.0.0.1"),
		add(rate, "--foo-colony", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Duchy: lab.example.test"),
		add(rate, "-H", "X-Enclave: 127.0.0.1"),
		add(rate, "FOO_DUCHY=lab.example.test"),
		add(rate, "FOO_ENCLAVE=127.0.0.1"),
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
		add(rate, "git+ssh:lab.example.test"),
		add(rate, "\u29fa\u29falab.example.test/"),
		add(rate, "\u29f5lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u2061b.example.test"),
		add(rate, "--host", "lab\u2062.example.test"),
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
		t.Fatalf("NEXT49 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT49 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"git+ssh:lab.example.test\n",
		"\u29fa\u29falab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT49 stdin positive refused: %q", stdin)
		}
	}
}
