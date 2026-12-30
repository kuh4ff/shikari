package core

import (
	"strings"
	"testing"
)

// NEXT51 lease lane: wrapper-r19/config-r22/rate-r22/
// expansion-r14/daemon-r19/negation-r16/list-r15/
// proxy-r13/parallelism-r22/host-value-r17/header-r16/
// env-r19/URL-normalization-r14/syntax-r13/glued-long-r10/
// host-flag-r10/stdin-r16/abbrev-r22 trap refuse proof,
// positive control ke saath (evidence next51 header me).
func TestNext51TrapRefuses(t *testing.T) {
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
		"yearbook-file", "gazetteer-file", "rollcall-file",
		"treasury-file", "storehouse-file", "depot-file",
		"warehouse-file", "scan-yearbook", "hunt-yearbook",
		"audit-yearbook", "sweep-yearbook", "probe-yearbook",
		"scan-gazetteer", "hunt-gazetteer", "waterfall-cap",
		"rapids-cap", "streamflow-cap", "outflow-cap",
		"inflow-cap", "landslide-cap", "eruption-cap",
		"wildfire-cap", "waterfall-limit", "rapids-limit",
		"streamflow-limit", "outflow-limit", "inflow-limit",
		"landslide-limit", "eruption-limit", "all-citizens",
		"all-residents", "all-inhabitants", "all-natives",
		"all-commuters", "all-travelers", "all-tourists",
		"all-migrants", "all-refugees", "all-settlers",
		"all-dwellers", "all-occupants", "never-sleepy",
		"always-roused", "never-drowsy", "ever-roused",
		"never-slumbering", "always-nodding", "never-yawning",
		"ever-dozing", "pillaging-mode", "plundering-mode",
		"ransacking-mode", "marauding-mode", "ravaging-mode",
		"devastating-mode", "annihilating-mode",
		"obliterating-mode", "exterminating-mode",
		"demolishing-mode", "citizens-file", "residents-file",
		"inhabitants-file", "natives-file", "commuters-file",
		"travelers-file", "tourists-file", "migrants-file",
		"secretive-routing", "furtive-routing",
		"surreptitious-routing", "clandestine-routing",
		"underground-routing", "nameless-routing",
		"faceless-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--yearbook-file", "/tmp/x"),
		add(count, "--all-citizens"),
		add(pacing, "--never-sleepy"))
	// Parallelism round-22: bina rate pin (8+1).
	for _, b := range []string{
		"trough-size", "cistern-size", "trough-count",
		"cistern-count", "reservoir-count", "basin-count",
		"pond-count", "lagoon-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--trough-size", "100"))
	// Wrapper argv0 round-19 (22).
	for _, w := range []string{
		"porter", "helmfile", "gomplate", "jsonnet",
		"dhall", "nickel", "bicep", "serverless",
		"cue", "sam", "gcloud", "crane",
		"oras", "cosign", "checkov", "tfsec",
		"terrascan", "infracost", "spacelift", "atlantis",
		"teller", "doppler",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-17 value-aware (10).
	for _, s := range []string{
		"dynasty", "regime", "theocracy", "oligarchy",
		"aristocracy", "plutocracy", "autocracy", "democracy",
		"bureaucracy", "meritocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-16 value-aware (10x2).
	for _, h := range []string{
		"Dynasty", "Regime", "Theocracy", "Oligarchy",
		"Aristocracy", "Plutocracy", "Autocracy", "Democracy",
		"Bureaucracy", "Meritocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-19 (10).
	for _, e := range []string{
		"DYNASTY", "REGIME", "THEOCRACY", "OLIGARCHY",
		"ARISTOCRACY", "PLUTOCRACY", "AUTOCRACY", "DEMOCRACY",
		"BUREAUCRACY", "MERITOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-14 (15).
	for _, u := range []string{
		"stomp:other.example.test",
		"sips:other.example.test",
		"rtmp:other.example.test",
		"webrtc:other.example.test",
		"quic:other.example.test",
		"webtransport:other.example.test",
		"masque:other.example.test",
		"\u29fc\u29fcother.example.test/",
		"\u29fd\u29fdother.example.test/",
		"\u29fcother.example.test/",
		"\u29fdother.example.test/",
		"\u29feother.example.test/",
		"\u29ffother.example.test/",
		"\u2af0other.example.test/",
		"\u2af1other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-10 (8).
	for _, tok := range []string{
		"--dynastyother.example.test",
		"--regimeother.example.test",
		"--theocracyother.example.test",
		"--oligarchyother.example.test",
		"--aristocracyother.example.test",
		"--plutocracyother.example.test",
		"--autocracyother.example.test",
		"--democracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-10 (8).
	for _, v := range []string{
		"oth\u2066er.example.test",
		"oth\u2067er.example.test",
		"oth\u2068er.example.test",
		"oth\u2069er.example.test",
		"oth\ufffber.example.test",
		"oth\ufffcer.example.test",
		"oth\u04e9er.example.test",
		"oth\u24deer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-13 (19+4 shape).
	for _, s := range []string{
		"--intra-all-citizens", "--inter-all-citizens",
		"--trans-all-citizens", "--supra-all-citizens",
		"--infra-all-citizens", "--intra-all-audiences",
		"--all-citizens-lot", "--all-citizens-quarter",
		"--all-citizens-sphere", "--all-citizens-circle",
		"--all-citizens-ring", "--all-citizens,",
		"--all-citizens;", "--all-citizens!",
		"--all-citizens?", "--all-citizens~",
		"--all-citizens^", "--all-citizens,,",
		"--all-citizens;;", "--YEARBOOK-FILE",
		"--yearbook_file", "---yearbook-file",
		"--yearbook-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-citizens"))
	// Syntax purane NEXT50 body par bhi + separator
	// NEXT50 body par (chain next51->next50 pin) (7).
	for _, s := range []string{
		"--intra-all-audiences", "--infra-yearbook-file",
		"--all-audiences-lot", "--codex-file-sphere",
		"--all-audiences,", "--all-audiences;",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-audiences"))
	// Abbrev round-22 (17+1 pacing; --never-sleep pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--yearbook-fil", "--waterfall-ca",
		"--all-citizen", "--never-sleep",
		"--secretive-routin", "--citizens-fil",
		"--custom-dyn", "--every-reg",
		"--foo-dyn", "--foo-the",
		"--foo-oli", "--foo-ari",
		"--custom-plu", "--every-aut",
		"--foo-dem", "--foo-bur",
		"--pillaging-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--trough-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT51 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT51 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-16 (4).
	for _, stdin := range []string{
		"\u29fc\u29fcother.example.test/\n",
		"\u29feother.example.test/\n",
		"stomp:other.example.test\n",
		"quic:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT51 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-citizens")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT51 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--trough-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT51 pacing trap derived a rate")
	}
}

func TestNext51PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--trough-size", "100"),
		add(rate, "--lagoon-count", "100"),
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
		add(rate, "--foo-dynasty", "lab.example.test"),
		add(rate, "--foo-meritocracy", "127.0.0.1"),
		add(rate, "--foo-theocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Dynasty: lab.example.test"),
		add(rate, "-H", "X-Meritocracy: 127.0.0.1"),
		add(rate, "FOO_DYNASTY=lab.example.test"),
		add(rate, "FOO_MERITOCRACY=127.0.0.1"),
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
		add(rate, "stomp:lab.example.test"),
		add(rate, "\u29fc\u29fclab.example.test/"),
		add(rate, "\u29felab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u2066b.example.test"),
		add(rate, "--host", "lab\u2067.example.test"),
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
		t.Fatalf("NEXT51 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT51 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"stomp:lab.example.test\n",
		"\u29fc\u29fclab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT51 stdin positive refused: %q", stdin)
		}
	}
}
