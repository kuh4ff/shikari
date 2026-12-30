package core

import (
	"strings"
	"testing"
)

// NEXT52 lease lane: wrapper-r20/config-r23/rate-r23/
// expansion-r15/daemon-r20/negation-r17/list-r16/
// proxy-r14/parallelism-r23/host-value-r18/header-r17/
// env-r20/URL-normalization-r15/syntax-r14/glued-long-r11/
// host-flag-r11/stdin-r17/abbrev-r23 trap refuse proof,
// positive control ke saath (evidence next52 header me).
func TestNext52TrapRefuses(t *testing.T) {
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
		"tome-file", "catalogue-file", "primer-file",
		"daybook-file", "cashbook-file", "passbook-file",
		"chequebook-file", "scan-tome", "hunt-tome",
		"audit-tome", "sweep-tome", "probe-tome",
		"scan-catalogue", "hunt-catalogue", "geyser-cap",
		"fountain-cap", "jetstream-cap", "hailstorm-cap",
		"snowstorm-cap", "thunderstorm-cap", "rainstorm-cap",
		"windstorm-cap", "geyser-limit", "fountain-limit",
		"jetstream-limit", "hailstorm-limit", "snowstorm-limit",
		"thunderstorm-limit", "rainstorm-limit", "all-villagers",
		"all-townsfolk", "all-countrymen", "all-compatriots",
		"all-bystanders", "all-onlookers", "all-spectators",
		"all-witnesses", "all-participants", "all-attendees",
		"all-populace", "all-citizenry", "never-somnolent",
		"always-energetic", "never-lethargic", "ever-brisk",
		"never-languid", "always-spry", "never-torpid",
		"ever-sluggish", "destroying-mode", "wrecking-mode",
		"ruining-mode", "shattering-mode", "crushing-mode",
		"smashing-mode", "tearing-mode", "ripping-mode",
		"burning-mode", "torching-mode", "villagers-file",
		"townsfolk-file", "countrymen-file", "compatriots-file",
		"bystanders-file", "onlookers-file", "spectators-file",
		"witnesses-file", "murky-routing", "hazy-routing",
		"misty-routing", "foggy-routing", "shady-routing",
		"gloomy-routing", "dusky-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--tome-file", "/tmp/x"),
		add(count, "--all-villagers"),
		add(pacing, "--never-somnolent"))
	// Parallelism round-23: bina rate pin (8+1).
	for _, b := range []string{
		"vessel-size", "cask-size", "vessel-count",
		"cask-count", "amphora-count", "canister-count",
		"flask-count", "carafe-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--vessel-size", "100"))
	// Wrapper argv0 round-20 (22).
	for _, w := range []string{
		"kubebuilder", "kpt", "jenkins",
		"drone", "concourse", "buildkite",
		"wercker", "codeship", "appveyor",
		"teamcity", "bamboo", "gocd",
		"spinnaker", "harness", "octopus",
		"buddy", "bitrise", "codemagic",
		"fastlane", "dive", "snyk",
		"sonarqube",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-18 value-aware (10).
	for _, s := range []string{
		"viscounty", "marquisate", "lordship",
		"seigneury", "margraviate", "landgraviate",
		"palatinate", "tetrarchy", "despotate",
		"exarchate",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-17 value-aware (10x2).
	for _, h := range []string{
		"Viscounty", "Marquisate", "Lordship",
		"Seigneury", "Margraviate", "Landgraviate",
		"Palatinate", "Tetrarchy", "Despotate",
		"Exarchate",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-20 (10).
	for _, e := range []string{
		"VISCOUNTY", "MARQUISATE", "LORDSHIP",
		"SEIGNEURY", "MARGRAVIATE", "LANDGRAVIATE",
		"PALATINATE", "TETRARCHY", "DESPOTATE",
		"EXARCHATE",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-15 (15).
	for _, u := range []string{
		"vless:other.example.test",
		"vmess:other.example.test",
		"anytls:other.example.test",
		"shadowtls:other.example.test",
		"naive:other.example.test",
		"mptcp:other.example.test",
		"juicity:other.example.test",
		"\u2e4a\u2e4aother.example.test/",
		"\ufe68\ufe68other.example.test/",
		"\u2e4aother.example.test/",
		"\ufe68other.example.test/",
		"\u29c4other.example.test/",
		"\u29c5other.example.test/",
		"\u233fother.example.test/",
		"\u2341other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-11 (8).
	for _, tok := range []string{
		"--viscountyother.example.test",
		"--marquisateother.example.test",
		"--lordshipother.example.test",
		"--seigneuryother.example.test",
		"--margraviateother.example.test",
		"--landgraviateother.example.test",
		"--palatinateother.example.test",
		"--tetrarchyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-11 (8).
	for _, v := range []string{
		"oth\u180ber.example.test",
		"oth\u180cer.example.test",
		"oth\u180der.example.test",
		"oth\ufe00er.example.test",
		"oth\ufe01er.example.test",
		"oth\ufe02er.example.test",
		"oth\u2c9fer.example.test",
		"oth\ua4f3er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-14 (19+4 shape).
	for _, s := range []string{
		"--quasi-all-villagers", "--retro-all-villagers",
		"--micro-all-villagers", "--mini-all-villagers",
		"--semi-all-villagers", "--quasi-all-citizens",
		"--all-villagers-verse", "--all-villagers-scape",
		"--all-villagers-ville", "--all-villagers-burg",
		"--all-villagers-shire", "--all-villagers*",
		"--all-villagers@", "--all-villagers#",
		"--all-villagers%", "--all-villagers&",
		"--all-villagers+", "--all-villagers**",
		"--all-villagers&&", "--TOME-FILE",
		"--tome_file", "---tome-file",
		"--tome-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-villagers"))
	// Syntax purane NEXT51 body par bhi + separator
	// NEXT51 body par (chain next52->next51 pin) (7).
	for _, s := range []string{
		"--quasi-all-citizens", "--semi-yearbook-file",
		"--all-citizens-verse", "--yearbook-file-scape",
		"--all-citizens*", "--all-citizens@",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-citizens"))
	// Abbrev round-23 (17+1 pacing; --all-citizen pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--tome-fil", "--geyser-ca",
		"--all-villager", "--all-citizen",
		"--murky-routin", "--villagers-fil",
		"--custom-vis", "--every-mar",
		"--foo-vis", "--foo-lor",
		"--foo-sei", "--foo-marg",
		"--custom-land", "--every-pal",
		"--foo-tet", "--foo-des",
		"--destroying-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--vessel-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT52 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT52 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-17 (4).
	for _, stdin := range []string{
		"\u2e4a\u2e4aother.example.test/\n",
		"\u29c4other.example.test/\n",
		"vless:other.example.test\n",
		"juicity:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT52 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-villagers")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT52 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--vessel-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT52 pacing trap derived a rate")
	}
}

func TestNext52PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--vessel-size", "100"),
		add(rate, "--carafe-count", "100"),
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
		add(rate, "--foo-viscounty", "lab.example.test"),
		add(rate, "--foo-exarchate", "127.0.0.1"),
		add(rate, "--foo-lordship", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Viscounty: lab.example.test"),
		add(rate, "-H", "X-Exarchate: 127.0.0.1"),
		add(rate, "FOO_VISCOUNTY=lab.example.test"),
		add(rate, "FOO_EXARCHATE=127.0.0.1"),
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
		add(rate, "vless:lab.example.test"),
		add(rate, "\u2e4a\u2e4alab.example.test/"),
		add(rate, "\u29c4lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u180bb.example.test"),
		add(rate, "--host", "lab\ufe00.example.test"),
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
		t.Fatalf("NEXT52 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT52 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"vless:lab.example.test\n",
		"\u2e4a\u2e4alab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT52 stdin positive refused: %q", stdin)
		}
	}
}
