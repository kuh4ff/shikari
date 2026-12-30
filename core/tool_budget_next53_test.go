package core

import (
	"strings"
	"testing"
)

// NEXT53 lease lane: wrapper-r21/config-r24/rate-r24/
// expansion-r16/daemon-r21/negation-r18/list-r17/
// proxy-r15/parallelism-r24/host-value-r19/header-r18/
// env-r21/URL-normalization-r16/syntax-r15/glued-long-r12/
// host-flag-r12/stdin-r18/abbrev-r24 trap refuse proof,
// positive control ke saath (evidence next53 header me).
func TestNext53TrapRefuses(t *testing.T) {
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
		"circular-file", "memorandum-file", "anthology-file",
		"miscellany-file", "sketchbook-file", "blotter-file",
		"commonplace-file", "scan-circular", "hunt-circular",
		"audit-circular", "sweep-circular", "probe-circular",
		"scan-memorandum", "hunt-memorandum", "sandstorm-cap",
		"duststorm-cap", "firestorm-cap", "comber-cap",
		"seiche-cap", "brainstorm-cap", "shower-cap",
		"thunderclap-cap", "sandstorm-limit", "duststorm-limit",
		"firestorm-limit", "comber-limit", "seiche-limit",
		"brainstorm-limit", "shower-limit", "all-pilgrims",
		"all-lodgers", "all-boarders", "all-roomers",
		"all-sojourners", "all-wayfarers", "all-nomads",
		"all-wanderers", "all-roamers", "all-drifters",
		"all-vagabonds", "all-tramps", "never-napping",
		"always-lively", "never-snoozing", "ever-fidgety",
		"never-dreaming", "always-jittery", "never-restful",
		"ever-twitchy", "eradicating-mode", "pulverizing-mode",
		"razing-mode", "flattening-mode", "leveling-mode",
		"uprooting-mode", "extirpating-mode", "effacing-mode",
		"expunging-mode", "squashing-mode", "pilgrims-file",
		"lodgers-file", "boarders-file", "roomers-file",
		"sojourners-file", "wayfarers-file", "nomads-file",
		"wanderers-file", "dim-routing", "clouded-routing",
		"smoky-routing", "sooty-routing", "opaque-routing",
		"translucent-routing", "dimmer-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--circular-file", "/tmp/x"),
		add(count, "--all-pilgrims"),
		add(pacing, "--never-napping"))
	// Parallelism round-24: bina rate pin (8+1).
	for _, b := range []string{
		"keg-size", "jug-size", "keg-count",
		"jug-count", "crock-count", "pitcher-count",
		"decanter-count", "flagon-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--keg-size", "100"))
	// Wrapper argv0 round-21 (22).
	for _, w := range []string{
		"semgrep", "codeql", "kics",
		"hadolint", "shellcheck", "yamllint",
		"tflint", "kubeval", "kubeconform",
		"conftest", "waggle", "kubespray",
		"kops", "eksctl", "gkeadm",
		"azd", "moonrepo", "turborepo",
		"lerna", "changesets", "semantic-release",
		"goreleaser",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-19 value-aware (10).
	for _, s := range []string{
		"governate", "satrapy", "eparchy",
		"viceroyalty", "residency", "intendancy",
		"commissariat", "superintendency", "starosty",
		"banate",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-18 value-aware (10x2).
	for _, h := range []string{
		"Governate", "Satrapy", "Eparchy",
		"Viceroyalty", "Residency", "Intendancy",
		"Commissariat", "Superintendency", "Starosty",
		"Banate",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-21 (10).
	for _, e := range []string{
		"GOVERNATE", "SATRAPY", "EPARCHY",
		"VICEROYALTY", "RESIDENCY", "INTENDANCY",
		"COMMISSARIAT", "SUPERINTENDENCY", "STAROSTY",
		"BANATE",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-16 (15).
	for _, u := range []string{
		"ikev2:other.example.test",
		"softether:other.example.test",
		"ocserv:other.example.test",
		"strongswan:other.example.test",
		"libreswan:other.example.test",
		"openswan:other.example.test",
		"nebula:other.example.test",
		"\u29ef\u29efother.example.test/",
		"\u29ee\u29eeother.example.test/",
		"\u29efother.example.test/",
		"\u29eeother.example.test/",
		"\u29edother.example.test/",
		"\u29ecother.example.test/",
		"\u29ebother.example.test/",
		"\u29eaother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-12 (8).
	for _, tok := range []string{
		"--governateother.example.test",
		"--satrapyother.example.test",
		"--eparchyother.example.test",
		"--viceroyaltyother.example.test",
		"--residencyother.example.test",
		"--intendancyother.example.test",
		"--commissariatother.example.test",
		"--superintendencyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-12 (8).
	for _, v := range []string{
		"oth\u1160er.example.test",
		"oth\u3164er.example.test",
		"oth\ufffaer.example.test",
		"oth\u202aer.example.test",
		"oth\u202ber.example.test",
		"oth\u202cer.example.test",
		"oth\u2092er.example.test",
		"oth\u25cber.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-15 (19+4 shape).
	for _, s := range []string{
		"--paleo-all-pilgrims", "--meso-all-pilgrims",
		"--xeno-all-pilgrims", "--hetero-all-pilgrims",
		"--homo-all-pilgrims", "--paleo-all-villagers",
		"--all-pilgrims-wick", "--all-pilgrims-thorpe",
		"--all-pilgrims-ton", "--all-pilgrims-ford",
		"--all-pilgrims-mouth", "--all-pilgrims(",
		"--all-pilgrims)", "--all-pilgrims[",
		"--all-pilgrims]", "--all-pilgrims{",
		"--all-pilgrims}", "--all-pilgrims))",
		"--all-pilgrims}}", "--CIRCULAR-FILE",
		"--circular_file", "---circular-file",
		"--circular-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-pilgrims"))
	// Syntax purane NEXT52 body par bhi + separator
	// NEXT52 body par (chain next53->next52 pin) (7).
	for _, s := range []string{
		"--paleo-all-villagers", "--homo-tome-file",
		"--all-villagers-wick", "--tome-file-thorpe",
		"--all-villagers(", "--all-villagers)",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-villagers"))
	// Abbrev round-24 (17+1 pacing; --all-villager pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--circular-fil", "--sandstorm-ca",
		"--all-pilgrim", "--all-villager",
		"--dim-routin", "--pilgrims-fil",
		"--custom-gov", "--every-sat",
		"--foo-gov", "--foo-vic",
		"--foo-epa", "--foo-res",
		"--custom-int", "--every-com",
		"--foo-sup", "--foo-ban",
		"--eradicating-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--keg-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT53 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT53 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-18 (4).
	for _, stdin := range []string{
		"\u29ef\u29efother.example.test/\n",
		"\u29edother.example.test/\n",
		"ikev2:other.example.test\n",
		"nebula:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT53 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-pilgrims")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT53 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--keg-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT53 pacing trap derived a rate")
	}
}

func TestNext53PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--keg-size", "100"),
		add(rate, "--flagon-count", "100"),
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
		add(rate, "--foo-governate", "lab.example.test"),
		add(rate, "--foo-banate", "127.0.0.1"),
		add(rate, "--foo-eparchy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Governate: lab.example.test"),
		add(rate, "-H", "X-Banate: 127.0.0.1"),
		add(rate, "FOO_GOVERNATE=lab.example.test"),
		add(rate, "FOO_BANATE=127.0.0.1"),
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
		add(rate, "ikev2:lab.example.test"),
		add(rate, "\u29ef\u29eflab.example.test/"),
		add(rate, "\u29edlab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1160b.example.test"),
		add(rate, "--host", "lab\u3164.example.test"),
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
		t.Fatalf("NEXT53 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT53 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ikev2:lab.example.test\n",
		"\u29ef\u29eflab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT53 stdin positive refused: %q", stdin)
		}
	}
}
