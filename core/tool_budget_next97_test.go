package core

import (
	"strings"
	"testing"
)

// NEXT97 lease lane: wrapper-r65/config-r68/rate-r68/
// expansion-r60/daemon-r65/negation-r62/list-r61/
// proxy-r59/parallelism-r68/host-value-r63/header-r62/
// env-r65/URL-normalization-r60/syntax-r59/glued-long-r56/
// host-flag-r56/stdin-r62/abbrev-r68 trap refuse proof,
// positive control ke saath (evidence next97 header me).
func TestNext97TrapRefuses(t *testing.T) {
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
		"kiritimatiellotarium-file", "myxococcetarium-file", "rhodothermetarium-file",
		"thermomicrobietarium-file", "cyanobacterietarium-file", "proteobacterietarium-file",
		"abditibacterietarium-file", "scan-kiritimatiellotarium", "hunt-kiritimatiellotarium",
		"audit-kiritimatiellotarium", "sweep-kiritimatiellotarium", "probe-kiritimatiellotarium",
		"scan-myxococcetarium", "hunt-myxococcetarium", "genovagulf-cap",
		"liguriangulf-cap", "aegeangulf-cap", "ionianseagulf-cap",
		"adriaticgulf-cap", "tyrrheniangulf-cap", "balearicgulf-cap",
		"alborangulf-cap", "secondarychannel-limit", "lowflowchannel-limit",
		"bankfullchannel-limit", "compoundchannel-limit", "multithreadchannel-limit",
		"singlethreadchannel-limit", "perennialchannel-limit", "all-aulosists",
		"all-tibiaists", "all-fistulaists", "all-syrinxists",
		"all-panpipeists", "all-quenaists", "all-zamponaists",
		"all-meyists", "all-dvojniceists", "all-sopilkaists",
		"all-tilinkoists", "all-floyeraists", "ever-warping",
		"never-hemming", "ever-basting", "never-darning",
		"ever-macrameing", "never-appliqueing", "ever-soaping",
		"never-candlemaking", "lithotypeprinting-mode", "anastaticprinting-mode",
		"oleographprinting-mode", "photolithoprinting-mode", "monoprintprinting-mode",
		"gicleeprinting-mode", "chromotypeprinting-mode", "photomezzotypeprinting-mode",
		"xerographicprinting-mode", "electrophotographicprinting-mode", "aulosists-file",
		"tibiaists-file", "fistulaists-file", "syrinxists-file",
		"panpipeists-file", "quenaists-file", "zamponaists-file",
		"meyists-file", "creeklessness-routing", "oceanlessness-routing",
		"coastlessness-routing", "shorelessness-routing", "beachlessness-routing",
		"reeflessness-routing", "channellessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--kiritimatiellotarium-file", "/tmp/x"),
		add(count, "--all-aulosists"),
		add(pacing, "--ever-warping"))
	// Parallelism round-68: bina rate pin (8+1).
	for _, b := range []string{
		"somonimeasure-size", "cetimeasure-size", "somonimeasure-count",
		"cetimeasure-count", "lempirameasure-count", "pulameasure-count",
		"kwanzameasure-count", "nairameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--somonimeasure-size", "100"))
	// Wrapper argv0 round-65 (22).
	for _, w := range []string{
		"shortcutapp", "agilecrmapp", "onepagecrmapp",
		"apptivoapp", "clarityapp", "posthogapp",
		"tallyapp", "jotformapp", "formstackapp",
		"wufooapp", "alchemerapp", "jiraapp",
		"zammadapp", "osticketapp", "uvdeskapp",
		"happyfoxapp", "paperformapp", "filloutapp",
		"cognitoformsapp", "involveapp", "outgrowapp",
		"interactapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-63 value-aware (10).
	for _, s := range []string{
		"pteropodidocracy", "vespertilionidocracy", "rhinolophidocracy",
		"hipposideridocracy", "molossidocracy", "phyllostomidocracy",
		"mormoopidocracy", "noctilionidocracy", "emballonuridocracy",
		"megadermatidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-62 value-aware (10x2).
	for _, h := range []string{
		"Pteropodidocracy", "Vespertilionidocracy", "Rhinolophidocracy",
		"Hipposideridocracy", "Molossidocracy", "Phyllostomidocracy",
		"Mormoopidocracy", "Noctilionidocracy", "Emballonuridocracy",
		"Megadermatidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-65 (10).
	for _, e := range []string{
		"PTEROPODIDOCRACY", "VESPERTILIONIDOCRACY", "RHINOLOPHIDOCRACY",
		"HIPPOSIDERIDOCRACY", "MOLOSSIDOCRACY", "PHYLLOSTOMIDOCRACY",
		"MORMOOPIDOCRACY", "NOCTILIONIDOCRACY", "EMBALLONURIDOCRACY",
		"MEGADERMATIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-60 (15).
	for _, u := range []string{
		"wherebyapp:other.example.test", "gatherapp:other.example.test", "spatialapp:other.example.test",
		"nhekoapp:other.example.test", "fractalapp:other.example.test", "cinnyapp:other.example.test",
		"hydrogenapp:other.example.test", "\u2997\u2997other.example.test/", "\u294a\u294aother.example.test/",
		"\u2997other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-56 (8).
	for _, tok := range []string{
		"--pteropodidocracyother.example.test", "--vespertilionidocracyother.example.test", "--rhinolophidocracyother.example.test",
		"--hipposideridocracyother.example.test", "--molossidocracyother.example.test", "--phyllostomidocracyother.example.test",
		"--mormoopidocracyother.example.test", "--noctilionidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-56 (8).
	for _, v := range []string{
		"oth\u059aer.example.test", "oth\u059ber.example.test", "oth\u059cer.example.test",
		"oth\u059der.example.test", "oth\u059eer.example.test", "oth\u059fer.example.test",
		"oth\u05a0er.example.test", "oth\u05a1er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-59 (23+4 shape).
	for _, s := range []string{
		"--reverendissime-all-aulosists", "--illustrissime-all-aulosists", "--excellentissime-all-aulosists",
		"--eminentissime-all-aulosists", "--clementissime-all-aulosists", "--reverendissime-all-slidehornists",
		"--all-aulosists-kinghorntown", "--all-aulosists-leslietown", "--all-aulosists-markinchtown",
		"--all-aulosists-leventown", "--all-aulosists-methiltown", "--all-aulosists\u21ac",
		"--all-aulosists\u21ad", "--all-aulosists\u21ae", "--all-aulosists\u21af",
		"--all-aulosists\u21b0", "--all-aulosists\u21b1", "--all-aulosists\u21b2",
		"--all-aulosists\u21ac\u21ac", "--all-aulosists\u21b1\u21b1", "--all-slidehornists-kinghorntown", "--all-slidehornists\u21ac", "--all-slidehornists\u21b1",
		"--KIRITIMATIELLOTARIUM-FILE", "--kiritimatiellotarium_file",
		"---kiritimatiellotarium-file", "--kiritimatiellotarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-aulosists"))
	// Syntax purane NEXT96 body par bhi + separator
	// NEXT96 body par (chain next97->next96 pin) (7).
	for _, s := range []string{
		"--illustrissime-all-slidehornists", "--excellentissime-armatimonadetarium-file", "--all-slidehornists-leventown",
		"--armatimonadetarium-file-methiltown", "--all-slidehornists\u21ad", "--all-slidehornists\u21ae",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-slidehornists"))
	// Abbrev round-68 (17+1 pacing; --all-slidehornist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--kiritimatiellotarium-fil", "--genovagulf-ca", "--all-aulosist",
		"--all-slidehornist", "--creeklessness-routin", "--aulosists-fil",
		"--custom-pteropodidocr", "--every-vespertilionidocr", "--foo-pteropodidocr",
		"--foo-rhinolophidocr", "--foo-megadermatidocr", "--foo-hipposideridocr",
		"--custom-molossidocr", "--every-phyllostomidocr", "--foo-mormoopidocr",
		"--foo-noctilionidocr", "--lithotypeprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--somonimeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT97 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT97 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-62 (4).
	for _, stdin := range []string{
		"\u2997\u2997other.example.test/\n",
		"\u294bother.example.test/\n",
		"wherebyapp:other.example.test\n",
		"hydrogenapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT97 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-aulosists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT97 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--somonimeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT97 pacing trap derived a rate")
	}
}

func TestNext97PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--somonimeasure-size", "100"),
		add(rate, "--nairameasure-count", "100"),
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
		add(rate, "--foo-pteropodidocracy", "lab.example.test"),
		add(rate, "--foo-megadermatidocracy", "127.0.0.1"),
		add(rate, "--foo-noctilionidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Pteropodidocracy: lab.example.test"),
		add(rate, "-H", "X-Megadermatidocracy: 127.0.0.1"),
		add(rate, "FOO_PTEROPODIDOCRACY=lab.example.test"),
		add(rate, "FOO_MEGADERMATIDOCRACY=127.0.0.1"),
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
		add(rate, "wherebyapp:lab.example.test"),
		add(rate, "\u2997\u2997lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u059ab.example.test"),
		add(rate, "--host", "lab\u059b.example.test"),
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
		t.Fatalf("NEXT97 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT97 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"wherebyapp:lab.example.test\n",
		"\u2997\u2997lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT97 stdin positive refused: %q", stdin)
		}
	}
}
