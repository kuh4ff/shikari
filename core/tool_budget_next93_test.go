package core

import (
	"strings"
	"testing"
)

// NEXT93 lease lane: wrapper-r61/config-r64/rate-r64/
// expansion-r56/daemon-r61/negation-r58/list-r57/
// proxy-r55/parallelism-r64/host-value-r59/header-r58/
// env-r61/URL-normalization-r56/syntax-r55/glued-long-r52/
// host-flag-r52/stdin-r58/abbrev-r64 trap refuse proof,
// positive control ke saath (evidence next93 header me).
func TestNext93TrapRefuses(t *testing.T) {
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
		"spirochaetarium-file", "bacteroidetarium-file", "verrucomicrobiarium-file",
		"chlamydiarium-file", "gemmatimonadetarium-file", "nitrospiraetarium-file",
		"deinococcotarium-file", "scan-spirochaetarium", "hunt-spirochaetarium",
		"audit-spirochaetarium", "sweep-spirochaetarium", "probe-spirochaetarium",
		"scan-bacteroidetarium", "hunt-bacteroidetarium", "almeriagulf-cap",
		"murciagulf-cap", "cartagenagulf-cap", "patrasgulf-cap",
		"pagasaeangulf-cap", "euboeangulf-cap", "speziagulf-cap",
		"ambraciangulf-cap", "branchchannel-limit", "feederchannel-limit",
		"anabranchchannel-limit", "braidchannel-limit", "meanderchannel-limit",
		"thalwegchannel-limit", "floodplainchannel-limit", "all-flugaboneists",
		"all-cimbassoists", "all-bombardonists", "all-tubists",
		"all-ophibarytonists", "all-sousaphonists", "all-mellophoniumists",
		"all-wagnerhornists", "all-viennahornists", "all-descantists",
		"all-racketists", "all-sordunists", "never-mending",
		"ever-hemming", "never-stitching", "ever-sewing",
		"never-tailoring", "ever-cobbling", "never-smithing",
		"never-casting", "rayographprinting-mode", "heliographprinting-mode",
		"drypointprinting-mode", "mezzotintprinting-mode", "aquatintprinting-mode",
		"lithographprinting-mode", "heliotypeprinting-mode", "anilineprinting-mode",
		"diazotypeprinting-mode", "blueprintprinting-mode", "flugaboneists-file",
		"cimbassoists-file", "bombardonists-file", "tubists-file",
		"ophibarytonists-file", "sousaphonists-file", "mellophoniumists-file",
		"wagnerhornists-file", "desertlessness-routing", "badlandlessness-routing",
		"mesalessness-routing", "dunelessness-routing", "oasislessness-routing",
		"lagoonlessness-routing", "estuarylessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--spirochaetarium-file", "/tmp/x"),
		add(count, "--all-flugaboneists"),
		add(pacing, "--never-mending"))
	// Parallelism round-64: bina rate pin (8+1).
	for _, b := range []string{
		"leumeasure-size", "levmeasure-size", "leumeasure-count",
		"levmeasure-count", "markmeasure-count", "pesetameasure-count",
		"liremeasure-count", "pesomeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--leumeasure-size", "100"))
	// Wrapper argv0 round-61 (22).
	for _, w := range []string{
		"lemlistapp", "instantlyapp", "smartleadapp",
		"replyapp", "woodpeckerapp", "mailshakeapp",
		"yeswareapp", "toutapp", "mixmaxapp",
		"cirrusapp", "hunterapp", "snovapp",
		"clearbitapp", "zoominfoapp", "lushaapp",
		"rocketreachapp", "contactoutapp", "seamlessapp",
		"cognismapp", "leadfeederapp", "albacrossapp",
		"dealfrontapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-59 value-aware (10).
	for _, s := range []string{
		"phascolarctidocracy", "burramyidocracy", "potoroidocracy",
		"hypsiprymnodontidocracy", "tarsipedidocracy", "caenolestidocracy",
		"didelphidocracy", "microbiotheriidocracy", "peroryctidocracy",
		"ektopodontidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-58 value-aware (10x2).
	for _, h := range []string{
		"Phascolarctidocracy", "Burramyidocracy", "Potoroidocracy",
		"Hypsiprymnodontidocracy", "Tarsipedidocracy", "Caenolestidocracy",
		"Didelphidocracy", "Microbiotheriidocracy", "Peroryctidocracy",
		"Ektopodontidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-61 (10).
	for _, e := range []string{
		"PHASCOLARCTIDOCRACY", "BURRAMYIDOCRACY", "POTOROIDOCRACY",
		"HYPSIPRYMNODONTIDOCRACY", "TARSIPEDIDOCRACY", "CAENOLESTIDOCRACY",
		"DIDELPHIDOCRACY", "MICROBIOTHERIIDOCRACY", "PERORYCTIDOCRACY",
		"EKTOPODONTIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-56 (15).
	for _, u := range []string{
		"hallochatapp:other.example.test", "keetchatapp:other.example.test", "cwtchchatapp:other.example.test",
		"nostrchatapp:other.example.test", "amethystchatapp:other.example.test", "damuschatapp:other.example.test",
		"primalchatapp:other.example.test", "\u297f\u297fother.example.test/", "\u294a\u294aother.example.test/",
		"\u297fother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-52 (8).
	for _, tok := range []string{
		"--phascolarctidocracyother.example.test", "--burramyidocracyother.example.test", "--potoroidocracyother.example.test",
		"--hypsiprymnodontidocracyother.example.test", "--tarsipedidocracyother.example.test", "--caenolestidocracyother.example.test",
		"--didelphidocracyother.example.test", "--microbiotheriidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-52 (8).
	for _, v := range []string{
		"oth\u0359er.example.test", "oth\u035aer.example.test", "oth\u035ber.example.test",
		"oth\u035cer.example.test", "oth\u035der.example.test", "oth\u035eer.example.test",
		"oth\u035fer.example.test", "oth\u0360er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-55 (23+4 shape).
	for _, s := range []string{
		"--rectissime-all-flugaboneists", "--aptissime-all-flugaboneists", "--debilissime-all-flugaboneists",
		"--dignissime-all-flugaboneists", "--amplissime-all-flugaboneists", "--rectissime-all-cornettoists",
		"--all-flugaboneists-fraserburghtown", "--all-flugaboneists-thursotown", "--all-flugaboneists-stonehaventown",
		"--all-flugaboneists-banfftown", "--all-flugaboneists-macdufftown", "--all-flugaboneists\u2190",
		"--all-flugaboneists\u2191", "--all-flugaboneists\u2192", "--all-flugaboneists\u2193",
		"--all-flugaboneists\u2194", "--all-flugaboneists\u2195", "--all-flugaboneists\u2196",
		"--all-flugaboneists\u2190\u2190", "--all-flugaboneists\u2195\u2195", "--all-cornettoists-fraserburghtown", "--all-cornettoists\u2190", "--all-cornettoists\u2195",
		"--SPIROCHAETARIUM-FILE", "--spirochaetarium_file",
		"---spirochaetarium-file", "--spirochaetarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-flugaboneists"))
	// Syntax purane NEXT92 body par bhi + separator
	// NEXT92 body par (chain next93->next92 pin) (7).
	for _, s := range []string{
		"--aptissime-all-cornettoists", "--debilissime-charophytarium-file", "--all-cornettoists-banfftown",
		"--charophytarium-file-macdufftown", "--all-cornettoists\u2191", "--all-cornettoists\u2192",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-cornettoists"))
	// Abbrev round-64 (17+1 pacing; --all-cornettoist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--spirochaetarium-fil", "--almeriagulf-ca", "--all-flugaboneist",
		"--all-cornettoist", "--desertlessness-routin", "--flugaboneists-fil",
		"--custom-phascolarctidocr", "--every-burramyidocr", "--foo-phascolarctidocr",
		"--foo-potoroidocr", "--foo-ektopodontidocr", "--foo-hypsiprymnodontidocr",
		"--custom-tarsipedidocr", "--every-caenolestidocr", "--foo-didelphidocr",
		"--foo-microbiotheriidocr", "--rayographprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--leumeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT93 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT93 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-58 (4).
	for _, stdin := range []string{
		"\u297f\u297fother.example.test/\n",
		"\u294bother.example.test/\n",
		"hallochatapp:other.example.test\n",
		"primalchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT93 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-flugaboneists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT93 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--leumeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT93 pacing trap derived a rate")
	}
}

func TestNext93PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--leumeasure-size", "100"),
		add(rate, "--pesomeasure-count", "100"),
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
		add(rate, "--foo-phascolarctidocracy", "lab.example.test"),
		add(rate, "--foo-ektopodontidocracy", "127.0.0.1"),
		add(rate, "--foo-microbiotheriidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Phascolarctidocracy: lab.example.test"),
		add(rate, "-H", "X-Ektopodontidocracy: 127.0.0.1"),
		add(rate, "FOO_PHASCOLARCTIDOCRACY=lab.example.test"),
		add(rate, "FOO_EKTOPODONTIDOCRACY=127.0.0.1"),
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
		add(rate, "hallochatapp:lab.example.test"),
		add(rate, "\u297f\u297flab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0359b.example.test"),
		add(rate, "--host", "lab\u035a.example.test"),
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
		t.Fatalf("NEXT93 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT93 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"hallochatapp:lab.example.test\n",
		"\u297f\u297flab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT93 stdin positive refused: %q", stdin)
		}
	}
}
