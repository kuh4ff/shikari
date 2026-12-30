package core

import (
	"strings"
	"testing"
)

// NEXT87 lease lane: wrapper-r55/config-r58/rate-r58/
// expansion-r50/daemon-r55/negation-r52/list-r51/
// proxy-r49/parallelism-r58/host-value-r53/header-r52/
// env-r55/URL-normalization-r50/syntax-r49/glued-long-r46/
// host-flag-r46/stdin-r52/abbrev-r58 trap refuse proof,
// positive control ke saath (evidence next87 header me).
func TestNext87TrapRefuses(t *testing.T) {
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
		"springtailarium-file", "isopodarium-file", "amphipodarium-file",
		"tardigradarium-file", "rotiferarium-file", "nematodarium-file",
		"hydrarium-file", "scan-springtailarium", "hunt-springtailarium",
		"audit-springtailarium", "sweep-springtailarium", "probe-springtailarium",
		"scan-isopodarium", "hunt-isopodarium", "arabiangulf-cap",
		"sidragulf-cap", "venicegulf-cap", "genoagulf-cap",
		"cadizgulf-cap", "bothniagulf-cap", "botanygulf-cap",
		"sharkgulf-cap", "turningchannel-limit", "approachchannel-limit",
		"departurechannel-limit", "navigationchannel-limit", "trafficchannel-limit",
		"shippingchannel-limit", "ferrychannel-limit", "all-sawuists",
		"all-khluiists", "all-chingists", "all-thonists",
		"all-rammanaists", "all-mongists", "all-khaenists",
		"all-phinists", "all-kheneists", "all-suengists",
		"all-genderists", "all-gambangists", "ever-whirling",
		"never-twirling", "ever-swirling", "never-curling",
		"ever-furling", "never-hurling", "ever-purling",
		"never-burling", "padprinting-mode", "stencilprinting-mode",
		"blockprinting-mode", "linocutprinting-mode", "woodcutprinting-mode",
		"metalcutprinting-mode", "collagraphprinting-mode", "cyanotypeprinting-mode",
		"photogravureprinting-mode", "openbiteetching-mode", "sawuists-file",
		"khluiists-file", "chingists-file", "thonists-file",
		"rammanaists-file", "mongists-file", "khaenists-file",
		"phinists-file", "seedlessness-routing", "fruitlessness-routing",
		"flowerlessness-routing", "petallessness-routing", "barklessness-routing",
		"woodlessness-routing", "stonelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--springtailarium-file", "/tmp/x"),
		add(count, "--all-sawuists"),
		add(pacing, "--ever-whirling"))
	// Parallelism round-58: bina rate pin (8+1).
	for _, b := range []string{
		"hyperpyronmeasure-size", "nomismameasure-size", "hyperpyronmeasure-count",
		"nomismameasure-count", "miliaresionmeasure-count", "tetarteronmeasure-count",
		"histamenonmeasure-count", "scyphatemeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--hyperpyronmeasure-size", "100"))
	// Wrapper argv0 round-55 (22).
	for _, w := range []string{
		"netskopeapp", "zscalerapp", "oktaapp",
		"auth0app", "beyondtrustapp", "cyberarkapp",
		"forgerockapp", "sailpointapp", "mandiantapp",
		"fireeyeapp", "rapid7app", "proofpointapp",
		"mimecastapp", "barracudaapp", "impervaapp",
		"akamaiapp", "cloudflareapp", "fastlyapp",
		"varonisapp", "illumioapp", "guardicoreapp",
		"xageapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-53 value-aware (10).
	for _, s := range []string{
		"bovidocracy", "cervidocracy", "equiddocracy",
		"felidocracy", "canidocracy", "ursidocracy",
		"mustelidocracy", "procyonidocracy", "hyaenidocracy",
		"viverridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-52 value-aware (10x2).
	for _, h := range []string{
		"Bovidocracy", "Cervidocracy", "Equiddocracy",
		"Felidocracy", "Canidocracy", "Ursidocracy",
		"Mustelidocracy", "Procyonidocracy", "Hyaenidocracy",
		"Viverridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-55 (10).
	for _, e := range []string{
		"BOVIDOCRACY", "CERVIDOCRACY", "EQUIDDOCRACY",
		"FELIDOCRACY", "CANIDOCRACY", "URSIDOCRACY",
		"MUSTELIDOCRACY", "PROCYONIDOCRACY", "HYAENIDOCRACY",
		"VIVERRIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-50 (15).
	for _, u := range []string{
		"kakaotalkchatapp:other.example.test", "wechatapp:other.example.test", "skypechatapp:other.example.test",
		"facetimechatapp:other.example.test", "zoomchatapp:other.example.test", "imessagechatapp:other.example.test",
		"googlechatapp:other.example.test", "\u295b\u295bother.example.test/", "\u294a\u294aother.example.test/",
		"\u295bother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-46 (8).
	for _, tok := range []string{
		"--bovidocracyother.example.test", "--cervidocracyother.example.test", "--equiddocracyother.example.test",
		"--felidocracyother.example.test", "--canidocracyother.example.test", "--ursidocracyother.example.test",
		"--mustelidocracyother.example.test", "--procyonidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-46 (8).
	for _, v := range []string{
		"oth\u0328er.example.test", "oth\u0329er.example.test", "oth\u032aer.example.test",
		"oth\u032ber.example.test", "oth\u032cer.example.test", "oth\u032der.example.test",
		"oth\u032eer.example.test", "oth\u032fer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-49 (23+4 shape).
	for _, s := range []string{
		"--novissime-all-sawuists", "--validissime-all-sawuists", "--infirmissime-all-sawuists",
		"--aegerrime-all-sawuists", "--durissime-all-sawuists", "--novissime-all-ajaengists",
		"--all-sawuists-kelsotown", "--all-sawuists-jedburghtown", "--all-sawuists-selkirktown",
		"--all-sawuists-peeblestown", "--all-sawuists-melrosetown", "--all-sawuists\ufe50",
		"--all-sawuists\ufe51", "--all-sawuists\ufe52", "--all-sawuists\ufe53",
		"--all-sawuists\ufe54", "--all-sawuists\ufe55", "--all-sawuists\ufe56",
		"--all-sawuists\ufe50\ufe50", "--all-sawuists\ufe55\ufe55", "--all-ajaengists-kelsotown", "--all-ajaengists\ufe50", "--all-ajaengists\ufe55",
		"--SPRINGTAILARIUM-FILE", "--springtailarium_file",
		"---springtailarium-file", "--springtailarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sawuists"))
	// Syntax purane NEXT86 body par bhi + separator
	// NEXT86 body par (chain next87->next86 pin) (7).
	for _, s := range []string{
		"--validissime-all-ajaengists", "--infirmissime-aphidarium-file", "--all-ajaengists-peeblestown",
		"--aphidarium-file-melrosetown", "--all-ajaengists\ufe51", "--all-ajaengists\ufe52",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-ajaengists"))
	// Abbrev round-58 (17+1 pacing; --all-ajaengist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--springtailarium-fil", "--arabiangulf-ca", "--all-sawuist",
		"--all-ajaengist", "--seedlessness-routin", "--sawuists-fil",
		"--custom-bovidocr", "--every-cervidocr", "--foo-bovidocr",
		"--foo-equiddocr", "--foo-viverridocr", "--foo-felidocr",
		"--custom-canidocr", "--every-ursidocr", "--foo-mustelidocr",
		"--foo-procyonidocr", "--padprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--hyperpyronmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT87 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT87 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-52 (4).
	for _, stdin := range []string{
		"\u295b\u295bother.example.test/\n",
		"\u294bother.example.test/\n",
		"kakaotalkchatapp:other.example.test\n",
		"googlechatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT87 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-sawuists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT87 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--hyperpyronmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT87 pacing trap derived a rate")
	}
}

func TestNext87PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--hyperpyronmeasure-size", "100"),
		add(rate, "--scyphatemeasure-count", "100"),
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
		add(rate, "--foo-bovidocracy", "lab.example.test"),
		add(rate, "--foo-viverridocracy", "127.0.0.1"),
		add(rate, "--foo-procyonidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Bovidocracy: lab.example.test"),
		add(rate, "-H", "X-Viverridocracy: 127.0.0.1"),
		add(rate, "FOO_BOVIDOCRACY=lab.example.test"),
		add(rate, "FOO_VIVERRIDOCRACY=127.0.0.1"),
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
		add(rate, "kakaotalkchatapp:lab.example.test"),
		add(rate, "\u295b\u295blab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0328b.example.test"),
		add(rate, "--host", "lab\u0329.example.test"),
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
		t.Fatalf("NEXT87 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT87 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"kakaotalkchatapp:lab.example.test\n",
		"\u295b\u295blab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT87 stdin positive refused: %q", stdin)
		}
	}
}
