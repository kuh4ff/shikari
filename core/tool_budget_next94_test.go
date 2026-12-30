package core

import (
	"strings"
	"testing"
)

// NEXT94 lease lane: wrapper-r62/config-r65/rate-r65/
// expansion-r57/daemon-r62/negation-r59/list-r58/
// proxy-r56/parallelism-r65/host-value-r60/header-r59/
// env-r62/URL-normalization-r57/syntax-r56/glued-long-r53/
// host-flag-r53/stdin-r59/abbrev-r65 trap refuse proof,
// positive control ke saath (evidence next94 header me).
func TestNext94TrapRefuses(t *testing.T) {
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
		"thermotogetarium-file", "aquificetarium-file", "fusobacteriarium-file",
		"lentisphaeretarium-file", "elusimicrobiarium-file", "tenericutetarium-file",
		"synergetetarium-file", "scan-thermotogetarium", "hunt-thermotogetarium",
		"audit-thermotogetarium", "sweep-thermotogetarium", "probe-thermotogetarium",
		"scan-aquificetarium", "hunt-aquificetarium", "calydongulf-cap",
		"mesolonghigulf-cap", "artagulf-cap", "volosgulf-cap",
		"kavalagulf-cap", "strymonicgulf-cap", "singiticgulf-cap",
		"cassandragulf-cap", "leveechannel-limit", "crevassechannel-limit",
		"avulsionchannel-limit", "paleochannel-limit", "underfitchannel-limit",
		"yazoochannel-limit", "neckchannel-limit", "all-curtalists",
		"all-bajonists", "all-fagottists", "all-heckelfonists",
		"all-sarrusophonists", "all-rothphonists", "all-contrafagottists",
		"all-wagnertubaists", "all-bassetists", "all-heckelbassoonists",
		"all-althornists", "all-basshornists", "ever-moulding",
		"never-glazing", "ever-wedging", "never-throwing",
		"ever-firing", "never-bisquing", "never-pugging",
		"ever-jiggering", "whiteprintprinting-mode", "spiritprinting-mode",
		"zincographprinting-mode", "albertypeprinting-mode", "phototypeprinting-mode",
		"vandykeprinting-mode", "brownprinting-mode", "resinotypeprinting-mode",
		"gelatinprinting-mode", "ozotypeprinting-mode", "curtalists-file",
		"bajonists-file", "fagottists-file", "heckelfonists-file",
		"sarrusophonists-file", "rothphonists-file", "contrafagottists-file",
		"wagnertubaists-file", "buttelessness-routing", "fjordlessness-routing",
		"atolllessness-routing", "archipelagolessness-routing", "peninsulalessness-routing",
		"isthmuslessness-routing", "blufflessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--thermotogetarium-file", "/tmp/x"),
		add(count, "--all-curtalists"),
		add(pacing, "--ever-moulding"))
	// Parallelism round-65: bina rate pin (8+1).
	for _, b := range []string{
		"realmeasure-size", "solmeasure-size", "realmeasure-count",
		"solmeasure-count", "sucremeasure-count", "bolivarmeasure-count",
		"intimeasure-count", "quetzalmeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--realmeasure-size", "100"))
	// Wrapper argv0 round-62 (22).
	for _, w := range []string{
		"saleshandyapp", "klentyapp", "mailmeteorapp",
		"gmeliusapp", "boomerangapp", "mailtrackapp",
		"mailbutlerapp", "signalhireapp", "kasprapp",
		"getprospectapp", "anymailapp", "findymailapp",
		"icypeasapp", "millionverifierapp", "zerobounceapp",
		"neverbounceapp", "debounceapp", "voilanorbertapp",
		"skrappapp", "datagmaapp", "dropcontactapp",
		"fullenrichapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-60 value-aware (10).
	for _, s := range []string{
		"wynyardiidocracy", "pilkipildridocracy", "miralinidocracy",
		"yaralidocracy", "thylacoleonidocracy", "diprotodontidocracy",
		"palorchestidocracy", "zygomaturidocracy", "procoptodonidocracy",
		"sthenuridocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-59 value-aware (10x2).
	for _, h := range []string{
		"Wynyardiidocracy", "Pilkipildridocracy", "Miralinidocracy",
		"Yaralidocracy", "Thylacoleonidocracy", "Diprotodontidocracy",
		"Palorchestidocracy", "Zygomaturidocracy", "Procoptodonidocracy",
		"Sthenuridocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-62 (10).
	for _, e := range []string{
		"WYNYARDIIDOCRACY", "PILKIPILDRIDOCRACY", "MIRALINIDOCRACY",
		"YARALIDOCRACY", "THYLACOLEONIDOCRACY", "DIPROTODONTIDOCRACY",
		"PALORCHESTIDOCRACY", "ZYGOMATURIDOCRACY", "PROCOPTODONIDOCRACY",
		"STHENURIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-57 (15).
	for _, u := range []string{
		"snortchatapp:other.example.test", "meshchatapp:other.example.test", "reticulumchatapp:other.example.test",
		"sidebandchatapp:other.example.test", "lxmfchatapp:other.example.test", "nomadnetchatapp:other.example.test",
		"irischatapp:other.example.test", "\u2985\u2985other.example.test/", "\u294a\u294aother.example.test/",
		"\u2985other.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-53 (8).
	for _, tok := range []string{
		"--wynyardiidocracyother.example.test", "--pilkipildridocracyother.example.test", "--miralinidocracyother.example.test",
		"--yaralidocracyother.example.test", "--thylacoleonidocracyother.example.test", "--diprotodontidocracyother.example.test",
		"--palorchestidocracyother.example.test", "--zygomaturidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-53 (8).
	for _, v := range []string{
		"oth\u0361er.example.test", "oth\u0362er.example.test", "oth\u0363er.example.test",
		"oth\u0364er.example.test", "oth\u0365er.example.test", "oth\u0366er.example.test",
		"oth\u0367er.example.test", "oth\u0368er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-56 (23+4 shape).
	for _, s := range []string{
		"--largissime-all-curtalists", "--beatissime-all-curtalists", "--felicissime-all-curtalists",
		"--gratissime-all-curtalists", "--carissime-all-curtalists", "--largissime-all-flugaboneists",
		"--all-curtalists-buckietown", "--all-curtalists-huntlytown", "--all-curtalists-inverurietown",
		"--all-curtalists-ellontown", "--all-curtalists-turrifftown", "--all-curtalists\u2197",
		"--all-curtalists\u2198", "--all-curtalists\u2199", "--all-curtalists\u219a",
		"--all-curtalists\u219b", "--all-curtalists\u219c", "--all-curtalists\u219d",
		"--all-curtalists\u2197\u2197", "--all-curtalists\u219c\u219c", "--all-flugaboneists-buckietown", "--all-flugaboneists\u2197", "--all-flugaboneists\u219c",
		"--THERMOTOGETARIUM-FILE", "--thermotogetarium_file",
		"---thermotogetarium-file", "--thermotogetarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-curtalists"))
	// Syntax purane NEXT93 body par bhi + separator
	// NEXT93 body par (chain next94->next93 pin) (7).
	for _, s := range []string{
		"--beatissime-all-flugaboneists", "--felicissime-spirochaetarium-file", "--all-flugaboneists-ellontown",
		"--spirochaetarium-file-turrifftown", "--all-flugaboneists\u2198", "--all-flugaboneists\u2199",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-flugaboneists"))
	// Abbrev round-65 (17+1 pacing; --all-flugaboneist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--thermotogetarium-fil", "--calydongulf-ca", "--all-curtalist",
		"--all-flugaboneist", "--buttelessness-routin", "--curtalists-fil",
		"--custom-wynyardiidocr", "--every-pilkipildridocr", "--foo-wynyardiidocr",
		"--foo-miralinidocr", "--foo-sthenuridocr", "--foo-yaralidocr",
		"--custom-thylacoleonidocr", "--every-diprotodontidocr", "--foo-palorchestidocr",
		"--foo-zygomaturidocr", "--whiteprintprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--realmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT94 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT94 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-59 (4).
	for _, stdin := range []string{
		"\u2985\u2985other.example.test/\n",
		"\u294bother.example.test/\n",
		"snortchatapp:other.example.test\n",
		"irischatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT94 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-curtalists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT94 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--realmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT94 pacing trap derived a rate")
	}
}

func TestNext94PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--realmeasure-size", "100"),
		add(rate, "--quetzalmeasure-count", "100"),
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
		add(rate, "--foo-wynyardiidocracy", "lab.example.test"),
		add(rate, "--foo-sthenuridocracy", "127.0.0.1"),
		add(rate, "--foo-zygomaturidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Wynyardiidocracy: lab.example.test"),
		add(rate, "-H", "X-Sthenuridocracy: 127.0.0.1"),
		add(rate, "FOO_WYNYARDIIDOCRACY=lab.example.test"),
		add(rate, "FOO_STHENURIDOCRACY=127.0.0.1"),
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
		add(rate, "snortchatapp:lab.example.test"),
		add(rate, "\u2985\u2985lab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0361b.example.test"),
		add(rate, "--host", "lab\u0362.example.test"),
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
		t.Fatalf("NEXT94 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT94 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"snortchatapp:lab.example.test\n",
		"\u2985\u2985lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT94 stdin positive refused: %q", stdin)
		}
	}
}
