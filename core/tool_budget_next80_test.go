package core

import (
	"strings"
	"testing"
)

// NEXT80 lease lane: wrapper-r48/config-r51/rate-r51/
// expansion-r43/daemon-r48/negation-r45/list-r44/
// proxy-r42/parallelism-r51/host-value-r46/header-r45/
// env-r48/URL-normalization-r43/syntax-r42/glued-long-r39/
// host-flag-r39/stdin-r45/abbrev-r51 trap refuse proof,
// positive control ke saath (evidence next80 header me).
func TestNext80TrapRefuses(t *testing.T) {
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
		"fernarium-file", "mossarium-file", "orchidarium-file",
		"cactarium-file", "succulentarium-file", "chelonarium-file",
		"ophidarium-file", "scan-fernarium", "hunt-fernarium",
		"audit-fernarium", "sweep-fernarium", "probe-fernarium",
		"scan-mossarium", "hunt-mossarium", "bothniansea-cap",
		"southchinasea-cap", "eastchinasea-cap", "bismarcksea-cap",
		"caribbeansea-cap", "sargassosea-cap", "irmingersea-cap",
		"tasmaniansea-cap", "firthofforth-limit", "firthoftay-limit",
		"cromartyfirth-limit", "dornochfirth-limit", "beaulyfirth-limit",
		"firthofclyde-limit", "foveauxchannel-limit", "all-sousaphoneists",
		"all-melodicaists", "all-thereminists", "all-celestaists",
		"all-marimbaists", "all-timpaniists", "all-accordionists",
		"all-concertinaists", "all-harmonicaists", "all-bagpipeists",
		"all-didgeridooists", "all-alphornists", "never-mortising",
		"ever-tenoning", "never-dovetailing", "ever-rabbeting",
		"never-beveling", "ever-chamfering", "never-routing",
		"ever-grooving", "shellacking-mode", "lacquering-mode",
		"waxing-mode", "staining-mode", "letterpressing-mode",
		"screenprinting-mode", "lithographing-mode", "intaglioing-mode",
		"aquatinting-mode", "mezzotinting-mode", "sousaphoneists-file",
		"melodicaists-file", "thereminists-file", "celestaists-file",
		"marimbaists-file", "timpaniists-file", "accordionists-file",
		"concertinaists-file", "agelessness-routing", "namelessness-routing",
		"facelessness-routing", "worthlessness-routing", "helplessness-routing",
		"hopelessness-routing", "carelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--fernarium-file", "/tmp/x"),
		add(count, "--all-sousaphoneists"),
		add(pacing, "--never-mortising"))
	// Parallelism round-51: bina rate pin (8+1).
	for _, b := range []string{
		"quincunxmeasure-size", "semunciameasure-size", "quincunxmeasure-count",
		"semunciameasure-count", "scripulummeasure-count", "siliquameasure-count",
		"obolusmeasure-count", "drachmameasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--quincunxmeasure-size", "100"))
	// Wrapper argv0 round-48 (22).
	for _, w := range []string{
		"paddleapp", "lemonsqueezyapp", "datadogapp",
		"sentryapp", "pagerdutyapp", "opsgenieapp",
		"launchdarklyapp", "amplitudeapp", "mixpanelapp",
		"segmentapp", "hotjarapp", "intercomapp",
		"zendeskapp", "freshdeskapp", "hubspotapp",
		"pipedriveapp", "salesforceapp", "zohoapp",
		"workdayapp", "servicenowapp", "snowflakeapp",
		"tableauapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-46 value-aware (10).
	for _, s := range []string{
		"psocopterocracy", "thysanopterocracy", "mecopterocracy",
		"siphonapterocracy", "strepsipterocracy", "ailurocracy",
		"hippopotamocracy", "rhinocerocracy", "elephantocracy",
		"crocodilocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-45 value-aware (10x2).
	for _, h := range []string{
		"Psocopterocracy", "Thysanopterocracy", "Mecopterocracy",
		"Siphonapterocracy", "Strepsipterocracy", "Ailurocracy",
		"Hippopotamocracy", "Rhinocerocracy", "Elephantocracy",
		"Crocodilocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-48 (10).
	for _, e := range []string{
		"PSOCOPTEROCRACY", "THYSANOPTEROCRACY", "MECOPTEROCRACY",
		"SIPHONAPTEROCRACY", "STREPSIPTEROCRACY", "AILUROCRACY",
		"HIPPOPOTAMOCRACY", "RHINOCEROCRACY", "ELEPHANTOCRACY",
		"CROCODILOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-43 (15).
	for _, u := range []string{
		"mitraapp:other.example.test", "bonfireapp:other.example.test", "streamsapp:other.example.test",
		"hubzillaapp:other.example.test", "diasporaapp:other.example.test", "simplexapp:other.example.test",
		"beeperapp:other.example.test", "\u2931\u2931other.example.test/", "\u2932\u2932other.example.test/",
		"\u2931other.example.test/", "\u2932other.example.test/", "\u2933other.example.test/",
		"\u2934other.example.test/", "\u2935other.example.test/", "\u2936other.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-39 (8).
	for _, tok := range []string{
		"--psocopterocracyother.example.test", "--thysanopterocracyother.example.test", "--mecopterocracyother.example.test",
		"--siphonapterocracyother.example.test", "--strepsipterocracyother.example.test", "--ailurocracyother.example.test",
		"--hippopotamocracyother.example.test", "--rhinocerocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-39 (8).
	for _, v := range []string{
		"oth\u1df0er.example.test", "oth\u1df1er.example.test", "oth\u1df2er.example.test",
		"oth\u1df3er.example.test", "oth\u1df4er.example.test", "oth\u1df5er.example.test",
		"oth\u1df6er.example.test", "oth\u1df7er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-42 (23+4 shape).
	for _, s := range []string{
		"--tenerrime-all-sousaphoneists", "--simillime-all-sousaphoneists", "--humillime-all-sousaphoneists",
		"--difficillime-all-sousaphoneists", "--gracillime-all-sousaphoneists", "--tenerrime-all-mbiraists",
		"--all-sousaphoneists-porttalbot", "--all-sousaphoneists-ebbwvale", "--all-sousaphoneists-tredegar",
		"--all-sousaphoneists-abergavenny", "--all-sousaphoneists-monmouthtown", "--all-sousaphoneists\u2e07",
		"--all-sousaphoneists\u2e08", "--all-sousaphoneists\u2e09", "--all-sousaphoneists\u2e0a",
		"--all-sousaphoneists\u2e0b", "--all-sousaphoneists\u2e0c", "--all-sousaphoneists\u2e0d",
		"--all-sousaphoneists\u2e07\u2e07", "--all-sousaphoneists\u2e0c\u2e0c", "--all-mbiraists-porttalbot", "--all-mbiraists\u2e07", "--all-mbiraists\u2e0c",
		"--FERNARIUM-FILE", "--fernarium_file",
		"---fernarium-file", "--fernarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-sousaphoneists"))
	// Syntax purane NEXT78 body par bhi + separator
	// NEXT78 body par (chain next80->next78 pin) (7).
	for _, s := range []string{
		"--simillime-all-mbiraists", "--humillime-salamandrarium-file", "--all-mbiraists-abergavenny",
		"--salamandrarium-file-monmouthtown", "--all-mbiraists\u2e08", "--all-mbiraists\u2e09",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-mbiraists"))
	// Abbrev round-51 (17+1 pacing; --all-mbiraist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--fernarium-fil", "--bothniansea-ca", "--all-sousaphoneist",
		"--all-mbiraist", "--agelessness-routin", "--sousaphoneists-fil",
		"--custom-psocoptero", "--every-thysanoptero", "--foo-psocoptero",
		"--foo-mecoptero", "--foo-crocodilocr", "--foo-siphonaptero",
		"--custom-strepsiptero", "--every-ailurocr", "--foo-hippopotamocr",
		"--foo-rhinocerocr", "--shellacking-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--quincunxmeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT80 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT80 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-45 (4).
	for _, stdin := range []string{
		"\u2931\u2931other.example.test/\n",
		"\u2933other.example.test/\n",
		"mitraapp:other.example.test\n",
		"beeperapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT80 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-sousaphoneists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT80 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--quincunxmeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT80 pacing trap derived a rate")
	}
}

func TestNext80PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--quincunxmeasure-size", "100"),
		add(rate, "--drachmameasure-count", "100"),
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
		add(rate, "--foo-psocopterocracy", "lab.example.test"),
		add(rate, "--foo-crocodilocracy", "127.0.0.1"),
		add(rate, "--foo-rhinocerocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Psocopterocracy: lab.example.test"),
		add(rate, "-H", "X-Crocodilocracy: 127.0.0.1"),
		add(rate, "FOO_PSOCOPTEROCRACY=lab.example.test"),
		add(rate, "FOO_CROCODILOCRACY=127.0.0.1"),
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
		add(rate, "mitraapp:lab.example.test"),
		add(rate, "\u2931\u2931lab.example.test/"),
		add(rate, "\u2933lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1df0b.example.test"),
		add(rate, "--host", "lab\u1df1.example.test"),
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
		t.Fatalf("NEXT80 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT80 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"mitraapp:lab.example.test\n",
		"\u2931\u2931lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT80 stdin positive refused: %q", stdin)
		}
	}
}
