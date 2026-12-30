package core

import (
	"strings"
	"testing"
)

// NEXT90 lease lane: wrapper-r58/config-r61/rate-r61/
// expansion-r53/daemon-r58/negation-r55/list-r54/
// proxy-r52/parallelism-r61/host-value-r56/header-r55/
// env-r58/URL-normalization-r53/syntax-r52/glued-long-r49/
// host-flag-r49/stdin-r55/abbrev-r61 trap refuse proof,
// positive control ke saath (evidence next90 header me).
func TestNext90TrapRefuses(t *testing.T) {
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
		"myxomycetarium-file", "oomycetarium-file", "chytridiomycetarium-file",
		"zygomycetarium-file", "ascomycetarium-file", "basidiomycetarium-file",
		"branchiopodarium-file", "scan-myxomycetarium", "hunt-myxomycetarium",
		"audit-myxomycetarium", "sweep-myxomycetarium", "probe-myxomycetarium",
		"scan-oomycetarium", "hunt-oomycetarium", "pagaseticgulf-cap",
		"maliacgulf-cap", "ladygulf-cap", "viceroygulf-cap",
		"sultangulf-cap", "panamagulf-cap", "arianagulf-cap",
		"yeniseigulf-cap", "estuarychannel-limit", "oxbowchannel-limit",
		"bedrockchannel-limit", "turbiditychannel-limit", "incisedchannel-limit",
		"chutechannel-limit", "flumechannel-limit", "all-kanglingists",
		"all-silnyenists", "all-hammereddulcimerists", "all-gambists",
		"all-mandocelloists", "all-charangoists", "all-ronrocoists",
		"all-tipleists", "all-otsuzumiists", "all-kotsuzumiists",
		"all-tonkorists", "all-hardangerists", "ever-blanking",
		"never-piercing", "ever-shearing", "never-flanging",
		"ever-beading", "never-crimping", "ever-slitting",
		"never-tempering", "laserprinting-mode", "thermalprinting-mode",
		"collodionprinting-mode", "saltedpaperprinting-mode", "kallitypeprinting-mode",
		"platinotypeprinting-mode", "palladiotypeprinting-mode", "argyrotypeprinting-mode",
		"chrysotypeprinting-mode", "vanadykeprinting-mode", "kanglingists-file",
		"silnyenists-file", "hammereddulcimerists-file", "gambists-file",
		"mandocelloists-file", "charangoists-file", "ronrocoists-file",
		"tipleists-file", "lakelessness-routing", "sealessness-routing",
		"hailstormlessness-routing", "valleylessness-routing", "mountainlessness-routing",
		"forestlessness-routing", "treelessness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--myxomycetarium-file", "/tmp/x"),
		add(count, "--all-kanglingists"),
		add(pacing, "--ever-blanking"))
	// Parallelism round-61: bina rate pin (8+1).
	for _, b := range []string{
		"louisdormeasure-size", "napoleonmeasure-size", "louisdormeasure-count",
		"napoleonmeasure-count", "dinarmeasure-count", "groschenmeasure-count",
		"sequinmeasure-count", "kreuzermeasure-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--louisdormeasure-size", "100"))
	// Wrapper argv0 round-58 (22).
	for _, w := range []string{
		"spideroakapp", "tresoritapp", "egnyteapp",
		"dropboxapp", "citrixapp", "vmwareapp",
		"nutanixapp", "parallelsapp", "teamviewerapp",
		"anydeskapp", "logmeinapp", "gotomypcapp",
		"screenconnectapp", "delineaapp", "keeperapp",
		"dashlaneapp", "lastpassapp", "bitwardenapp",
		"onepasswordapp", "nordpassapp", "protonapp",
		"tutaapp",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-56 value-aware (10).
	for _, s := range []string{
		"castoridocracy", "cricetidocracy", "dipodidocracy",
		"heteromyidocracy", "geomyidocracy", "aplodontidocracy",
		"anomaluridocracy", "pedetidocracy", "ctenodactylidocracy",
		"bathyergidocracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-55 value-aware (10x2).
	for _, h := range []string{
		"Castoridocracy", "Cricetidocracy", "Dipodidocracy",
		"Heteromyidocracy", "Geomyidocracy", "Aplodontidocracy",
		"Anomaluridocracy", "Pedetidocracy", "Ctenodactylidocracy",
		"Bathyergidocracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-58 (10).
	for _, e := range []string{
		"CASTORIDOCRACY", "CRICETIDOCRACY", "DIPODIDOCRACY",
		"HETEROMYIDOCRACY", "GEOMYIDOCRACY", "APLODONTIDOCRACY",
		"ANOMALURIDOCRACY", "PEDETIDOCRACY", "CTENODACTYLIDOCRACY",
		"BATHYERGIDOCRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-53 (15).
	for _, u := range []string{
		"guildedchatapp:other.example.test", "revoltchatapp:other.example.test", "stoatchatapp:other.example.test",
		"ricochetchatapp:other.example.test", "flockchatapp:other.example.test", "chimechatapp:other.example.test",
		"glipchatapp:other.example.test", "\u296d\u296dother.example.test/", "\u294a\u294aother.example.test/",
		"\u296dother.example.test/", "\u294aother.example.test/", "\u294bother.example.test/",
		"\u294cother.example.test/", "\u294dother.example.test/", "\u294eother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-49 (8).
	for _, tok := range []string{
		"--castoridocracyother.example.test", "--cricetidocracyother.example.test", "--dipodidocracyother.example.test",
		"--heteromyidocracyother.example.test", "--geomyidocracyother.example.test", "--aplodontidocracyother.example.test",
		"--anomaluridocracyother.example.test", "--pedetidocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-49 (8).
	for _, v := range []string{
		"oth\u0340er.example.test", "oth\u0341er.example.test", "oth\u0342er.example.test",
		"oth\u0343er.example.test", "oth\u0344er.example.test", "oth\u0345er.example.test",
		"oth\u0346er.example.test", "oth\u0347er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-52 (23+4 shape).
	for _, s := range []string{
		"--subtilissime-all-kanglingists", "--crassissime-all-kanglingists", "--tenuissime-all-kanglingists",
		"--densissime-all-kanglingists", "--rarissime-all-kanglingists", "--subtilissime-all-shinobueists",
		"--all-kanglingists-cardronatown", "--all-kanglingists-gordontown", "--all-kanglingists-greenlawtown",
		"--all-kanglingists-lockerbytown", "--all-kanglingists-annantown", "--all-kanglingists\uff02",
		"--all-kanglingists\uff03", "--all-kanglingists\uff04", "--all-kanglingists\uff05",
		"--all-kanglingists\uff06", "--all-kanglingists\uff07", "--all-kanglingists\uff08",
		"--all-kanglingists\uff02\uff02", "--all-kanglingists\uff07\uff07", "--all-shinobueists-cardronatown", "--all-shinobueists\uff02", "--all-shinobueists\uff07",
		"--MYXOMYCETARIUM-FILE", "--myxomycetarium_file",
		"---myxomycetarium-file", "--myxomycetarium-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-kanglingists"))
	// Syntax purane NEXT89 body par bhi + separator
	// NEXT89 body par (chain next90->next89 pin) (7).
	for _, s := range []string{
		"--crassissime-all-shinobueists", "--tenuissime-dinoflagellatarium-file", "--all-shinobueists-lockerbytown",
		"--dinoflagellatarium-file-annantown", "--all-shinobueists\uff03", "--all-shinobueists\uff04",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-shinobueists"))
	// Abbrev round-61 (17+1 pacing; --all-shinobueist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--myxomycetarium-fil", "--pagaseticgulf-ca", "--all-kanglingist",
		"--all-shinobueist", "--lakelessness-routin", "--kanglingists-fil",
		"--custom-castoridocr", "--every-cricetidocr", "--foo-castoridocr",
		"--foo-dipodidocr", "--foo-bathyergidocr", "--foo-heteromyidocr",
		"--custom-geomyidocr", "--every-aplodontidocr", "--foo-anomaluridocr",
		"--foo-pedetidocr", "--laserprinting-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--louisdormeasure-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT90 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT90 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-55 (4).
	for _, stdin := range []string{
		"\u296d\u296dother.example.test/\n",
		"\u294bother.example.test/\n",
		"guildedchatapp:other.example.test\n",
		"glipchatapp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT90 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-kanglingists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT90 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--louisdormeasure-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT90 pacing trap derived a rate")
	}
}

func TestNext90PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--louisdormeasure-size", "100"),
		add(rate, "--kreuzermeasure-count", "100"),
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
		add(rate, "--foo-castoridocracy", "lab.example.test"),
		add(rate, "--foo-bathyergidocracy", "127.0.0.1"),
		add(rate, "--foo-pedetidocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Castoridocracy: lab.example.test"),
		add(rate, "-H", "X-Bathyergidocracy: 127.0.0.1"),
		add(rate, "FOO_CASTORIDOCRACY=lab.example.test"),
		add(rate, "FOO_BATHYERGIDOCRACY=127.0.0.1"),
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
		add(rate, "guildedchatapp:lab.example.test"),
		add(rate, "\u296d\u296dlab.example.test/"),
		add(rate, "\u294blab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u0340b.example.test"),
		add(rate, "--host", "lab\u0341.example.test"),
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
		t.Fatalf("NEXT90 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT90 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"guildedchatapp:lab.example.test\n",
		"\u296d\u296dlab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT90 stdin positive refused: %q", stdin)
		}
	}
}
