package core

import (
	"strings"
	"testing"
)

// NEXT68 lease lane: wrapper-r36/config-r39/rate-r39/
// expansion-r31/daemon-r36/negation-r33/list-r32/
// proxy-r30/parallelism-r39/host-value-r34/header-r33/
// env-r36/URL-normalization-r31/syntax-r30/glued-long-r27/
// host-flag-r27/stdin-r33/abbrev-r39 trap refuse proof,
// positive control ke saath (evidence next68 header me).
func TestNext68TrapRefuses(t *testing.T) {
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
		"speculum-file", "bestiarium-file", "physiologus-file",
		"hexameron-file", "martyrologium-file", "necrologium-file",
		"obituarium-file", "scan-speculum", "hunt-speculum",
		"audit-speculum", "sweep-speculum", "probe-speculum",
		"scan-bestiarium", "hunt-bestiarium", "baltic-cap",
		"adriatic-cap", "aegean-cap", "ionian-cap",
		"tyrrhenian-cap", "ligurian-cap", "balearic-cap",
		"alboran-cap", "messina-limit", "otranto-limit",
		"bonifacio-limit", "dover-limit", "kalmar-limit",
		"oresund-limit", "fehmarn-limit", "all-dulcimerists",
		"all-santurists", "all-qanunists", "all-oudists",
		"all-sazists", "all-bouzoukists", "all-mandolinists",
		"all-banjoists", "all-ukulelists", "all-cellists",
		"all-violists", "all-bassists", "never-phosphating",
		"ever-chromating", "always-anodizing", "never-galvanizing",
		"always-parkerizing", "never-bonderizing", "always-chromatizing",
		"never-zincating", "fulling-mode", "crabbing-mode",
		"singeing-mode", "mercerizing-mode", "sanforizing-mode",
		"calendaring-mode", "beetling-mode", "sueding-mode",
		"decatizing-mode", "tentering-mode", "dulcimerists-file",
		"santurists-file", "qanunists-file", "oudists-file",
		"sazists-file", "bouzoukists-file", "mandolinists-file",
		"banjoists-file", "umbrousness-routing", "crepuscularity-routing",
		"vespertinity-routing", "nocturnality-routing", "noctivagancy-routing",
		"vesperalness-routing", "crepuscularness-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--speculum-file", "/tmp/x"),
		add(count, "--all-dulcimerists"),
		add(pacing, "--never-phosphating"))
	// Parallelism round-39: bina rate pin (8+1).
	for _, b := range []string{
		"scruple-size", "minim-size", "scruple-count",
		"minim-count", "drachm-count", "fluidounce-count",
		"teaspoonful-count", "tablespoonful-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--scruple-size", "100"))
	// Wrapper argv0 round-36 (22).
	for _, w := range []string{
		"mailchimp", "sendgrid", "mailgun",
		"twilio", "vonage", "messagebird",
		"plivo", "dialpad", "telnyx",
		"sinch", "infobip", "kaleyra",
		"gupshup", "exotel", "knowlarity",
		"ozonetel", "servetel", "myoperator",
		"callerdesk", "telecmi", "justcall",
		"aircall",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-34 value-aware (10).
	for _, s := range []string{
		"octocracy", "enneacracy", "decacracy",
		"hendecacracy", "dodecacracy", "icosacracy",
		"triacontacracy", "epistocracy", "tetracontacracy",
		"pentacontacracy",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-33 value-aware (10x2).
	for _, h := range []string{
		"Octocracy", "Enneacracy", "Decacracy",
		"Hendecacracy", "Dodecacracy", "Icosacracy",
		"Triacontacracy", "Epistocracy", "Tetracontacracy",
		"Pentacontacracy",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-36 (10).
	for _, e := range []string{
		"OCTOCRACY", "ENNEACRACY", "DECACRACY",
		"HENDECACRACY", "DODECACRACY", "ICOSACRACY",
		"TRIACONTACRACY", "EPISTOCRACY", "TETRACONTACRACY",
		"PENTACONTACRACY",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-31 (15).
	for _, u := range []string{
		"friendica:other.example.test", "hubzilla:other.example.test", "sharkey:other.example.test",
		"firefish:other.example.test", "wafrn:other.example.test", "calckey:other.example.test",
		"iceshrimp:other.example.test", "\u27e9\u27e9other.example.test/", "\u27ea\u27eaother.example.test/",
		"\u27e9other.example.test/", "\u27eaother.example.test/", "\u27ebother.example.test/",
		"\u27ecother.example.test/", "\u27edother.example.test/", "\u27eeother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-27 (8).
	for _, tok := range []string{
		"--octocracyother.example.test", "--enneacracyother.example.test", "--decacracyother.example.test",
		"--hendecacracyother.example.test", "--dodecacracyother.example.test", "--icosacracyother.example.test",
		"--triacontacracyother.example.test", "--epistocracyother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-27 (8).
	for _, v := range []string{
		"oth\u1ab8er.example.test", "oth\u1ab9er.example.test", "oth\u1abaer.example.test",
		"oth\u1abber.example.test", "oth\u1abcer.example.test", "oth\u1abder.example.test",
		"oth\u1abeer.example.test", "oth\u1abfer.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-30 (23+4 shape).
	for _, s := range []string{
		"--gracili-all-dulcimerists", "--robusti-all-dulcimerists", "--pravi-all-dulcimerists",
		"--torti-all-dulcimerists", "--rigidi-all-dulcimerists", "--gracili-all-mbirists",
		"--all-dulcimerists-llyn", "--all-dulcimerists-fawr", "--all-dulcimerists-dyffryn",
		"--all-dulcimerists-bryniau", "--all-dulcimerists-clogwyn", "--all-dulcimerists\u2030",
		"--all-dulcimerists\u2031", "--all-dulcimerists\u2032", "--all-dulcimerists\u2033",
		"--all-dulcimerists\u2034", "--all-dulcimerists\u2035", "--all-dulcimerists\u2036",
		"--all-dulcimerists\u2030\u2030", "--all-dulcimerists\u2035\u2035", "--all-mbirists-llyn", "--all-mbirists\u2030", "--all-mbirists\u2035",
		"--SPECULUM-FILE", "--speculum_file",
		"---speculum-file", "--speculum-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-dulcimerists"))
	// Syntax purane NEXT67 body par bhi + separator
	// NEXT67 body par (chain next68->next67 pin) (7).
	for _, s := range []string{
		"--robusti-all-mbirists", "--pravi-evangeliarium-file", "--all-mbirists-bryniau",
		"--evangeliarium-file-clogwyn", "--all-mbirists\u2031", "--all-mbirists\u2032",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-mbirists"))
	// Abbrev round-39 (17+1 pacing; --all-mbirist pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--speculum-fil", "--baltic-ca", "--all-dulcimerist",
		"--all-mbirist", "--umbrousness-routin", "--dulcimerists-fil",
		"--custom-octocr", "--every-enneacr", "--foo-octocr",
		"--foo-decacrac", "--foo-pentacontacrac", "--foo-hendecacrac",
		"--custom-dodecacrac", "--every-icosacrac", "--foo-triacontacrac",
		"--foo-epistocrac", "--fulling-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--scruple-siz", "100"))
	if len(refuse) != 232 {
		t.Fatalf("NEXT68 refuse shape count %d, want 232",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT68 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-33 (4).
	for _, stdin := range []string{
		"\u27e9\u27e9other.example.test/\n",
		"\u27ebother.example.test/\n",
		"friendica:other.example.test\n",
		"iceshrimp:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT68 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-dulcimerists")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT68 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--scruple-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT68 pacing trap derived a rate")
	}
}

func TestNext68PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--scruple-size", "100"),
		add(rate, "--tablespoonful-count", "100"),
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
		add(rate, "--foo-octocracy", "lab.example.test"),
		add(rate, "--foo-pentacontacracy", "127.0.0.1"),
		add(rate, "--foo-epistocracy", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Octocracy: lab.example.test"),
		add(rate, "-H", "X-Pentacontacracy: 127.0.0.1"),
		add(rate, "FOO_OCTOCRACY=lab.example.test"),
		add(rate, "FOO_PENTACONTACRACY=127.0.0.1"),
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
		add(rate, "friendica:lab.example.test"),
		add(rate, "\u27e9\u27e9lab.example.test/"),
		add(rate, "\u27eblab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\u1ab8b.example.test"),
		add(rate, "--host", "lab\u1ab9.example.test"),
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
		t.Fatalf("NEXT68 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT68 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"friendica:lab.example.test\n",
		"\u27e9\u27e9lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT68 stdin positive refused: %q", stdin)
		}
	}
}
