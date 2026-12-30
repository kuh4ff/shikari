package core

import (
	"strings"
	"testing"
)

// NEXT55 lease lane: wrapper-r23/config-r26/rate-r26/
// expansion-r18/daemon-r23/negation-r20/list-r19/
// proxy-r17/parallelism-r26/host-value-r21/header-r20/
// env-r23/URL-normalization-r18/syntax-r17/glued-long-r14/
// host-flag-r14/stdin-r20/abbrev-r26 trap refuse proof,
// positive control ke saath (evidence next55 header me).
func TestNext55TrapRefuses(t *testing.T) {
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
		"endnote-file", "sidenote-file", "marginalia-file",
		"scholia-file", "gloss-file", "commentary-file",
		"exegesis-file", "scan-endnote", "hunt-endnote",
		"audit-endnote", "sweep-endnote", "probe-endnote",
		"scan-sidenote", "hunt-sidenote", "macroburst-cap",
		"microburst-cap", "downburst-cap", "updraft-cap",
		"downdraft-cap", "backdraft-cap", "emberstorm-cap",
		"ashfall-cap", "macroburst-limit", "microburst-limit",
		"downburst-limit", "updraft-limit", "downdraft-limit",
		"backdraft-limit", "emberstorm-limit", "all-footpads",
		"all-highwaymen", "all-brigands", "all-marauders",
		"all-plunderers", "all-looters", "all-pillagers",
		"all-raiders", "all-invaders", "all-conquerors",
		"all-usurpers", "all-pretenders", "always-humming",
		"ever-buzzing", "never-quiet", "always-restless",
		"ever-moving", "never-still", "ever-throbbing",
		"never-tiring", "mincing-mode", "dicing-mode",
		"chopping-mode", "hacking-mode", "slashing-mode",
		"gouging-mode", "mauling-mode", "battering-mode",
		"pummeling-mode", "clobbering-mode", "footpads-file",
		"highwaymen-file", "brigands-file", "marauders-file",
		"plunderers-file", "looters-file", "pillagers-file",
		"raiders-file", "vespertine-routing", "matutinal-routing",
		"auroral-routing", "umbral-routing", "penumbral-routing",
		"eclipsed-routing", "occulted-routing",
	} {
		refuse = append(refuse, add(rate, "--"+b, "other.example.test"))
	}
	refuse = append(refuse,
		add(pacing, "--endnote-file", "/tmp/x"),
		add(count, "--all-footpads"),
		add(pacing, "--always-humming"))
	// Parallelism round-26: bina rate pin (8+1).
	for _, b := range []string{
		"rundlet-size", "tierce-size", "rundlet-count",
		"tierce-count", "puncheon-count", "growler-count",
		"howler-count", "crowler-count",
	} {
		refuse = append(refuse, add(pacing, "--"+b, "100"))
	}
	refuse = append(refuse, add(count, "--rundlet-size", "100"))
	// Wrapper argv0 round-23 (22).
	for _, w := range []string{
		"ossec", "auditd", "sysdig",
		"tracee", "pixie", "parca",
		"pyroscope", "grafana", "prometheus",
		"mimir", "thanos", "cortex",
		"honeycomb", "datadog", "newrelic",
		"splunk", "kibana", "logstash",
		"fluentd", "alloy", "beyla",
		"otelcol",
	} {
		refuse = append(refuse,
			[]string{w, "-u", url, "-rl", "1"})
	}
	// Host-value round-21 value-aware (10).
	for _, s := range []string{
		"krai", "okrug", "uyezd",
		"volost", "guberniya", "sanjak",
		"vilayet", "eyalet", "pashalik",
		"beylik",
	} {
		refuse = append(refuse, add(rate, "--foo-"+s, "other.example.test"))
	}
	// Header round-20 value-aware (10x2).
	for _, h := range []string{
		"Krai", "Okrug", "Uyezd",
		"Volost", "Guberniya", "Sanjak",
		"Vilayet", "Eyalet", "Pashalik",
		"Beylik",
	} {
		refuse = append(refuse, add(rate, "-H",
			"X-Foo-"+h+": https://other.example.test/x"))
		refuse = append(refuse, add(rate, "-H",
			"X-"+h+": other.example.test"))
	}
	// Env round-23 (10).
	for _, e := range []string{
		"KRAI", "OKRUG", "UYEZD",
		"VOLOST", "GUBERNIYA", "SANJAK",
		"VILAYET", "EYALET", "PASHALIK",
		"BEYLIK",
	} {
		refuse = append(refuse, add(rate,
			"FOO_"+e+"=https://other.example.test/"))
	}
	// URL-host normalization round-18 (15).
	for _, u := range []string{
		"ricochet:other.example.test",
		"simplex:other.example.test",
		"gemini:other.example.test",
		"spartan:other.example.test",
		"matrix:other.example.test",
		"reticulum:other.example.test",
		"meshtastic:other.example.test",
		"\u29e3\u29e3other.example.test/",
		"\u29e2\u29e2other.example.test/",
		"\u29e3other.example.test/",
		"\u29e2other.example.test/",
		"\u29e1other.example.test/",
		"\u29e0other.example.test/",
		"\u29dfother.example.test/",
		"\u29deother.example.test/",
	} {
		refuse = append(refuse, add(rate, u))
	}
	// Glued-long round-14 (8).
	for _, tok := range []string{
		"--kraiother.example.test",
		"--okrugother.example.test",
		"--uyezdother.example.test",
		"--volostother.example.test",
		"--guberniyaother.example.test",
		"--sanjakother.example.test",
		"--vilayetother.example.test",
		"--eyaletother.example.test",
	} {
		refuse = append(refuse, add(rate, tok))
	}
	// Host-flag round-14 (8).
	for _, v := range []string{
		"oth\ufff6er.example.test",
		"oth\ufff7er.example.test",
		"oth\ufff8er.example.test",
		"oth\ufe03er.example.test",
		"oth\ufe04er.example.test",
		"oth\ufe05er.example.test",
		"oth\ufe06er.example.test",
		"oth\ufe07er.example.test",
	} {
		refuse = append(refuse, add(rate, "--host", v))
	}
	// Syntax round-17 (19+4 shape).
	for _, s := range []string{
		"--eu-all-footpads", "--syn-all-footpads",
		"--mis-all-footpads", "--mal-all-footpads",
		"--bene-all-footpads", "--eu-all-strangers",
		"--all-footpads-garth", "--all-footpads-croft",
		"--all-footpads-shieling", "--all-footpads-bothy",
		"--all-footpads-clachan", "--all-footpads*",
		"--all-footpads&", "--all-footpads#",
		"--all-footpads%", "--all-footpads@",
		"--all-footpads$", "--all-footpads**",
		"--all-footpads@@", "--ENDNOTE-FILE",
		"--endnote_file", "---endnote-file",
		"--endnote-file:other.example.test",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-footpads"))
	// Syntax purane NEXT54 body par bhi + separator
	// NEXT54 body par (chain next55->next54 pin) (7).
	for _, s := range []string{
		"--syn-all-strangers", "--mal-codicil-file",
		"--all-strangers-garth", "--codicil-file-croft",
		"--all-strangers*", "--all-strangers&",
	} {
		refuse = append(refuse, add(rate, s, "other.example.test"))
	}
	refuse = append(refuse, add(rate, "--", "all-strangers"))
	// Abbrev round-26 (17+1 pacing; --all-stranger pehle
	// se band tha, probe named, pin yahan bhi; seeded
	// --disable-progress-bar/--skip-dom exact exempt
	// positive me hai).
	for _, s := range []string{
		"--endnote-fil", "--macroburst-ca",
		"--all-footpad", "--all-stranger",
		"--vespertine-routin", "--footpads-fil",
		"--custom-kra", "--every-okr",
		"--foo-kra", "--foo-vol",
		"--foo-uye", "--foo-bey",
		"--custom-san", "--every-vil",
		"--foo-eya", "--foo-bey",
		"--mincing-mod",
	} {
		refuse = append(refuse, add(rate, s, "x"))
	}
	refuse = append(refuse,
		add(pacing, "--rundlet-siz", "100"))
	if len(refuse) != 228 {
		t.Fatalf("NEXT55 refuse shape count %d, want 228",
			len(refuse))
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("NEXT55 trap derived: %q",
				strings.Join(argv, " "))
		}
	}
	// Stdin round-20 (4).
	for _, stdin := range []string{
		"\u29e3\u29e3other.example.test/\n",
		"\u29e1other.example.test/\n",
		"ricochet:other.example.test\n",
		"meshtastic:other.example.test\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); ok {
			t.Errorf("NEXT55 stdin trap derived: %q", stdin)
		}
	}
	// Rewrite pin.
	trapArgv := add(rate, "--all-footpads")
	if out := RewriteArgvRate(trapArgv, 1); strings.Join(out, " ") != strings.Join(trapArgv, " ") {
		t.Errorf("NEXT55 trap argv rewritten: %v", out)
	}
	// Pacing hook pin.
	pacingArgv := add(pacing, "--rundlet-size", "100")
	if _, ok := pacingRateFromArgv("sometool", pacingArgv); ok {
		t.Errorf("NEXT55 pacing trap derived a rate")
	}
}

func TestNext55PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	rate := []string{"nuclei", "-u", url, "-rl", "1"}
	pacing := []string{"sometool", "--delay", "1000", url}
	count := []string{"curl", url}
	add := func(base []string, toks ...string) []string {
		return append(append([]string{}, base...), toks...)
	}
	derive := [][]string{
		rate, pacing, count,
		add(rate, "--rundlet-size", "100"),
		add(rate, "--crowler-count", "100"),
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
		add(rate, "--foo-krai", "lab.example.test"),
		add(rate, "--foo-beylik", "127.0.0.1"),
		add(rate, "--foo-uyezd", "https://lab.example.test/1"),
		add(rate, "-H", "X-Foo-Krai: lab.example.test"),
		add(rate, "-H", "X-Beylik: 127.0.0.1"),
		add(rate, "FOO_KRAI=lab.example.test"),
		add(rate, "FOO_BEYLIK=127.0.0.1"),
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
		add(rate, "ricochet:lab.example.test"),
		add(rate, "\u29e3\u29e3lab.example.test/"),
		add(rate, "\u29e1lab.example.test/"),
		add(rate, "https://other.example.test:0/"),
		add(rate, "--host", "OTHER.EXAMPLE.TEST"),
		add(rate, "--host", "other.example.test."),
		add(rate, "--host", "other.example.test:0443"),
		add(rate, "--host", "other.example.test:080"),
		add(rate, "--host", "127.1"),
		add(rate, "--host", "other.example.test:99999"),
		add(rate, "--host", "other.example.test:0"),
		add(rate, "--host", "la\ufff6b.example.test"),
		add(rate, "--host", "lab\ufe03.example.test"),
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
		t.Fatalf("NEXT55 positive count %d, want 66", len(derive))
	}
	for _, argv := range derive {
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("NEXT55 positive control refused: %q",
				strings.Join(argv, " "))
		}
	}
	for _, stdin := range []string{
		"lab.example.test\n",
		"other.example.test\n",
		"other.example.test:443\n",
		"https://other.example.test\n",
		"ricochet:lab.example.test\n",
		"\u29e3\u29e3lab.example.test/\n",
		" https://other.example.test/\n",
		"8.8.8.8\n",
	} {
		if _, _, ok := BudgetFromArgv(rate, stdin); !ok {
			t.Errorf("NEXT55 stdin positive refused: %q", stdin)
		}
	}
}
