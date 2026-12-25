package tools

// Lease next4 lane (25 Dec 2026): concurrency pins
// (gxss/airixss/hakip2host explicit 1, vendor default
// parallel tha) + sslyze renegotiation variant argv.
// Bounded-stdin cover derivation me hai; argv shape yahan
// pin hai, gate/approve/manual bilkul untouched.

import "testing"

func TestLeaseNext4ArgvRedesigns(t *testing.T) {
	cases := map[string]string{
		"gxss.f1-chunked-reflection-flow":          "gxss -p Gxss -c 1 -o staged/out.json",
		"airixss.f1-single-param-exact-flow":       "airixss -payload confirm(1) -c 1 -s",
		"hakip2host.f1-ptr-tls-san-cn":             "hakip2host -t 1",
		"hakrawler.f1-fast-link-crawl-depth":       "hakrawler -u -t 1 -d 1 -timeout 30 -size 1024",
		"jsleak.f1-regex-secret-link-scan":         "jsleak -pattern staged/words.txt -json staged/out.json -timeout 10",
		"sslyze.f3-client-cert-renegotiation-flow": "sslyze --quiet --json_out staged/out.json --slow_connection --reneg lab.example.test:443",
		// Full shape named hi raha (606 connection lab).
		"sslyze.f1-json-flow":                   "sslyze --quiet --json_out staged/out.json --slow_connection --certinfo --sslv3 --tlsv1 --tlsv1_1 --tlsv1_2 --tlsv1_3 --heartbleed lab.example.test:443",
		"sslyze.f2-mozilla-config-verdict-flow": "sslyze --quiet --json_out staged/out.json --slow_connection --certinfo --sslv3 --tlsv1 --tlsv1_1 --tlsv1_2 --tlsv1_3 --heartbleed lab.example.test:443",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	// Gates unchanged: approve classes pehle jitne hi.
	reg := SeedFlowRegistry()
	gates := map[string]string{
		"gxss.f1-chunked-reflection-flow":          "approve:payloads",
		"airixss.f1-single-param-exact-flow":       "approve:payloads",
		"hakip2host.f1-ptr-tls-san-cn":             "auto",
		"hakrawler.f1-fast-link-crawl-depth":       "auto",
		"jsleak.f1-regex-secret-link-scan":         "auto",
		"sslyze.f3-client-cert-renegotiation-flow": "auto",
	}
	for id, want := range gates {
		_, f := flowByID(t, reg, id)
		if f.Gate != want {
			t.Errorf("%s gate=%q, want %q (unchanged)", id, f.Gate, want)
		}
	}
}
