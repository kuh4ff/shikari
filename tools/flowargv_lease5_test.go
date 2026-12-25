package tools

// Lease next5 lane (26 Dec 2026): zaproxy ratelimit
// config argv (5 flows, gates unchanged -- f2/f4
// approve:exploit hi) + gowitness f1 bounded-stdin argv.

import "testing"

func TestLeaseNext5ArgvRedesigns(t *testing.T) {
	zap := "zaproxy -cmd -config scanner.threadPerHost=1" +
		" -config network.ratelimit.rules.rule.description=shikari" +
		" -config network.ratelimit.rules.rule.enabled=true" +
		" -config network.ratelimit.rules.rule.matchString=lab.example.test" +
		" -config network.ratelimit.rules.rule.matchRegex=false" +
		" -config network.ratelimit.rules.rule.requestsPerSecond=5" +
		" -quickurl https://lab.example.test -quickout staged/out.json"
	cases := map[string]string{
		"zaproxy.f1-baseline-passive":                   zap,
		"zaproxy.f2-api-scan":                           zap,
		"zaproxy.f3-authenticated-automation-framework": zap,
		"zaproxy.f4-active-scan-policy-tuned":           zap,
		"zaproxy.f5-ajax-spider-spa-flow":               zap,
		"gowitness.f1-screenshot-live-in-scope":         "gowitness scan file -f - --screenshot-path staged/out.json --threads 1",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	// Gates unchanged: lease cover approve unlock nahi karta.
	reg := SeedFlowRegistry()
	gates := map[string]string{
		"zaproxy.f1-baseline-passive":                   "auto",
		"zaproxy.f2-api-scan":                           "approve:exploit",
		"zaproxy.f3-authenticated-automation-framework": "auto",
		"zaproxy.f4-active-scan-policy-tuned":           "approve:exploit",
		"zaproxy.f5-ajax-spider-spa-flow":               "auto",
		"gowitness.f1-screenshot-live-in-scope":         "auto",
	}
	for id, want := range gates {
		_, f := flowByID(t, reg, id)
		if f.Gate != want {
			t.Errorf("%s gate=%q, want %q (unchanged)", id, f.Gate, want)
		}
	}
}
