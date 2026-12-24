package tools

import (
	"strings"
	"testing"
)

// Batch07 P081-P092: demotions, rate-flag corrections, signal
// triggers, generic JSONL shapes (live lab 16 Dec).
func TestBatch07Demotions(t *testing.T) {
	all, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	cen, err := ValidateContracts(all)
	if err != nil {
		t.Fatal(err)
	}
	if cen.Total != 152 || cen.Distinct != 152 || cen.FeedsHunt != 111 || cen.Manual != 41 || cen.Unlabelled != 0 {
		t.Fatalf("census %+v want 152 feeds111 manual41 (batch08 + concurrent batch12-16 lane) (batch08 cvemap/cut-cdn MANUAL:superseded) unlabelled0", cen)
	}
}

func TestBatch07RateAndSignal(t *testing.T) {
	wantRate := map[string]string{
		"shuffledns": "-t 100", "sdlookup": "-c 2",
		"cdncheck": "-t 2", "asnmap": "-t 2",
		"dnsx": "-rl {budget}", "httpx": "-rl {budget}", "naabu": "-rate {budget}",
	}
	for name, frag := range wantRate {
		c, ok, _ := ContractByName(name)
		if !ok || !strings.Contains(c.RateFlag, frag) {
			t.Fatalf("%s rate=%q want contains %q", name, c.RateFlag, frag)
		}
		if strings.Contains(c.RateFlag, "--bandwidth") || c.RateFlag == "-r {budget}" {
			t.Fatalf("%s rate flag is the pre-batch07 wrong flag: %q", name, c.RateFlag)
		}
	}
	for _, name := range []string{"shuffledns", "sdlookup", "asnmap", "sigsubs", "subEX"} {
		c, ok, _ := ContractByName(name)
		if !ok || c.Trigger != "signal" {
			t.Fatalf("%s trigger=%q want signal", name, c.Trigger)
		}
	}
}

func TestBatch07JSONLShapes(t *testing.T) {
	cases := []struct {
		tool, raw, kind string
		n               int
	}{
		{"naabu", "{\"ip\":\"127.0.0.1\",\"port\":18099,\"protocol\":\"tcp\",\"tls\":false}\n", KindService, 1},
		{"sdlookup", "{\"ip\":\"192.0.2.1\",\"hostnames\":[\"api.example.com\",\"www.example.com\"]}\n", KindHost, 2},
		{"sdlookup", "{\"detail\":\"No information available\"}\n", KindHost, 0},
		{"cdncheck", "{\"host\":\"api.example.com\",\"cdn\":\"cloudflare\",\"cloud\":\"aws\"}\n", KindTech, 1},
		{"asnmap", "{\"asn\":\"AS64500\",\"as_range\":[\"192.0.2.0/24\",\"198.51.100.0/24\"]}\n", KindContext, 2},
		{"httpx", "{\"host\":\"api.example.com\",\"url\":\"https://api.example.com/\",\"tech\":[\"nginx\"],\"status_code\":200}\n", KindTech, 1},
		{"dnsx", "{\"host\":\"api.example.com\",\"a\":[\"192.0.2.1\"]}\n", KindHost, 1},
	}
	for _, tc := range cases {
		c, ok, _ := ContractByName(tc.tool)
		if !ok {
			t.Fatalf("%s no contract", tc.tool)
		}
		recs := ParseToolOutput(c, tc.raw)
		n := 0
		for _, r := range recs {
			if r.Kind == tc.kind {
				n++
			}
		}
		if n != tc.n {
			t.Fatalf("%s kind %s records=%d want %d (all %+v)", tc.tool, tc.kind, n, tc.n, recs)
		}
	}
}
