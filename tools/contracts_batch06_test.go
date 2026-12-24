package tools

import (
	"strings"
	"testing"
)

// Batch06 (per-tool program, P069-P080).
func TestBatch06Demoted(t *testing.T) {
	for name, just := range map[string]string{"httpie": JustInfra} {
		c := batch05Contract(t, name)
		if c.FeedsHunt || c.ManualJust != just || c.Trigger != "never-auto" {
			t.Fatalf("%s feeds=%v just=%q trigger=%q", name, c.FeedsHunt, c.ManualJust, c.Trigger)
		}
		if got := ParseToolOutput(c, "api.example.com\n"); len(got) != 0 {
			t.Fatalf("%s manual parsed %d records", name, len(got))
		}
	}
}

func TestBatch06ChaosParser(t *testing.T) {
	c := batch05Contract(t, "chaos")
	if c.ParserKind != "chaos-json" || c.Trigger != "signal" {
		t.Fatalf("chaos kind=%q trigger=%q", c.ParserKind, c.Trigger)
	}
	raw := `{"domain":"example.com","subdomains":["*","*.cfe","api","dev.api","API"]}`
	recs := ParseToolOutput(c, raw)
	hosts := map[string]bool{}
	for _, r := range recs {
		hosts[r.Host] = true
	}
	for _, want := range []string{"example.com", "cfe.example.com", "api.example.com", "dev.api.example.com"} {
		if !hosts[want] {
			t.Fatalf("chaos missing %s in %+v", want, recs)
		}
	}
	if len(recs) != 4 {
		t.Fatalf("chaos recs=%+v want 4 deduped", recs)
	}
}

func TestBatch06GateRateKind(t *testing.T) {
	for _, name := range []string{"github-subdomains", "gitlab-subdomains"} {
		if c := batch05Contract(t, name); c.Trigger != "signal" {
			t.Fatalf("%s trigger=%q want signal", name, c.Trigger)
		}
	}
	if c := batch05Contract(t, "hakrevdns"); !strings.Contains(c.RateFlag, "-t 2") {
		t.Fatalf("hakrevdns rate %q", c.RateFlag)
	}
	for _, name := range []string{"hakip2host", "hakrevdns"} {
		c := batch05Contract(t, name)
		if len(c.Produces) != 1 || c.Produces[0] != KindHost {
			t.Fatalf("%s produces=%v want [host]", name, c.Produces)
		}
	}
}
