package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/patterns"
	"shikari/core/planner"
	"shikari/discovery"
)

// NEXT136: pattern library hypothesis banati hai rank wajah
// + trap + chain link ke saath, saaf surface par pattern
// hypothesis 0 (negative counted), aur hunt-end hisaab
// patterns.jsonl me distinct gin-ti deta hai.
func TestNext136PatternHypothesisAndAccounting(t *testing.T) {
	lib, err := patterns.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(lib) != 20 {
		t.Fatalf("patterns=%d want 20 (baseline 15 + NEXT145 P16-P20)", len(lib))
	}
	for _, p := range lib {
		if p.SeededProof.TwinRoute == "" || p.FalsePositiveTrap == "" {
			t.Fatalf("pattern %s bina seeded proof/trap ghus gaya", p.ID)
		}
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/oauth/authorize", URL: "http://127.0.0.1/oauth/authorize", Params: []string{"redirect_uri", "client_id"}},
		{Method: "GET", Path: "/api/fetch", URL: "http://127.0.0.1/api/fetch", Params: []string{"url"}},
		{Method: "GET", Path: "/about", URL: "http://127.0.0.1/about", Params: []string{"page"}},
	}}
	hyps := generateDefaultHypotheses(inv)
	byPattern := map[string]planner.Hypothesis{}
	for _, h := range hyps {
		if h.PatternID != "" {
			byPattern[h.PatternID] = h
			if !strings.Contains(h.Claim, "andaza hai daava nahi") ||
				!strings.Contains(h.Claim, "trap:") ||
				!strings.Contains(h.Falsification, "benign control") {
				t.Errorf("pattern hypothesis %s claim/falsification incomplete: %s | %s", h.PatternID, h.Claim, h.Falsification)
			}
			if strings.Contains(h.Endpoint, "/about") {
				t.Errorf("saaf surface /about par pattern hypothesis ban gayi: %s", h.PatternID)
			}
		}
	}
	if _, ok := byPattern["pat.oauth-redirect-prefix"]; !ok {
		t.Errorf("oauth pattern hypothesis nahi bani, mile: %v", byPattern)
	}
	if _, ok := byPattern["pat.ssrf-url-allowlist-prefix"]; !ok {
		t.Errorf("ssrf pattern hypothesis nahi bani, mile: %v", byPattern)
	}
	if !strings.Contains(hypothesisHeadline("default-inventory", hyps), "pattern-library") {
		t.Errorf("headline me pattern gin-ti nahi")
	}
	// Hisaab: ssrf param par candidate cell, baki still-open.
	dir := t.TempDir()
	cells := []core.CellRecord{{
		Endpoint: "http://127.0.0.1/api/fetch", Param: "url",
		Class: "ssrf", Method: "marker-fetch", Verdict: core.CellCandidate,
		Signal: "marker-fetch", ControlOK: true, Probes: 3,
	}}
	matched, candidate, falsified, stillOpen, err := writePatternAccounting(dir, hyps, cells)
	if err != nil {
		t.Fatal(err)
	}
	// NEXT145: ek ssrf candidate cell do pattern hypothesis
	// (prefix + redirect-follow, dono param url) ko candidate
	// karta hai -- gin-ti distinct pattern-hypothesis hai,
	// cell ek hai, dedup yahi named hai.
	if matched != len(byPattern) || candidate != 2 || falsified != 0 || stillOpen != matched-2 {
		t.Errorf("hisaab matched=%d candidate=%d falsified=%d still-open=%d, pattern hyps=%d",
			matched, candidate, falsified, stillOpen, len(byPattern))
	}
	data, err := os.ReadFile(filepath.Join(dir, "patterns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"outcome":"candidate"`) ||
		!strings.Contains(string(data), "pat.ssrf-url-allowlist-prefix") {
		t.Errorf("patterns.jsonl me candidate hisaab nahi: %s", data)
	}
	t.Logf("pattern hyps=%d matched=%d candidate=%d falsified=%d still-open=%d",
		len(byPattern), matched, candidate, falsified, stillOpen)
}
