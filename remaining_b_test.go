package main

import (
	"testing"

	"shikari/core"
)

func TestRemainingBH12DuplicateMatch(t *testing.T) {
	prev := []core.Candidate{
		{ID: "EV-OLD-1", Module: "h13_cache", URL: "https://X.example:443/api/deal/123/?q=payload1"},
		{ID: "EV-OLD-2", Module: "bc_csv-injection", URL: "https://x.example/export"},
	}
	// Normalised: host case, default port, trailing slash, id
	// template, query value blanked; family h13_payload ~ h13_cache.
	strength, id := h12DuplicateMatch(core.Candidate{Module: "h13_payload", URL: "https://x.example/api/deal/456?q=other"}, prev)
	if strength != "family" || id != "EV-OLD-1" {
		t.Fatalf("want family/EV-OLD-1, got %s %s", strength, id)
	}
	strength, _ = h12DuplicateMatch(core.Candidate{Module: "bc_csv-injection", URL: "https://x.example/export"}, prev)
	if strength != "exact" {
		t.Fatalf("want exact, got %s", strength)
	}
	if s, _ := h12DuplicateMatch(core.Candidate{Module: "bc_csv-injection", URL: "https://x.example/other"}, prev); s != "" {
		t.Fatalf("distinct URL must not match, got %s", s)
	}
}
