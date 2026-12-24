package external

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestWave9NucleiTargetsBeyondRoots(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/", Path: "/"},
		{URL: "https://example.com/api/users?id=1", Path: "/api/users", Kind: "api"},
		{URL: "https://api.example.com/admin", Path: "/admin"},
		{URL: "https://example.com/app.js", Path: "/app.js", Kind: "static"},
	}}
	got := NucleiTargets(inv)
	if len(got) != 4 { // 2 roots + 2 endpoints, static excluded
		t.Fatalf("nuclei targets %v", got)
	}
}

func TestWave9DalfoxCrossConfirm(t *testing.T) {
	dal := core.Candidate{Module: "tools_dalfox", URL: "https://example.com/s?q=1",
		Proof: "payload-ref=dalfox:abc param=q | dalfox reflected XSS"}
	if DalfoxCrossConfirmed(dal, []core.Candidate{dal}) {
		t.Fatal("reflection alone must not confirm")
	}
	h16 := core.Candidate{Module: "h16_payload", URL: "https://example.com/s?q=1",
		Proof: "scenario=reflected param=q executable context"}
	if !DalfoxCrossConfirmed(dal, []core.Candidate{dal, h16}) {
		t.Fatal("h16 scenario same param must cross-confirm dalfox")
	}
	ver := dal
	ver.Proof = "param=q | dalfox verified XSS"
	if !DalfoxCrossConfirmed(ver, nil) {
		t.Fatal("dalfox verified must confirm")
	}
}
