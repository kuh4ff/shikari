package discovery

// NEXT141 (a3): enrichOne best-owner selection — denied
// baseline pehle, owner 200 baad me; boundary phir bhi fire.

import (
	"testing"

	"shikari/core"
)

func TestNext141EnrichBestOwnerAfterDeniedBaseline(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{{Method: "GET", URL: "http://h/api/deal/123", Path: "/api/deal/123"}}}
	profiles, _ := BuildProfiles(inv)
	obs := []core.ProfileObservation{
		// Reverse pair: peer baseline denied pehle aaya.
		{Target: "http://h/api/deal/123", Role: "peer", Kind: "baseline", Status: 403,
			ContentType: "application/json", Body: `{"error":"forbidden"}`},
		{Target: "http://h/api/deal/123", Role: "anon", Kind: "baseline", Status: 403,
			ContentType: "application/json", Body: `{"error":"forbidden"}`},
		{Target: "http://h/api/deal/123", Role: "owner", Kind: "baseline", Status: 200,
			ContentType: "application/json", Body: `{"id":123,"owner":"a","amount":5}`},
	}
	enriched := EnrichProfiles(profiles, obs)
	if len(enriched) != 1 || enriched[0].AuthState != "auth-required" {
		t.Fatalf("denied-first-then-ok boundary=%+v want auth-required", enriched)
	}
	// Mixed bhi: anon chhota, denied peer, owner bada.
	obs[1].Status = 200
	obs[1].Body = `{"id":123}`
	enriched = EnrichProfiles(profiles, obs)
	if len(enriched) != 1 || enriched[0].AuthState != "mixed" {
		t.Fatalf("denied-first mixed=%+v want mixed", enriched)
	}
}
