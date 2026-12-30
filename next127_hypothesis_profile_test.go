package main

// NEXT127: hypothesis wajah profile-aware + rank profile score
// se (payoff band ke andar), logic hypothesis amount+pay-verb+
// auth combo par, search wajah me reflection-unknown named
// (live enrichment charan B daava nahi).

import (
	"strings"
	"testing"

	"shikari/core/planner"
	"shikari/discovery"
)

func TestNext127HypothesisProfileAwareRank(t *testing.T) {
	inv := discovery.Inventory{Target: "example.test", Endpoints: []discovery.Endpoint{
		// Alphabetically pehle, par profile kamzor: object-id,
		// auth-unknown, koi financial sibling nahi.
		{Method: "GET", Path: "/api/aaa", URL: "https://example.test/api/aaa?user_id=1",
			Params: []string{"user_id"}, Kind: "api"},
		// Alphabetically baad me, profile majboot: object-id +
		// financial + auth-required + test-a/test-b pair.
		{Method: "GET", Path: "/api/zzz/orders", URL: "https://example.test/api/zzz/orders?order_id=1&amount=2",
			Params: []string{"order_id", "amount"}, Kind: "api", Auth: true,
			AuthRoles: []string{"test-a", "test-b"}},
		{Method: "POST", Path: "/api/pay", URL: "https://example.test/api/pay",
			JSONFields: []string{"amount"}, Kind: "api", Auth: true},
		{Method: "GET", Path: "/search", URL: "https://example.test/search?q=x",
			Params: []string{"q"}, Kind: "route"},
		{Method: "GET", Path: "/cb", URL: "https://example.test/cb?token=x&next=/",
			Params: []string{"token", "next"}, Kind: "route"},
	}}
	hyps := generateDefaultHypotheses(inv)
	if len(hyps) == 0 {
		t.Fatal("hypotheses 0")
	}
	// Authz band ke andar profile score jeeta: zzz pehle.
	if hyps[0].Class != planner.ClassAuthz || !strings.Contains(hyps[0].Endpoint, "/api/zzz/orders") {
		t.Fatalf("pehli hypothesis profile-majboot authz nahi: %+v", hyps[0])
	}
	if hyps[0].ProfileScore <= 0 || len(hyps[0].ProfileReasons) == 0 {
		t.Fatalf("profile score/wajah journal me nahi: %+v", hyps[0])
	}
	for _, want := range []string{"profile-score", "combo:object-id+financial", "auth-pair"} {
		if !strings.Contains(hyps[0].Claim, want) {
			t.Errorf("authz claim wajah me %q nahi: %s", want, hyps[0].Claim)
		}
	}
	var logic, search, redirect *planner.Hypothesis
	for i := range hyps {
		h := &hyps[i]
		if h.Param == "token" {
			t.Fatalf("secret param par hypothesis (spray): %+v", *h)
		}
		switch {
		case h.Class == planner.ClassLogic:
			logic = h
		case h.Param == "q":
			search = h
		case h.Param == "next":
			redirect = h
		}
	}
	if logic == nil {
		t.Fatal("amount+pay-verb+auth par logic hypothesis nahi bani")
	}
	if logic.PayoffRank != planner.PayoffLogic || !strings.Contains(logic.Claim, "combo:amount+pay-verb+auth") {
		t.Errorf("logic hypothesis galat: %+v", *logic)
	}
	// Logic (payoff 3) race (payoff 5) se pehle.
	logicIdx, raceIdx := -1, -1
	for i, h := range hyps {
		if h.Class == planner.ClassLogic && logicIdx < 0 {
			logicIdx = i
		}
		if h.Class == planner.ClassRace && raceIdx < 0 {
			raceIdx = i
		}
	}
	if raceIdx >= 0 && logicIdx > raceIdx {
		t.Errorf("logic %d race %d ke baad -- payoff kram toota", logicIdx, raceIdx)
	}
	if search == nil || !strings.Contains(search.Claim, "reflection-unknown-offline") {
		t.Errorf("search wajah me reflection-unknown named nahi: %+v", search)
	}
	if redirect == nil || !strings.Contains(redirect.Claim, "fetch-vs-redirect-unknown-offline") {
		t.Errorf("url wajah me fetch-vs-redirect-unknown named nahi: %+v", redirect)
	}
	// Path-id surface: profile path param {id} authz
	// hypothesis banata hai (query param na ho tab bhi).
	pathHyps := generateDefaultHypotheses(discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/orders/123", URL: "https://example.test/api/orders/123",
			Kind: "api", Auth: true, AuthRoles: []string{"test-a", "test-b"}},
	}})
	foundPath := false
	for _, h := range pathHyps {
		if h.Class == planner.ClassAuthz && h.Param == "id" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Errorf("path-id authz hypothesis nahi bani: %+v", pathHyps)
	}
	// Deterministic kram.
	again := generateDefaultHypotheses(inv)
	if len(again) != len(hyps) {
		t.Fatalf("determinism gin-ti %d vs %d", len(hyps), len(again))
	}
	for i := range hyps {
		if hyps[i].ID != again[i].ID || hyps[i].ProfileScore != again[i].ProfileScore {
			t.Fatalf("determinism kram/score badla %d", i)
		}
	}
}
