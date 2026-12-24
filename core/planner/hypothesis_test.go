package planner

import (
	"strings"
	"testing"

	"shikari/core/flow"
	"shikari/core/intercept"
)

// fixtureInventory is three recorded requests: an
// authenticated id-like GET, an authenticated state-changing
// POST, and an unauthenticated free-text GET.
func fixtureInventory() []*intercept.RecordedRequest {
	return []*intercept.RecordedRequest{
		{
			ID: "req-1", Method: "GET", URL: "http://127.0.0.1/api/user/123",
			Host: "127.0.0.1", Path: "/api/user/123",
			AuthType: "cookie", AuthRequired: true,
			ParamClasses: map[string]string{"id": "id-like", "q": "free-text"},
			Body:         intercept.ParsedBody{Kind: "json", JSON: map[string]any{"id": "123"}},
		},
		{
			ID: "req-2", Method: "POST", URL: "http://127.0.0.1/api/order",
			Host: "127.0.0.1", Path: "/api/order",
			AuthType: "cookie", AuthRequired: true, StateChanging: true,
			ParamClasses: map[string]string{"item": "free-text"},
			Body:         intercept.ParsedBody{Kind: "json", JSON: map[string]any{"item": "x"}},
		},
		{
			ID: "req-3", Method: "GET", URL: "http://127.0.0.1/page",
			Host: "127.0.0.1", Path: "/page",
			AuthType: "none", AuthRequired: false,
			ParamClasses: map[string]string{"q": "free-text"},
		},
	}
}

func TestGenerateAuthzAboveInjection(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	if len(hyps) == 0 {
		t.Fatal("Generate returned no hypotheses for the fixture inventory")
	}
	// The first hypothesis must be authz (payoff 1): an
	// endpoint with id-like params + auth yields an authz
	// hypothesis ranked ABOVE the injection hypothesis for
	// the free-text param on the same endpoint.
	first := hyps[0]
	if first.Class != ClassAuthz || first.PayoffRank != PayoffAuthz || first.Engine != EngineR2 {
		t.Fatalf("first hypothesis = %+v, want class authz payoff 1 engine r2", first)
	}
	if first.Endpoint != "GET /api/user/123" || first.Param != "id" {
		t.Fatalf("first hypothesis endpoint/param = %q/%q, want GET /api/user/123/id", first.Endpoint, first.Param)
	}
	// The injection hypothesis for the same endpoint's
	// free-text param must come after it.
	authzIdx, injIdx := -1, -1
	for i, h := range hyps {
		if h.Endpoint == "GET /api/user/123" && h.Class == ClassAuthz {
			authzIdx = i
		}
		if h.Endpoint == "GET /api/user/123" && h.Class == ClassInjection {
			injIdx = i
		}
	}
	if authzIdx < 0 || injIdx < 0 {
		t.Fatalf("missing authz (%d) or injection (%d) hypothesis for GET /api/user/123", authzIdx, injIdx)
	}
	if authzIdx > injIdx {
		t.Fatalf("authz hypothesis at %d ranks BELOW injection at %d", authzIdx, injIdx)
	}
	// No authz hypothesis for the unauthenticated request:
	// its id-like params (none) aside, it has no auth.
	for _, h := range hyps {
		if h.Endpoint == "GET /page" && h.Class == ClassAuthz {
			t.Fatalf("unauthenticated GET /page must not yield an authz hypothesis: %+v", h)
		}
	}
}

func TestGenerateEveryHypothesisHasFalsification(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	for _, h := range hyps {
		if strings.TrimSpace(h.Falsification) == "" {
			t.Errorf("hypothesis %s (%s %s) has no falsification condition", h.ID, h.Class, h.Endpoint)
		}
		if strings.TrimSpace(h.Claim) == "" {
			t.Errorf("hypothesis %s has no claim", h.ID)
		}
		if h.Status != StatusOpen {
			t.Errorf("hypothesis %s status = %q, want open", h.ID, h.Status)
		}
	}
}

func TestGenerateDeterministicIDs(t *testing.T) {
	a := Generate(fixtureInventory(), nil)
	b := Generate(fixtureInventory(), nil)
	if len(a) != len(b) {
		t.Fatalf("two runs generated %d vs %d hypotheses", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Endpoint != b[i].Endpoint || a[i].Class != b[i].Class {
			t.Fatalf("run %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
	// IDs are the seeded hash of endpoint+class+param.
	want := HypothesisID("GET /api/user/123", ClassAuthz, "id")
	found := false
	for _, h := range a {
		if h.ID == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("deterministic id %s not found in generated list", want)
	}
}

func TestGenerateFlowLogicAndRace(t *testing.T) {
	flows := []flow.Flow{{
		FlowID: "flow-1", SessionID: "run-1", LearnedFrom: "traffic",
		Steps: []flow.Step{{RequestID: "req-2", Method: "POST", Path: "/api/order", StateChanging: true}},
	}}
	hyps := Generate(fixtureInventory(), flows)
	var logic, race bool
	for _, h := range hyps {
		if h.Endpoint == "POST /api/order" && h.Class == ClassLogic {
			logic = true
			if h.Engine != EngineR3 || h.PayoffRank != PayoffLogic {
				t.Errorf("logic hypothesis engine/payoff = %s/%d, want r3/3", h.Engine, h.PayoffRank)
			}
		}
		if h.Endpoint == "POST /api/order" && h.Class == ClassRace {
			race = true
			if h.Engine != EngineR5 || h.PayoffRank != PayoffRace {
				t.Errorf("race hypothesis engine/payoff = %s/%d, want r5/5", h.Engine, h.PayoffRank)
			}
		}
	}
	if !logic {
		t.Error("state-changing endpoint in a learned flow must yield a business-logic hypothesis")
	}
	if !race {
		t.Error("state-changing endpoint must yield a race hypothesis")
	}
	// Without flows, no logic hypothesis is generated.
	plain := Generate(fixtureInventory(), nil)
	for _, h := range plain {
		if h.Class == ClassLogic {
			t.Errorf("no-flow generation must not yield a logic hypothesis: %+v", h)
		}
	}
}

func TestGenerateDedupsAcrossRequests(t *testing.T) {
	inv := fixtureInventory()
	// The same request recorded twice must not double the
	// hypotheses: generation dedups by hypothesis id.
	dup := append(append([]*intercept.RecordedRequest{}, inv...), inv[0])
	hyps := Generate(dup, nil)
	seen := map[string]int{}
	for _, h := range hyps {
		seen[h.ID]++
		if seen[h.ID] > 1 {
			t.Fatalf("hypothesis %s generated twice", h.ID)
		}
	}
	if len(hyps) != len(Generate(inv, nil)) {
		t.Fatalf("duplicated inventory changed the hypothesis count: %d vs %d", len(hyps), len(Generate(inv, nil)))
	}
}

func TestCloseHypothesisAndOpenFilter(t *testing.T) {
	h := Hypothesis{ID: "hyp-test", Status: StatusOpen, Falsification: "account B gets 403"}
	if err := CloseHypothesis(&h, "bogus", "x"); err == nil {
		t.Fatal("CloseHypothesis must refuse an unknown status")
	}
	if err := CloseHypothesis(&h, StatusFalsified, "account B got 403 on the same object"); err != nil {
		t.Fatalf("CloseHypothesis falsified: %v", err)
	}
	if h.Status != StatusFalsified || h.CloseReason == "" {
		t.Fatalf("closed hypothesis = %+v, want falsified with a reason", h)
	}
	// A falsified hypothesis does NOT appear as open.
	hyps := []Hypothesis{h, {ID: "hyp-open", Status: StatusOpen}}
	open := OpenHypotheses(hyps)
	if len(open) != 1 || open[0].ID != "hyp-open" {
		t.Fatalf("OpenHypotheses = %v, want only hyp-open", open)
	}
}
