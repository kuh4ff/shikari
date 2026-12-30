package main

// NEXT144 GraphQL field hypothesis + journal reconcile +
// P14 static-JS match flow tests (design §5 naam).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/planner"
	"shikari/discovery"
)

func next144GQLInventory() discovery.Inventory {
	return discovery.Inventory{Endpoints: []discovery.Endpoint{{
		Subdomain: "127.0.0.1", Method: "POST", Path: "/api/graphql",
		URL: "http://127.0.0.1/api/graphql", Protocol: "graphql", Kind: "api", Auth: true,
		GraphQLFields: []discovery.GraphQLField{
			{Name: "user", Kind: "QUERY", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "id", Type: "ID!", Required: true}}},
			{Name: "updateOrder", Kind: "MUTATION", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "id", Type: "ID!"}}},
			{Name: "fetchPreview", Kind: "QUERY", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "url", Type: "String"}}},
			{Name: "search", Kind: "QUERY", Source: "graphql-sdl",
				Args: []discovery.GraphQLArg{{Name: "q", Type: "String"}}},
			{Name: "payNow", Kind: "MUTATION", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "amount", Type: "Int"}}},
			{Name: "updateProfile", Kind: "MUTATION", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "role", Type: "String"}}},
			{Name: "deleteUser", Kind: "MUTATION", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "id", Type: "ID!"}}},
			{Name: "node", Kind: "QUERY", Source: "graphql-introspection",
				Args: []discovery.GraphQLArg{{Name: "secretToken", Type: "String"}}},
			{Name: "legacyUser", Kind: "QUERY", Source: "graphql-introspection", Deprecated: true,
				Args: []discovery.GraphQLArg{{Name: "id", Type: "ID"}}},
		},
	}}}
}

func TestNext144GraphQLFieldLevelHypotheses(t *testing.T) {
	hyps := generateDefaultHypotheses(next144GQLInventory())
	byParamClass := map[string]planner.Hypothesis{}
	for _, h := range hyps {
		// Pattern hypothesis alag ID se same param+class par
		// bhi ho sakti hai (dono CORS jaisi honest gin-ti);
		// field claim wali hi table saboot hai.
		if strings.HasPrefix(h.Claim, "GraphQL ") {
			byParamClass[h.Param+"|"+h.Class] = h
		}
		if strings.Contains(h.Param, "secretToken") {
			t.Fatalf("secret-class arg par hypothesis bani: %+v", h)
		}
		if h.Endpoint != "POST /api/graphql" {
			t.Fatalf("endpoint asal path nahi: %s", h.Endpoint)
		}
	}
	cases := []struct{ param, class, claimHas string }{
		{"user.id", planner.ClassAuthz, "BOLA"},
		{"updateOrder.id", planner.ClassAuthz, "write-BOLA"},
		{"fetchPreview.url", planner.ClassInjection, "server-fetch"},
		{"search.q", planner.ClassInjection, "string-concat resolver hi asal shart"},
		{"payNow.amount", planner.ClassLogic, "amount invariant"},
		{"updateProfile.role", planner.ClassAPISurface, "mass-assignment"},
		{"deleteUser", planner.ClassAPISurface, "BFLA"},
		{"legacyUser.id", planner.ClassAuthz, "deprecated field named"},
	}
	for _, c := range cases {
		h, ok := byParamClass[c.param+"|"+c.class]
		if !ok {
			t.Errorf("%s|%s hypothesis nahi bani", c.param, c.class)
			continue
		}
		if !strings.Contains(h.Claim, c.claimHas) {
			t.Errorf("%s claim me %q nahi: %s", c.param, c.claimHas, h.Claim)
		}
	}
	// Mutation claim me approve write+graphql named,
	// hypothesis banna probe nahi.
	if h := byParamClass["updateOrder.id|"+planner.ClassAuthz]; !strings.Contains(h.Claim, "approve write+graphql bina ran 0") {
		t.Errorf("mutation approve named nahi: %s", h.Claim)
	}
	if h := byParamClass["search.q|"+planner.ClassInjection]; !strings.Contains(h.Claim, "graphql-sdl") {
		t.Errorf("SDL source claim me named nahi: %s", h.Claim)
	}
}

func TestNext144GraphQLGenericSuppressedWhenFieldsKnown(t *testing.T) {
	hyps := generateDefaultHypotheses(next144GQLInventory())
	for _, h := range hyps {
		if h.Class == planner.ClassAPISurface && h.Param == "" {
			t.Fatalf("generic api-surface suppress nahi hua: %+v", h)
		}
	}
	// Field jaankari na ho to generic waisa hi, wajah me
	// field-unknown named.
	unknown := discovery.Inventory{Endpoints: []discovery.Endpoint{{
		Subdomain: "127.0.0.1", Method: "POST", Path: "/graphql",
		URL: "http://127.0.0.1/graphql", Protocol: "graphql", Kind: "api",
	}}}
	found := false
	for _, h := range generateDefaultHypotheses(unknown) {
		if h.Class == planner.ClassAPISurface && h.Param == "" &&
			strings.Contains(h.Claim, "field-unknown") {
			found = true
		}
	}
	if !found {
		t.Fatal("field-unknown generic claim nahi bani")
	}
}

func TestNext144GraphQLNodeIdorPatternBindsFieldArg(t *testing.T) {
	hyps := generateDefaultHypotheses(next144GQLInventory())
	found := false
	for _, h := range hyps {
		if h.PatternID == "pat.graphql-node-idor" {
			if h.Param != "user.id" && h.Param != "legacyUser.id" &&
				h.Param != "updateOrder.id" && h.Param != "deleteUser.id" {
				t.Fatalf("pattern attach param field.arg nahi: %q", h.Param)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("pat.graphql-node-idor field se nahi juda")
	}
	// Journal reconcile (acceptance 12): hypotheses.jsonl
	// me field hypothesis, patterns.jsonl me field.arg
	// param ke saath accounting row -- gin kar.
	dir := t.TempDir()
	if err := appendHypothesisEvents(dir, "default-inventory", hyps, "planned"); err != nil {
		t.Fatal(err)
	}
	matched, _, _, _, err := writePatternAccounting(dir, hyps, nil)
	if err != nil {
		t.Fatal(err)
	}
	hypData, _ := os.ReadFile(filepath.Join(dir, "hypotheses.jsonl"))
	patData, _ := os.ReadFile(filepath.Join(dir, "patterns.jsonl"))
	if !strings.Contains(string(hypData), `"param":"user.id"`) {
		t.Fatal("hypotheses.jsonl me field hypothesis nahi")
	}
	if matched == 0 || !strings.Contains(string(patData), "pat.graphql-node-idor") ||
		!strings.Contains(string(patData), ".id") {
		t.Fatalf("patterns.jsonl reconcile fail matched=%d data=%s", matched, patData)
	}
	t.Logf("journal reconcile: hypotheses.jsonl %d byte, patterns matched=%d",
		len(hypData), matched)
}

// P14 match flow: static JS row inventory se hypothesis
// bane aur pattern jude (design §2, andaza nahi test).
func TestNext144P14StaticJSMatchFlow(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/static/app.js",
		URL: "http://127.0.0.1/static/app.js", Kind: "static",
	}}}
	found := false
	for _, h := range generateDefaultHypotheses(inv) {
		if h.PatternID == "pat.secret-sourcemap-exposure" {
			found = true
		}
	}
	if !found {
		t.Fatal("static JS row se P14 pattern hypothesis nahi bani")
	}
}
