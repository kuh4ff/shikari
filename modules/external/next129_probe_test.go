package external

// NEXT129 probe: graphqlEndpoints mined param-URLs only, so
// the twin /graphql inventory row (no Params) never reached
// graphw00f/graphql-cop/clairvoyance -- NEXT123 hunt journal
// said blocked:no-surface while the endpoint sat in the
// inventory. Probe-first FAIL on pre-NEXT129 code.

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestNext129GraphQLEndpointMining(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/search", URL: "http://127.0.0.1:8080/api/search", Params: []string{"q"}, Protocol: "rest"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/graphql", URL: "http://127.0.0.1:8080/graphql", Protocol: "graphql"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/graphql-strict", URL: "http://127.0.0.1:8080/graphql-strict", Protocol: "graphql"},
		{Subdomain: "evil.example", Method: "GET", Path: "/graphql", URL: "http://evil.example/graphql", Protocol: "graphql"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	eps := graphqlEndpoints(inv, scope)
	if len(eps) != 2 || eps[0] != "http://127.0.0.1:8080/graphql" || eps[1] != "http://127.0.0.1:8080/graphql-strict" {
		t.Fatalf("graphqlEndpoints=%v want deep+strict in-scope only", eps)
	}
}
