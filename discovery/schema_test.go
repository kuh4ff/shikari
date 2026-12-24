package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/sessions"
)

const schemaSpecFixture = `{"openapi":"3.0.0","paths":{
 "/api/users/{id}":{"get":{"operationId":"getUser","parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}},
 "/api/search":{"get":{"operationId":"search","parameters":[
   {"name":"q","in":"query"},{"name":"page","in":"query"}]}}
}}`

const schemaGQLFixture = `{"data":{"__schema":{
 "queryType":{"name":"Query","fields":[
   {"name":"me","args":[],"type":{"kind":"OBJECT","name":"User"}},
   {"name":"order","args":[{"name":"id","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"ID"}}}],
    "type":{"kind":"OBJECT","name":"Order"}}]},
 "mutationType":{"name":"Mutation","fields":[]}
}}}`

func schemaTestServer(t *testing.T, sawAuth *string) (*httptest.Server, *core.Scope) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		if sawAuth != nil {
			*sawAuth = r.Header.Get("Authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(schemaSpecFixture))
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(schemaGQLFixture))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	scope := &core.Scope{
		Target: "127.0.0.1", Bases: []string{srv.URL},
		AllowedMethods: []string{"GET", "POST"}, RateLimitPerSec: 100,
	}
	return srv, scope
}

// Schema-first: operations land method-correct + role-tagged,
// GraphQL only with approval, distinct denominator honest.
func TestRunSchemaDiscovery(t *testing.T) {
	var sawAuth string
	_, scope := schemaTestServer(t, &sawAuth)
	client := core.NewClient(scope)
	inv := Inventory{Target: scope.Target}
	res := RunSchemaDiscovery(client, scope, nil, &inv, SchemaOptions{
		Role: "test-a", Approved: true,
		Headers: map[string]string{"Authorization": "Bearer own-test-token"},
	})
	if sawAuth != "Bearer own-test-token" {
		t.Fatalf("own-account auth not sent to in-scope spec fetch: %q", sawAuth)
	}
	if res.SpecsFound != 1 || res.GraphQLFound != 1 {
		t.Fatalf("specs=%d graphql=%d notes=%v", res.SpecsFound, res.GraphQLFound, res.Notes)
	}
	if res.Operations != 4 { // 2 REST + me + order
		t.Fatalf("operations=%d want 4", res.Operations)
	}
	var userRow, gqlRow *Endpoint
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Path == "/api/users/{id}" {
			userRow = &inv.Endpoints[i]
		}
		if inv.Endpoints[i].Protocol == "graphql" {
			gqlRow = &inv.Endpoints[i]
		}
	}
	if userRow == nil || userRow.Method != "GET" || userRow.Operation != "getUser" {
		t.Fatalf("user row=%+v", userRow)
	}
	if len(userRow.AuthRoles) != 1 || userRow.AuthRoles[0] != "test-a" {
		t.Fatalf("role tag missing: %+v", userRow.AuthRoles)
	}
	if gqlRow == nil || gqlRow.Method != "POST" || gqlRow.Path != "/graphql" {
		t.Fatalf("graphql row=%+v", gqlRow)
	}
	// No auth value anywhere in the inventory rows.
	for _, ep := range inv.Endpoints {
		if strings.Contains(ep.Source+ep.URL+strings.Join(ep.Sources, ","), "own-test-token") {
			t.Fatal("auth value leaked into inventory")
		}
	}
}

// Without approval, GraphQL introspection is skipped + noted,
// OpenAPI still runs.
func TestRunSchemaDiscoveryGraphQLGate(t *testing.T) {
	_, scope := schemaTestServer(t, nil)
	inv := Inventory{Target: scope.Target}
	res := RunSchemaDiscovery(core.NewClient(scope), scope, nil, &inv, SchemaOptions{})
	if res.GraphQLFound != 0 || res.SpecsFound != 1 {
		t.Fatalf("specs=%d graphql=%d", res.SpecsFound, res.GraphQLFound)
	}
	joined := strings.Join(res.Notes, " ")
	if !strings.Contains(joined, "--approve graphql") {
		t.Fatalf("gate note missing: %v", res.Notes)
	}
}

// Auth headers never ride to an out-of-scope host or a session
// bound to a different target.
func TestAuthHeadersForSessionScopeBinding(t *testing.T) {
	scope := &core.Scope{Target: "example.com", Bases: []string{"https://example.com"}}
	sess := sessions.Session{
		Role: "test-a", Target: "example.com",
		Cookies: []sessions.Cookie{{Name: "sid", Value: "v1", Domain: "example.com", Path: "/"}},
		Headers: map[string]string{"Authorization": "Bearer t"},
	}
	h := AuthHeadersForSession(sess, scope, "https://example.com/api/me")
	if h["Cookie"] != "sid=v1" || h["Authorization"] != "Bearer t" {
		t.Fatalf("headers=%v", h)
	}
	if h := AuthHeadersForSession(sess, scope, "https://evil.example.net/api/me"); h != nil {
		t.Fatalf("out-of-scope headers=%v want nil", h)
	}
	sess.Target = "other.example.com"
	if h := AuthHeadersForSession(sess, scope, "https://example.com/api/me"); h != nil {
		t.Fatalf("target-mismatch headers=%v want nil", h)
	}
}

func TestDiffRoleSurfaceAndRouteInventory(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{
		{Method: "GET", Subdomain: "example.com", Path: "/api/me", AuthRoles: []string{"test-a", "test-b"}},
		{Method: "GET", Subdomain: "example.com", Path: "/api/admin", AuthRoles: []string{"test-a"}},
		{Method: "GET", Subdomain: "example.com", Path: "/api/search", Params: []string{"q", "page", "password"}},
	}}
	onlyA, onlyB, both := DiffRoleSurface(
		InventoryRoleKeys(inv, "test-a"), InventoryRoleKeys(inv, "test-b"))
	if len(onlyA) != 1 || !strings.Contains(onlyA[0], "/api/admin") || len(onlyB) != 0 || len(both) != 1 {
		t.Fatalf("onlyA=%v onlyB=%v both=%v", onlyA, onlyB, both)
	}
	items, byClass := RouteInventoryParams(inv)
	if len(items) != 2 || byClass["search-text"] != 1 || byClass["enum"] != 1 {
		t.Fatalf("items=%v byClass=%v (password must be excluded)", items, byClass)
	}
}

// Wiring gap 2: expired own sessions are refused by the
// constructor (fail-closed, no anonymous fallback upstream).
func TestSchemaOptionsForSessionExpiredRefused(t *testing.T) {
	scope := &core.Scope{Target: "example.com", Bases: []string{"https://example.com"}}
	past := time.Now().Add(-time.Hour)
	sess := sessions.Session{
		Role: "test-a", Target: "example.com", IdentifiedAuthCookie: "sid",
		Cookies: []sessions.Cookie{{Name: "sid", Value: "v1", Domain: "example.com", Path: "/", Expires: &past}},
	}
	if _, ok := SchemaOptionsForSession(sess, scope, true); ok {
		t.Fatal("expired session must be refused")
	}
}

// Wiring gap 2: auth binds per base host. A session captured
// for 127.0.0.1 must not send its Bearer/cookie to the
// localhost base, and that base's operations carry no role
// tag; the withheld note names the host.
func TestRunSchemaDiscoveryPerBaseAuthWithheld(t *testing.T) {
	var authLocal, authOther string
	mk := func(dst *string) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
			*dst = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(schemaSpecFixture))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv
	}
	local := mk(&authLocal)
	other := mk(&authOther)
	otherBase := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"localhost"},
		Bases:          []string{local.URL, otherBase},
		AllowedMethods: []string{"GET", "POST"}, RateLimitPerSec: 100,
	}
	sess := sessions.Session{
		Role: "test-a", Target: "127.0.0.1",
		Cookies: []sessions.Cookie{{Name: "sid", Value: "v1", Domain: "127.0.0.1", Path: "/"}},
		Headers: map[string]string{"Authorization": "Bearer dummy-a"},
	}
	opts, ok := SchemaOptionsForSession(sess, scope, false)
	if !ok {
		t.Fatal("own session must construct options")
	}
	inv := Inventory{Target: scope.Target}
	res := RunSchemaDiscovery(core.NewClient(scope), scope, nil, &inv, opts)
	if authLocal != "Bearer dummy-a" {
		t.Fatalf("bound base auth=%q", authLocal)
	}
	if authOther != "" {
		t.Fatalf("auth leaked to unbound base: %q", authOther)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "withheld on localhost") {
		t.Fatalf("withheld note missing: %v", res.Notes)
	}
	// Same spec on both bases: denominator counts distinct
	// ops once, role tag merges from the authenticated base.
	if res.Operations != 2 {
		t.Fatalf("operations=%d want 2 distinct", res.Operations)
	}
	tagged := 0
	for _, ep := range inv.Endpoints {
		for _, r := range ep.AuthRoles {
			if r == "test-a" {
				tagged++
			}
		}
	}
	if tagged == 0 {
		t.Fatalf("no role-tagged endpoints: %+v", inv.Endpoints)
	}
}
