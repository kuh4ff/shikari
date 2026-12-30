package discovery

// NEXT144 GraphQL field preserve tests (design §5 naam).
// FAIL probe pehle: GraphQLFields absent, path hardcode
// /graphql, ParseGraphQLSDL production caller 0 tha
// (next144-scratch/fail-before.log).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/core/schema"
)

func next144Scope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", Bases: []string{"http://127.0.0.1"},
		AllowedMethods: []string{"GET", "POST"}, RateLimitPerSec: 100}
}

func gqlOp(method, field, source string, deprecated bool, args ...schema.Param) schema.Operation {
	return schema.Operation{Protocol: "graphql", Method: method, Path: field,
		Source: source, Deprecated: deprecated, Params: args,
		StateChanging: method == "MUTATION"}
}

func TestNext144GraphQLFieldArgPreservedInInventory(t *testing.T) {
	inv := Inventory{Target: "127.0.0.1"}
	addSchemaOperation(&inv, next144Scope(), gqlOp("QUERY", "user", "graphql-introspection", false,
		schema.Param{Name: "id", In: "graphql-arg", Type: "ID!", Required: true}), "test-a", "/api/graphql")
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints=%d want 1 (field naya endpoint nahi)", len(inv.Endpoints))
	}
	ep := inv.Endpoints[0]
	if len(ep.GraphQLFields) != 1 || ep.GraphQLFields[0].Name != "user" ||
		ep.GraphQLFields[0].Kind != "QUERY" || ep.GraphQLFields[0].Source != "graphql-introspection" {
		t.Fatalf("fields=%+v", ep.GraphQLFields)
	}
	arg := ep.GraphQLFields[0].Args[0]
	if arg.Name != "id" || arg.Type != "ID!" || !arg.Required {
		t.Fatalf("arg=%+v", arg)
	}
	if len(ep.AuthRoles) != 1 || ep.AuthRoles[0] != "test-a" {
		t.Fatalf("role tag endpoint-star waisa hi chahiye: %v", ep.AuthRoles)
	}
}

func TestNext144GraphQLActualPathPreservedNotHardcoded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(schemaGQLFixture))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", Bases: []string{srv.URL},
		AllowedMethods: []string{"GET", "POST"}, RateLimitPerSec: 100}
	inv := Inventory{Target: scope.Target}
	res := RunSchemaDiscovery(core.NewClient(scope), scope, nil, &inv, SchemaOptions{
		Approved: true, GraphQLPaths: []string{"/api/graphql"}})
	if res.GraphQLFound != 1 {
		t.Fatalf("graphql=%d notes=%v", res.GraphQLFound, res.Notes)
	}
	var gqlRow *Endpoint
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Protocol == "graphql" {
			gqlRow = &inv.Endpoints[i]
		}
		if inv.Endpoints[i].Path == "/graphql" {
			t.Fatalf("hardcode /graphql row ban gayi: %+v", inv.Endpoints[i])
		}
	}
	if gqlRow == nil || gqlRow.Path != "/api/graphql" {
		t.Fatalf("asal path preserve nahi: %+v", gqlRow)
	}
	if len(gqlRow.GraphQLFields) != 2 {
		t.Fatalf("fields=%+v want me+order", gqlRow.GraphQLFields)
	}
}

func TestNext144GraphQLFieldMergeDedupUnionArgs(t *testing.T) {
	inv := Inventory{Target: "127.0.0.1"}
	scope := next144Scope()
	addSchemaOperation(&inv, scope, gqlOp("QUERY", "user", "graphql-introspection", false,
		schema.Param{Name: "id", In: "graphql-arg", Type: "ID!", Required: true}), "", "/graphql")
	// Dusra pass (SDL): same field, naya arg, type takraav,
	// deprecated -- dedup 1, args union, pehla type jeeta
	// wajah Sources me, deprecated OR.
	addSchemaOperation(&inv, scope, gqlOp("QUERY", "user", "graphql-sdl", true,
		schema.Param{Name: "id", In: "graphql-arg", Type: "Int"},
		schema.Param{Name: "locale", In: "graphql-arg", Type: "String"}), "", "/graphql")
	if len(inv.Endpoints) != 1 || len(inv.Endpoints[0].GraphQLFields) != 1 {
		t.Fatalf("dedup fail: %+v", inv.Endpoints)
	}
	f := inv.Endpoints[0].GraphQLFields[0]
	if !f.Deprecated {
		t.Fatal("deprecated OR-merge nahi hua")
	}
	if len(f.Args) != 2 || f.Args[0].Name != "id" || f.Args[0].Type != "ID!" || f.Args[1].Name != "locale" {
		t.Fatalf("args union/sort fail: %+v", f.Args)
	}
	joined := strings.Join(inv.Endpoints[0].Sources, " ")
	if !strings.Contains(joined, "graphql-arg-type-conflict:user.id") {
		t.Fatalf("type takraav wajah Sources me nahi: %s", joined)
	}
}

func TestNext144GraphQLArgTypeNotInParamTypes(t *testing.T) {
	inv := Inventory{Target: "127.0.0.1"}
	scope := next144Scope()
	// Do field same-naam arg alag type: ParamTypes takraav
	// band, type sirf GraphQLArg.Type me.
	addSchemaOperation(&inv, scope, gqlOp("QUERY", "user", "graphql-introspection", false,
		schema.Param{Name: "id", In: "graphql-arg", Type: "ID!"}), "", "/graphql")
	addSchemaOperation(&inv, scope, gqlOp("QUERY", "order", "graphql-introspection", false,
		schema.Param{Name: "id", In: "graphql-arg", Type: "Int"}), "", "/graphql")
	ep := inv.Endpoints[0]
	if _, ok := ep.ParamTypes["id"]; ok {
		t.Fatalf("graphql-arg type ParamTypes me ghusa: %v", ep.ParamTypes)
	}
	if len(ep.Params) != 0 || len(ep.JSONFields) != 0 {
		t.Fatalf("arg Params/JSONFields me ghusa (field-binding khoegi): %v %v", ep.Params, ep.JSONFields)
	}
	types := map[string]string{}
	for _, f := range ep.GraphQLFields {
		types[f.Name] = f.Args[0].Type
	}
	if types["user"] != "ID!" || types["order"] != "Int" {
		t.Fatalf("field-binding type galat: %v", types)
	}
}

func TestNext144IntrospectionApproveGateRequestZero(t *testing.T) {
	var gqlPosts int64
	mux := http.NewServeMux()
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&gqlPosts, 1)
		_, _ = w.Write([]byte(schemaGQLFixture))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", Bases: []string{srv.URL},
		AllowedMethods: []string{"GET", "POST"}, RateLimitPerSec: 100}
	inv := Inventory{Target: scope.Target}
	res := RunSchemaDiscovery(core.NewClient(scope), scope, nil, &inv, SchemaOptions{Approved: false})
	if atomic.LoadInt64(&gqlPosts) != 0 {
		t.Fatalf("bina approve introspection request %d gayi -- gate toota", gqlPosts)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "--approve graphql") {
		t.Fatalf("gate note named nahi: %v", res.Notes)
	}
}

func TestNext144SDLFieldIngestedOfflineRequestZero(t *testing.T) {
	var requests int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requests, 1)
	}))
	defer srv.Close()
	// Seeded bundle fixture: JS ke beech SDL block, ek
	// nested-parens default wala field (parser seema named:
	// woh field toote bhi to baki field ingest hon).
	bundle := "var x=1; const sdl = `type Query { user(id: ID!): User search(q: String = \"a(b)\"): [String] } type Mutation { deleteUser(id: ID!): Boolean }`; console.log(x);"
	inv := Inventory{Target: "127.0.0.1"}
	fields, notes := IngestGraphQLSDL(&inv, next144Scope(), bundle)
	if atomic.LoadInt64(&requests) != 0 {
		t.Fatalf("SDL offline par request %d badhi", requests)
	}
	if fields < 2 {
		t.Fatalf("fields=%d notes=%v", fields, notes)
	}
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints=%+v", inv.Endpoints)
	}
	ep := inv.Endpoints[0]
	if ep.Path != "/graphql" || !strings.Contains(strings.Join(ep.Sources, " "), "graphql-sdl:path-assumed") {
		t.Fatalf("path-assumed source named nahi: %+v", ep)
	}
	for _, f := range ep.GraphQLFields {
		if f.Source != "graphql-sdl" {
			t.Fatalf("field source named nahi: %+v", f)
		}
	}
	// Maujud graphql row ho to SDL wahi jude, naya row nahi.
	inv2 := Inventory{Target: "127.0.0.1", Endpoints: []Endpoint{
		{Subdomain: "127.0.0.1", Method: "POST", Path: "/api/graphql", URL: "http://127.0.0.1/api/graphql", Protocol: "graphql"},
	}}
	if _, _ = IngestGraphQLSDL(&inv2, next144Scope(), bundle); len(inv2.Endpoints) != 1 ||
		len(inv2.Endpoints[0].GraphQLFields) == 0 {
		t.Fatalf("SDL maujud row se nahi juda: %+v", inv2.Endpoints)
	}
}

func TestNext144ProfileCarriesGraphQLFields(t *testing.T) {
	row := Endpoint{Subdomain: "127.0.0.1", Method: "POST", Path: "/api/graphql",
		URL: "http://127.0.0.1/api/graphql", Protocol: "graphql", Kind: "api",
		GraphQLFields: []GraphQLField{{Name: "user", Kind: "QUERY", Source: "graphql-introspection",
			Args: []GraphQLArg{{Name: "id", Type: "ID!", Required: true}}}}}
	dup := row
	dup.GraphQLFields = []GraphQLField{{Name: "order", Kind: "QUERY", Source: "graphql-sdl",
		Args: []GraphQLArg{{Name: "id", Type: "Int"}}}}
	profiles, _ := BuildProfiles(Inventory{Endpoints: []Endpoint{row, dup}})
	if len(profiles) != 1 {
		t.Fatalf("profiles=%d fold fail", len(profiles))
	}
	p := profiles[0]
	if len(p.GraphQLFields) != 2 {
		t.Fatalf("profile GraphQLFields fold union fail: %+v", p.GraphQLFields)
	}
	found := false
	for _, pp := range p.Params {
		if pp.Name == "user.id" && pp.Location == "graphql-arg" && pp.SchemaType == "ID!" {
			found = true
		}
	}
	if !found {
		t.Fatalf("paramProfiles graphql-arg arm nahi: %+v", p.Params)
	}
}
