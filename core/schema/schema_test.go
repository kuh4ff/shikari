package schema

import (
	"strings"
	"testing"

	"shikari/core/paramroute"
)

const openAPIFixture = `{
 "openapi":"3.0.3",
 "servers":[{"url":"/api/v1"}],
 "security":[{"bearerAuth":[]}],
 "paths":{
  "/users/{id}":{
    "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}],
    "get":{"operationId":"getUser","parameters":[{"name":"expand","in":"query","schema":{"type":"string"}}]},
    "delete":{"operationId":"deleteUser"}
  },
  "/orders":{
    "post":{"operationId":"createOrder",
      "parameters":[{"$ref":"#/components/parameters/Trace"}],
      "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/OrderIn"}}}}},
    "get":{"operationId":"listOrders","parameters":[
      {"name":"q","in":"query"},{"name":"page","in":"query"},
      {"name":"redirect","in":"query"}]}
  },
  "/login":{"post":{"operationId":"login","security":[],
    "requestBody":{"content":{"application/json":{"schema":{"type":"object",
      "properties":{"email":{"type":"string"},"password":{"type":"string"}}}}}}}}
 },
 "components":{
  "parameters":{"Trace":{"name":"X-Trace","in":"header","schema":{"type":"string"}}},
  "schemas":{"OrderIn":{"type":"object","properties":{
    "amount":{"type":"number"},"coupon":{"type":"string"},
    "address":{"type":"object","properties":{"city":{"type":"string"}}}}}}
 }
}`

func TestParseOpenAPI(t *testing.T) {
	ops := ParseOpenAPI(openAPIFixture)
	if len(ops) != 5 {
		t.Fatalf("ops=%d want 5: %+v", len(ops), ops)
	}
	byKey := map[string]Operation{}
	for _, op := range ops {
		byKey[op.Key()] = op
	}
	get, ok := byKey["rest GET /api/v1/users/{id}"]
	if !ok {
		t.Fatalf("server prefix + path merge missing: %v", byKey)
	}
	// Path-level id param merged into GET and DELETE.
	for _, key := range []string{"rest GET /api/v1/users/{id}", "rest DELETE /api/v1/users/{id}"} {
		found := false
		for _, p := range byKey[key].Params {
			if p.Name == "id" && p.In == "path" && p.Route.Class == paramroute.ClassObjectID && p.Required {
				found = true
			}
		}
		if !found {
			t.Errorf("%s missing routed path id param: %+v", key, byKey[key].Params)
		}
	}
	if !byKey["rest DELETE /api/v1/users/{id}"].StateChanging {
		t.Error("DELETE must be state-changing")
	}
	if get.StateChanging {
		t.Error("GET must not be state-changing")
	}
	post := byKey["rest POST /api/v1/orders"]
	fields := strings.Join(post.BodyFields, ",")
	if !strings.Contains(fields, "amount") || !strings.Contains(fields, "address.city") {
		t.Errorf("body fields=%v want amount + address.city ($ref resolved)", post.BodyFields)
	}
	trace := false
	for _, p := range post.Params {
		if p.Name == "X-Trace" && p.In == "header" {
			trace = true
		}
	}
	if !trace {
		t.Errorf("$ref parameter not resolved: %+v", post.Params)
	}
	if len(post.Security) != 1 || post.Security[0] != "bearerAuth" {
		t.Errorf("global security not inherited: %v", post.Security)
	}
	login := byKey["rest POST /api/v1/login"]
	if len(login.Security) != 0 {
		t.Errorf("explicit empty security must override global: %v", login.Security)
	}
}

func TestHuntListExcludesSecretAndCountsDistinct(t *testing.T) {
	ops := ParseOpenAPI(openAPIFixture)
	hunt := HuntList(ops)
	for _, h := range hunt {
		if h.Param == "password" {
			t.Fatal("password in hunt list (secret spray)")
		}
	}
	sum := Summarize(ops)
	if sum.Operations != 5 || sum.SecretExcluded != 1 {
		t.Fatalf("summary=%+v want 5 ops, 1 secret excluded", sum)
	}
	if sum.DistinctParams != len(hunt) {
		t.Fatalf("distinct params %d != hunt items %d", sum.DistinctParams, len(hunt))
	}
	if sum.ByClass["object-id"] != 2 { // GET+DELETE /users/{id}
		t.Fatalf("byClass=%v", sum.ByClass)
	}
	// Budget order: object-id/url/redirect before enum page.
	if hunt[0].Route.Budget < hunt[len(hunt)-1].Route.Budget {
		t.Fatal("hunt list not budget-ordered")
	}
}

func TestParseOpenAPIRejectsNonSpec(t *testing.T) {
	for _, body := range []string{"", "<html>paths</html>", `{"openapi":"3.0.0"}`} {
		if ops := ParseOpenAPI(body); ops != nil {
			t.Errorf("ParseOpenAPI(%q)=%v want nil", body, ops)
		}
	}
}

const introspectionFixture = `{"data":{"__schema":{
 "queryType":{"name":"Query","fields":[
   {"name":"user","isDeprecated":false,
    "args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
    "type":{"kind":"OBJECT","name":"User","ofType":null}},
   {"name":"search","isDeprecated":false,
    "args":[{"name":"q","type":{"kind":"SCALAR","name":"String","ofType":null}},
            {"name":"page","type":{"kind":"SCALAR","name":"Int","ofType":null}}],
    "type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"Item"}}}]},
 "mutationType":{"name":"Mutation","fields":[
   {"name":"updateProfile","isDeprecated":false,
    "args":[{"name":"name","type":{"kind":"SCALAR","name":"String","ofType":null}}],
    "type":{"kind":"OBJECT","name":"User","ofType":null}}]}
}}}`

func TestParseGraphQLIntrospection(t *testing.T) {
	ops := ParseGraphQLIntrospection(introspectionFixture)
	if len(ops) != 3 {
		t.Fatalf("ops=%d want 3: %+v", len(ops), ops)
	}
	var user *Operation
	for i := range ops {
		if ops[i].Path == "user" {
			user = &ops[i]
		}
		if ops[i].Method == "MUTATION" && !ops[i].StateChanging {
			t.Error("mutation must be state-changing")
		}
	}
	if user == nil || len(user.Params) != 1 {
		t.Fatalf("user op=%+v", user)
	}
	p := user.Params[0]
	if p.Name != "id" || !p.Required || p.Type != "ID!" ||
		p.Route.Class != paramroute.ClassGraphQL || !p.Route.NeedsSessionPair {
		t.Fatalf("id arg routed wrong: %+v", p)
	}
	if ops := ParseGraphQLIntrospection(`{"errors":[{"message":"introspection disabled"}]}`); ops != nil {
		t.Fatalf("disabled introspection=%v want nil", ops)
	}
}

func TestParseGraphQLSDL(t *testing.T) {
	sdl := "type Query {\n user(id: ID!): User\n search(q: String, page: Int): [Item]\n}\n" +
		"type Mutation { deleteAccount(id: ID!): Boolean }\n" +
		"type User { id: ID name: String }\n"
	ops := ParseGraphQLSDL(sdl)
	if len(ops) != 3 {
		t.Fatalf("ops=%d want 3 (User type excluded): %+v", len(ops), ops)
	}
	for _, op := range ops {
		if op.Path == "deleteAccount" && op.Method != "MUTATION" {
			t.Fatalf("deleteAccount=%+v", op)
		}
	}
}
