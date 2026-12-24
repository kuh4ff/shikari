package discovery

import (
	"reflect"
	"testing"
)

const apiChunk = `
var t=e.i(581949);
let i="https://api-escrower-backend-2026.azurewebsites.net".replace(/^"|"$/g,"").trim().replace(/\/+$/,""),
s=i.includes("/api/v1")?i+"/security/handshake":i+"/api/v1/security/handshake";
let g="https://api-escrower-backend-2026.azurewebsites.net".replace(/^"|"$/g,"").trim();
let m=g.includes("/api/v1")?g:g+"/api/v1", y=t.default.create({baseURL:m});
async function hs(){let t=await l(e.publicKey),r=await fetch(s,{method:"POST",headers:{"Content-Type":"application/json"},credentials:"include",body:JSON.stringify({client_public_key:t})});return r}
login:async(t,r,n)=>{let{access_token:s}=(await m.default.post("/auth/login",{email:t,password:r,turnstile_token:n||""})).data;let o=await m.default.get("/users/me");return o},
register:async(t,r,n)=>{await m.default.post("/auth/register",{email:t,password:r,full_name:n,role:"user",turnstile_token:""})},
refresh:async()=>{let{access_token:a}=(await m.default.post("/auth/refresh",{refresh_token:si()})).data;return a},
otp:async(t,r)=>{await m.default.post("/auth/verify-otp",{email:t,otp:r})},
nested:async()=>{await m.default.post("/api/echo",{a:{b:1},c:[1,2],d:"x:y"})},
`

func TestExtractAPIBase(t *testing.T) {
	// The fixture chunk builds its axios base as origin + "/api/v1"
	// in code, so the returned base includes the segment.
	if got := ExtractAPIBase(apiChunk); got != "https://api-escrower-backend-2026.azurewebsites.net/api/v1" {
		t.Fatalf("base = %q", got)
	}
	if got := ExtractAPIBase("no base here"); got != "" {
		t.Fatalf("base = %q, want empty", got)
	}
	// A shipped bundle often has a "http://localhost" dev fallback
	// literal BEFORE the real API origin (live: this app's auth
	// chunk, 2026-11-22). The localhost literal must never win.
	devFirst := `"http://localhost" some code "http://localhost:3000" more "https://api-escrower-backend-2026.azurewebsites.net" tail`
	if got := ExtractAPIBase(devFirst); got != "https://api-escrower-backend-2026.azurewebsites.net" {
		t.Fatalf("base with localhost first = %q", got)
	}
	// Only localhost literals -> no usable base, not localhost.
	if got := ExtractAPIBase(`"http://localhost" "http://127.0.0.1:8080"`); got != "" {
		t.Fatalf("base with only localhost = %q, want empty", got)
	}
}

func TestExtractAPIRoutes(t *testing.T) {
	routes := ExtractAPIRoutes(apiChunk)
	byKey := map[string][]string{}
	for _, r := range routes {
		byKey[r.Method+" "+r.Path] = r.Fields
	}
	want := map[string][]string{
		"POST /auth/login":         {"email", "password", "turnstile_token"},
		"POST /auth/register":      {"email", "password", "full_name", "role", "turnstile_token"},
		"POST /auth/refresh":       {"refresh_token"},
		"POST /auth/verify-otp":    {"email", "otp"},
		"POST /security/handshake": {"client_public_key"},
		"POST /api/echo":           {"a", "c", "d"},
		"GET /users/me":            nil,
	}
	if len(byKey) != len(want) {
		t.Fatalf("routes = %v, want %d routes", byKey, len(want))
	}
	for k, w := range want {
		got, ok := byKey[k]
		if !ok {
			t.Fatalf("missing route %s", k)
		}
		if !reflect.DeepEqual(got, w) {
			t.Fatalf("route %s fields = %v, want %v", k, got, w)
		}
	}
}

func TestExtractAPIRoutesIgnoresNonRoutes(t *testing.T) {
	// axios internals (.get('content-type')), template URLs and
	// header names are not routes.
	chunk := `x.get('content-type'); y.post('${base}/auth/refresh'); z.get("/users/me")`
	routes := ExtractAPIRoutes(chunk)
	if len(routes) != 1 || routes[0].Method != "GET" || routes[0].Path != "/users/me" {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestExtractWSRoutes(t *testing.T) {
	chunk := "let r=`${getWsBaseUrl()}/ws/${i.id}?token=${t}`;let o=new WebSocket(r);"
	routes := ExtractWSRoutes(chunk)
	if len(routes) != 1 || routes[0].Path != "/api/v1/ws/{id}" || routes[0].Param != "token" {
		t.Fatalf("ws routes = %+v", routes)
	}
	if got := ExtractWSRoutes("no ws here"); len(got) != 0 {
		t.Fatalf("ws routes = %+v, want none", got)
	}
}

func TestAttachAPIRoute(t *testing.T) {
	inv := Inventory{Target: "kuashal.tech"}
	base := "https://api-escrower-backend-2026.azurewebsites.net/api/v1"
	AttachAPIRoute(&inv, base, APIRoute{Method: "POST", Path: "/auth/login", Fields: []string{"email", "password"}})
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints = %d", len(inv.Endpoints))
	}
	ep := inv.Endpoints[0]
	if ep.URL != "https://api-escrower-backend-2026.azurewebsites.net/api/v1/auth/login" || ep.Source != "js-api" {
		t.Fatalf("endpoint = %+v", ep)
	}
	// Re-attach merges fields instead of duplicating the row.
	AttachAPIRoute(&inv, base, APIRoute{Method: "POST", Path: "/auth/login", Fields: []string{"turnstile_token"}})
	if len(inv.Endpoints) != 1 || len(inv.Endpoints[0].JSONFields) != 3 {
		t.Fatalf("endpoints = %+v", inv.Endpoints)
	}
	// Empty base attaches nothing.
	AttachAPIRoute(&inv, "", APIRoute{Method: "POST", Path: "/x", Fields: nil})
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints = %d after empty-base attach", len(inv.Endpoints))
	}
}

func TestAttachWSRoute(t *testing.T) {
	inv := Inventory{Target: "kuashal.tech"}
	base := "https://api-escrower-backend-2026.azurewebsites.net/api/v1"
	AttachWSRoute(&inv, base, WSRoute{Path: "/api/v1/ws/{id}", Param: "token"})
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints = %d", len(inv.Endpoints))
	}
	ep := inv.Endpoints[0]
	if ep.Protocol != "websocket" || ep.Method != "GET" || ep.URL != "wss://api-escrower-backend-2026.azurewebsites.net/api/v1/ws/{id}?token=" {
		t.Fatalf("endpoint = %+v", ep)
	}
	if len(ep.Params) != 1 || ep.Params[0] != "token" {
		t.Fatalf("params = %v", ep.Params)
	}
}

func TestTopLevelKeys(t *testing.T) {
	got := topLevelKeys(`{email:t,password:r,nested:{a:1,b:2},arr:[{x:1}],s:"k:v",t:'a:b'}`)
	want := []string{"email", "password", "nested", "arr", "s", "t"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
	if got := topLevelKeys(`{a:1`); got != nil {
		t.Fatalf("unterminated keys = %v", got)
	}
}

// cleanAPIPath: template cuts, query split, bare-prefix normalisation.
func TestCleanAPIPath(t *testing.T) {
	cases := []struct {
		in     string
		path   string
		params []string
	}{
		{"/auth/login", "/auth/login", nil},
		{"/rest/products/search?q=", "/rest/products/search", []string{"q"}},
		{"/api/search?q=${q}", "/api/search", []string{"q"}},
		{"/rest/x?page=2&sort=asc", "/rest/x", []string{"page", "sort"}},
		{"rest/products", "/rest/products", nil},
		{"api/Users", "/api/Users", nil},
		{"/", "", nil},
		{"content-type", "", nil},
		{"/a b", "", nil},
		{"${base}/auth/refresh", "", nil},
	}
	for _, tc := range cases {
		gotPath, gotParams := cleanAPIPath(tc.in)
		if gotPath != tc.path || !reflect.DeepEqual(gotParams, tc.params) {
			t.Errorf("cleanAPIPath(%q) = (%q, %v), want (%q, %v)", tc.in, gotPath, gotParams, tc.path, tc.params)
		}
	}
}

// ExtractAPIRoutes on a Juice-Shop-shaped chunk: Angular HttpClient
// call sites the old axios-only extractor missed — a template
// literal with a query param, a host + '/path' concatenation, a
// bare-relative path, and a plain backtick literal. The two
// ${this.host} template calls are unrecoverable (the /api/Products
// prefix hides behind the variable) and must stay out.
func TestExtractAPIRoutesJuice(t *testing.T) {
	chunk := "search:(e)=>this.http.get(`${this.hostServer}/rest/products/search?q=${e}`)," +
		"login:(u)=>this.http.post(environment.host+'/rest/user/login',u)," +
		"get:(id)=>this.http.get(`${this.host}/${id}?d=${new Date()}`)," +
		"list:()=>this.http.get('rest/products')," +
		"plain:()=>this.http.get(`/api/Users`)," +
		"put:(id,p)=>this.http.put(`${this.host}/${id}`,p),"
	routes := ExtractAPIRoutes(chunk)
	byKey := map[string]APIRoute{}
	for _, r := range routes {
		byKey[r.Method+" "+r.Path] = r
	}
	want := map[string][]string{
		"GET /rest/products/search": {"q"},
		"POST /rest/user/login":     nil,
		"GET /rest/products":        nil,
		"GET /api/Users":            nil,
	}
	if len(byKey) != len(want) {
		t.Fatalf("routes = %+v, want %d routes", byKey, len(want))
	}
	for k, w := range want {
		got, ok := byKey[k]
		if !ok {
			t.Fatalf("missing route %s", k)
		}
		if !reflect.DeepEqual(got.Params, w) {
			t.Fatalf("route %s params = %v, want %v", k, got.Params, w)
		}
	}
}

// AttachAPIRoute merges query params (like JSON fields) instead of
// duplicating the row.
func TestAttachAPIRouteParams(t *testing.T) {
	inv := Inventory{Target: "127.0.0.1"}
	base := "http://127.0.0.1:3000"
	AttachAPIRoute(&inv, base, APIRoute{Method: "GET", Path: "/rest/products/search", Params: []string{"q"}})
	if len(inv.Endpoints) != 1 {
		t.Fatalf("endpoints = %d", len(inv.Endpoints))
	}
	ep := inv.Endpoints[0]
	if ep.Path != "/rest/products/search" || ep.Source != "js-api" || ep.Kind != "api" {
		t.Fatalf("endpoint = %+v", ep)
	}
	if !reflect.DeepEqual(ep.Params, []string{"q"}) {
		t.Fatalf("params = %v, want [q]", ep.Params)
	}
	// Re-attach with another param: merged, no duplicate row.
	AttachAPIRoute(&inv, base, APIRoute{Method: "GET", Path: "/rest/products/search", Params: []string{"page"}})
	if len(inv.Endpoints) != 1 || !reflect.DeepEqual(inv.Endpoints[0].Params, []string{"q", "page"}) {
		t.Fatalf("endpoints = %+v", inv.Endpoints)
	}
	// POST route: fields land in JSONFields, params stay empty.
	AttachAPIRoute(&inv, base, APIRoute{Method: "POST", Path: "/rest/user/login", Fields: []string{"email", "password"}})
	if len(inv.Endpoints) != 2 || !reflect.DeepEqual(inv.Endpoints[1].JSONFields, []string{"email", "password"}) {
		t.Fatalf("endpoints = %+v", inv.Endpoints)
	}
}
