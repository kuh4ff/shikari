package hiddenparams

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestExtractChunkParams(t *testing.T) {
	// Only .get("name") and params.name are extracted: URL-string
	// params (?name=) are discovery's job — the bare pattern also
	// matches JS ternaries in minified code (plan/39).
	chunk := `const d = searchParams.get("debug"); const t = params.userId; const u = searchParams.get("token");`
	got := extractChunkParams(chunk)
	want := map[string]bool{"debug": true, "token": true, "userId": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("unexpected param %q in %v", p, got)
		}
	}
	// Ternary operators in minified code (?x=) are NOT query
	// params (plan/39 smoke: ?uA=, ?l4=, ?null= in React
	// runtime ternaries flagged as hidden params).
	if got := extractChunkParams(`if(null===uA?uA=[a]:uA.push(a),4!==uL&&(uL=2)){}`); len(got) != 0 {
		t.Fatalf("ternary operator flagged as param: %v", got)
	}
	// A fetch URL string alone contributes nothing now.
	if got := extractChunkParams(`fetch("/api/x?q=1&debug=1");`); len(got) != 0 {
		t.Fatalf("URL-string params must not be extracted here: %v", got)
	}
	// headers.get("vary") is an HTTP-header read, not a query
	// param (plan/39 smoke: Next.js runtime flagged "vary").
	if got := extractChunkParams(`t.headers.get("vary"); r.headers.get("content-type"); searchParams.get("debug");`); len(got) != 1 || got[0] != "debug" {
		t.Fatalf("header reads must be excluded, got %v", got)
	}
}

func TestFindHiddenParams(t *testing.T) {
	chunk := `searchParams.get("debug"); searchParams.get("admin");`
	known := map[string]bool{"q": true}
	got := findHiddenParams(chunk, known)
	if len(got) != 2 || got[0] != "admin" || got[1] != "debug" {
		t.Fatalf("got %v, want [admin debug]", got)
	}
	// Baseline-contains-signal: a param that IS inventoried must not
	// be reported even though it appears in the chunk.
	if got := findHiddenParams(`fetch("/api/x?q=1");`, map[string]bool{"q": true}); len(got) != 0 {
		t.Fatalf("inventoried param flagged as hidden: %v", got)
	}
	// Single-character names are minified variables, not API
	// params (plan/39 smoke: a Next.js bundle yielded
	// a/c/d/e/f/i/l/n from .get("x") calls).
	if got := findHiddenParams(`searchParams.get("a"); searchParams.get("c"); params.d;`, map[string]bool{}); len(got) != 0 {
		t.Fatalf("single-char minified names flagged as hidden params: %v", got)
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`searchParams.get("debug"); searchParams.get("admin");`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`fetch("/api/x?q=1");`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Params: []string{"q"}},
			{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js", Params: []string{"q"}},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 2 {
		t.Fatalf("want 2 candidates (admin, debug), got %d: %+v", len(got), got)
	}
	for _, cd := range got {
		if cd.Module != "bc_hidden-parameters" || cd.Severity != "Info" {
			t.Fatalf("bad candidate: %+v", cd)
		}
		if cd.URL != srv.URL+"/app.js" {
			t.Fatalf("clean chunk flagged: %+v", cd)
		}
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
