package regex

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestFindRiskyRegex(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"nested plus", `const re = /(a+)+$/;`, 1},
		{"nested star", `const re = /(.*)*$/;`, 1},
		{"word nested", `const re = /(\w+)+$/;`, 1},
		{"plain group", `const re = /(ab)+c/;`, 0},
		{"plain quantifier", `const re = /a+b/;`, 0},
		{"clean", `function add(a,b){ return a+b; }`, 0},
		// Minified arithmetic is NOT a regex: bare parenthesised
		// expressions must never fire (plan/39 smoke: three
		// Next.js chunks flagged on these).
		{"minified concat", `var x=(""+t)+y;`, 0},
		{"minified assign", `if((e=i++)+1){}`, 0},
		{"minified arithmetic", `var z=(n+1)*2;`, 0},
		{"user regexp", `new RegExp(userInput)`, 1},
		{"url regexp", `new RegExp(new URLSearchParams(location.search).get("q"))`, 1},
		{"constant regexp", `new RegExp("^[a-z]+$")`, 0},
	}
	for _, tc := range cases {
		if got := findRiskyRegex(tc.body); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("const re = /(a+)+$/; const ok = /ab+c/;"))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("function add(a,b){ return a+b; }"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 Info candidate, got %+v", cands)
	}
	if cands[0].Severity != "Info" {
		t.Fatalf("identify-mode hunter must emit Info, got %+v", cands[0])
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}
}
