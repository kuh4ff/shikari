package protopollution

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

func TestFindPollutionSinks(t *testing.T) {
	cases := []struct {
		name  string
		chunk string
		want  int
	}{
		{"__proto__ literal", `obj["__proto__"] = polluted;`, 1},
		{"Object.assign from JSON.parse", `Object.assign({}, JSON.parse(location.search));`, 1},
		{"deep merge from query", `merge(target, query);`, 1},
		{"Object.assign of constants is a miss", `Object.assign({}, defaults);`, 0},
		{"merge of constants is a miss", `merge(target, defaults);`, 0},
		// Baseline-contains-signal: the word "prototype" alone is not
		// a __proto__ sink.
		{"prototype word only", `MyClass.prototype.render = function() {};`, 0},
		{"constructor word only", `obj.constructor.name;`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findPollutionSinks(tc.chunk); len(got) != tc.want {
				t.Fatalf("got %d sinks (%v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`const cfg = {}; Object.assign(cfg, JSON.parse(location.search));`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`const cfg = {}; Object.assign(cfg, defaults);`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
			{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC33-001" || got[0].Module != "bc_prototype-pollution" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Low" || got[0].URL != srv.URL+"/app.js" {
		t.Fatalf("clean chunk flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
