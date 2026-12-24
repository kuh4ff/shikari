package ormleak

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestFindORM(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		baseline string
		want     int
	}{
		{"sequelize leak", `SequelizeDatabaseError: invalid input`, `{"ok":true}`, 1},
		{"hibernate leak", `org.hibernate.exception.SQLGrammarException`, `{}`, 1},
		{"clean", `{"users":[]}`, `{"users":[]}`, 0},
		{"baseline contains signal", `Sequelize error`, `Sequelize is our ORM (docs)`, 0},
		{"prisma leak", `PrismaClientKnownRequestError`, `{"ok":true}`, 1},
	}
	for _, tc := range cases {
		if got := findORM(tc.body, tc.baseline); len(got) != tc.want {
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
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`SequelizeDatabaseError: syntax error at or near "'"`))
			return
		}
		_, _ = w.Write([]byte(`{"users":[]}`))
	})
	mux.HandleFunc("/api/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/users", URL: srv.URL + "/api/users", Params: []string{"q"}},
		{Method: "GET", Path: "/api/clean", URL: srv.URL + "/api/clean", Params: []string{"q"}},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %+v", cands)
	}
	if cands[0].Severity != "Low" {
		t.Fatalf("want Low severity, got %+v", cands[0])
	}
	ok, _ := (Hunter{}).Reconfirm(c, cands[0])
	if !ok {
		t.Fatal("want reconfirm to reproduce")
	}
}
