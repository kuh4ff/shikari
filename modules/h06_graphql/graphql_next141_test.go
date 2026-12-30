package h06_graphql

// NEXT141 (b4): GraphQL cell — liveness bina clean nahi,
// bina approve not-tested ran 0 counting se.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func next141GQLClient() *core.Client {
	return core.NewClient(&core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100})
}

func TestNext141GraphQLCellVerdicts(t *testing.T) {
	var counter atomic.Int64
	mode := "disabled"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.Add(1)
		w.Header().Set("Content-Type", "application/json")
		body := make([]byte, 8192)
		n, _ := r.Body.Read(body)
		q := string(body[:n]) + r.URL.RawQuery
		switch {
		case strings.Contains(q, "__schema"):
			switch mode {
			case "enabled":
				fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query","fields":[{"name":"user","args":[{"name":"id"}]}]},"mutationType":{"name":"Mutation","fields":[{"name":"updateUser"}]},"types":[{"name":"User"}]}}}`)
			case "suggest":
				fmt.Fprint(w, `{"errors":[{"message":"Cannot query field \"usr\". Did you mean \"user\"?"}]}`)
			default:
				fmt.Fprint(w, `{"errors":[{"message":"introspection disabled"}]}`)
			}
		case strings.Contains(q, "__typename"):
			if mode == "authwall" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"errors":[{"message":"unauthorized"}]}`)
				return
			}
			fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/graphql", URL: srv.URL + "/graphql", Protocol: "graphql"},
		{Method: "POST", Path: "/graphql", URL: srv.URL + "/graphql", Protocol: "graphql"}, // dup
	}}
	run := func(approved bool) ([]core.CellRecord, []core.Candidate) {
		var cells []core.CellRecord
		cands := IntrospectWithCells(next141GQLClient(), inv, approved,
			func(c core.CellRecord) { cells = append(cells, c) })
		return cells, cands
	}
	// Bina approve: ran 0, ek deduped not-tested cell.
	counter.Store(0)
	cells, cands := run(false)
	if counter.Load() != 0 || len(cands) != 0 {
		t.Fatalf("bina approve requests=%d cands=%d want 0/0", counter.Load(), len(cands))
	}
	if len(cells) != 1 || cells[0].Verdict != core.CellNotTested ||
		!strings.Contains(cells[0].Reason, "needs --approve graphql") {
		t.Fatalf("not-tested cell galat: %+v", cells)
	}
	// Disabled + liveness 200 = proven-clean, ControlOK liveness.
	mode = "disabled"
	cells, cands = run(true)
	if len(cells) != 1 || cells[0].Verdict != core.CellProvenClean || !cells[0].ControlOK || cells[0].Probes < 1 {
		t.Fatalf("disabled clean cell galat: %+v cands=%v", cells, cands)
	}
	// Enabled = candidate.
	mode = "enabled"
	cells, cands = run(true)
	if len(cells) != 1 || cells[0].Verdict != core.CellCandidate || len(cands) != 1 ||
		!strings.Contains(cells[0].Signal, "introspection enabled") {
		t.Fatalf("enabled candidate cell galat: %+v cands=%v", cells, cands)
	}
	// Suggestion leak = candidate, signal alag named.
	mode = "suggest"
	cells, _ = run(true)
	if len(cells) != 1 || cells[0].Verdict != core.CellCandidate ||
		!strings.Contains(cells[0].Signal, "suggestion") {
		t.Fatalf("suggestion cell galat: %+v", cells)
	}
	// Liveness fail = degraded, clean kabhi nahi.
	mode = "authwall"
	cells, cands = run(true)
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded || len(cands) != 0 ||
		!strings.Contains(cells[0].Reason, "liveness") {
		t.Fatalf("liveness-fail degraded chahiye: %+v", cells)
	}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			t.Fatalf("invalid cell %s %+v", why, c)
		}
	}
}
