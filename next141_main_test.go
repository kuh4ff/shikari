package main

// NEXT141 (b5)(b6)(c)(d) + approve gate counting twin.
// Lab fixture hi, asal target 0.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/core/api"
	"shikari/core/intercept"
	"shikari/core/planner"
	"shikari/discovery"
	a01 "shikari/modules/a01_access"
	h06 "shikari/modules/h06_graphql"
	h08 "shikari/modules/h08_race"
)

func next141Scope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, RateLimitPerSec: 100}
}

func TestNext141RaceCellVerdicts(t *testing.T) {
	// Candidate variance, invariant not proven named.
	c := raceCellFor("http://127.0.0.1/api/coupon", &h08.Result{
		Count: 5, Statuses: []int{200, 200, 200, 200, 200}, NormalisedDiffer: true}, nil)
	if c.Verdict != core.CellCandidate || !strings.Contains(c.Signal, "invariant not proven") {
		t.Fatalf("race candidate cell galat: %+v", c)
	}
	// Proven-clean: saare 5 ek hi 2xx, signal seema sach.
	c = raceCellFor("http://127.0.0.1/api/coupon", &h08.Result{
		Count: 5, Statuses: []int{200, 200, 200, 200, 200}}, nil)
	if c.Verdict != core.CellProvenClean || !c.ControlOK ||
		!strings.Contains(c.Signal, "state invariant NOT tested") {
		t.Fatalf("race clean cell galat: %+v", c)
	}
	// 4xx mix / inconclusive = degraded, jhootha ControlOK nahi.
	c = raceCellFor("http://127.0.0.1/api/coupon", &h08.Result{
		Count: 5, Statuses: []int{200, 403, 403, 403, 403}, Inconclusive: true}, nil)
	if c.Verdict != core.CellDegraded || c.ControlOK {
		t.Fatalf("race degraded cell galat: %+v", c)
	}
	// Send error = degraded wajah named.
	c = raceCellFor("http://127.0.0.1/api/coupon", nil, fmt.Errorf("dial refused"))
	if c.Verdict != core.CellDegraded || !strings.Contains(c.Reason, "dial refused") {
		t.Fatalf("race error cell galat: %+v", c)
	}
	// Not-tested har known target par, wajah verbatim.
	var cells []core.CellRecord
	n := emitRaceNotTested([]string{"http://127.0.0.1/a", "http://127.0.0.1/b"},
		"needs --approve race", func(r core.CellRecord) { cells = append(cells, r) })
	if n != 2 || len(cells) != 2 || cells[0].Verdict != core.CellNotTested ||
		cells[0].Reason != "needs --approve race" || cells[0].Probes != 0 {
		t.Fatalf("race not-tested galat n=%d %+v", n, cells)
	}
	if ok, why := core.ValidCellRecord(cells[0]); !ok {
		t.Fatalf("invalid race cell %s", why)
	}
}

func TestNext141ApproveGateRanZeroCells(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":1,"name":"alice","order_id":7}`)
	}))
	defer srv.Close()
	count := func(key string) int { mu.Lock(); defer mu.Unlock(); return counts[key] }
	sessions := []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
	}
	var cells []core.CellRecord
	collect := func(c core.CellRecord) { cells = append(cells, c) }
	// Arm 1+2: body-id POST + write PUT bina approve.
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/api/order/lookup", URL: srv.URL + "/api/order/lookup", JSONFields: []string{"order_id"}},
		{Method: "PUT", Path: "/api/deal/123", URL: srv.URL + "/api/deal/123"},
		{Method: "DELETE", Path: "/api/deal/456", URL: srv.URL + "/api/deal/456"},
	}}
	a01.DeepReplayWithOpts(core.NewClient(next141Scope()), inv, sessions, "rule-engine: next141",
		a01.DeepReplayOpts{OnCell: collect})
	if count("POST /api/order/lookup") != 0 || count("PUT /api/deal/123") != 0 {
		t.Fatalf("bina approve gated request chala: %v", counts)
	}
	// DELETE approved par bhi 0.
	a01.DeepReplayWithOpts(core.NewClient(next141Scope()), inv, sessions, "rule-engine: next141",
		a01.DeepReplayOpts{ApproveWrite: true, OnCell: collect})
	if count("DELETE /api/deal/456") != 0 {
		t.Fatalf("DELETE approved par chala: %v", counts)
	}
	// Arm 3: mass-assign bina approve mutation 0 (baseline GET chala).
	dir := t.TempDir()
	rec := intercept.RecordedRequest{ID: "req-1", Method: "GET", URL: srv.URL + "/api/users/1",
		Host: strings.TrimPrefix(srv.URL, "http://"), Path: "/api/users/1",
		Headers: map[string]string{"Content-Type": "application/json"}}
	line, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), append(line, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := api.New(api.Options{RunDir: dir, OutDir: dir, Scope: next141Scope(),
		Client: core.NewClient(next141Scope()), Approved: false, MassAssign: true, OnCell: collect})
	if _, err := eng.Run(); err != nil {
		t.Fatalf("api Run: %v", err)
	}
	if count("PATCH /api/users/1") != 0 {
		t.Fatalf("mass-assign mutation bina approve chala: %v", counts)
	}
	// Arm 4: graphql bina approve ran 0.
	gqlInv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/graphql", URL: srv.URL + "/graphql", Protocol: "graphql"}}}
	h06.IntrospectWithCells(core.NewClient(next141Scope()), gqlInv, false, collect)
	if count("POST /graphql") != 0 {
		t.Fatalf("graphql bina approve chala: %v", counts)
	}
	// Arm 5: race bina approve ran 0 (emit hi, send 0).
	emitRaceNotTested([]string{srv.URL + "/api/coupon"}, "needs --approve race", collect)
	if count("GET /api/coupon") != 0 {
		t.Fatalf("race bina approve chala: %v", counts)
	}
	// Har arm ka not-tested cell wajah ke saath.
	byMethod := map[string]core.CellRecord{}
	for _, c := range cells {
		if c.Verdict == core.CellNotTested {
			byMethod[c.Method] = c
		}
	}
	for _, m := range []string{"swap-body-id", "template-write", "mass-assign-extra-field",
		"graphql-introspection", "last-byte-variance"} {
		c, ok := byMethod[m]
		if !ok || c.Reason == "" || c.Probes != 0 {
			t.Fatalf("gate cell %s gayab/galat: %+v (cells %+v)", m, c, cells)
		}
	}
	t.Logf("gate counts=%v not-tested methods=%d", counts, len(byMethod))
}

func next141Hyp(class, endpoint, param string) planner.Hypothesis {
	return planner.Hypothesis{ID: "h-" + class + param, Endpoint: endpoint, Class: class,
		Param: param, Status: planner.StatusOpen, Claim: "claim"}
}

func TestNext141CloseHypothesesAuthzFalsify(t *testing.T) {
	hyps := []planner.Hypothesis{
		next141Hyp(planner.ClassAuthz, "GET /api/deal/{id}", "123"),
		next141Hyp(planner.ClassAuthz, "POST /api/order/lookup", "order_id"),
		next141Hyp(planner.ClassAPISurface, "PATCH /api/users/1", ""),
		next141Hyp(planner.ClassRace, "GET /api/coupon", ""),
		next141Hyp(planner.ClassLogic, "POST /api/pay", "amount"),
	}
	cells := []core.CellRecord{
		{Endpoint: "http://h/api/deal/123", Param: "123", ParamKind: "path", Class: "authz",
			Method: "swap-read", Runner: "a01-access", Verdict: core.CellProvenClean,
			Probes: 1, ControlOK: true, Signal: "cross denied"},
		{Endpoint: "http://h/api/deal/123", Param: "123", ParamKind: "path", Class: "authz",
			Method: "swap-write-put", Runner: "a01-access", Verdict: core.CellNotTested,
			Reason: "needs --approve idor-write"},
		{Endpoint: "http://h/api/order/lookup", Param: "order_id", ParamKind: "post-json", Class: "authz",
			Method: "swap-body-id", Runner: "a01-access", Verdict: core.CellNotTested,
			Reason: "body-id arm gated - needs --approve idor-body"},
		{Endpoint: "http://h/api/users/1", Class: "api-surface", Method: "mass-assign-extra-field",
			Runner: "api-massassign", Verdict: core.CellProvenClean, Probes: 3, ControlOK: true,
			Signal: "all fields enforced"},
		{Endpoint: "http://h/api/coupon", Class: "race", Method: "last-byte-variance",
			Runner: "h08-race", Verdict: core.CellProvenClean, Probes: 5, ControlOK: true,
			Signal: "no variance; state invariant NOT tested"},
	}
	falsified, open := closeHypothesesFromCells(hyps, cells)
	if falsified != 1 || open != 4 {
		t.Fatalf("falsified=%d open=%d want 1/4 (%+v)", falsified, open, hyps)
	}
	if hyps[0].Status != planner.StatusFalsified ||
		!strings.Contains(hyps[0].CloseReason, "read claim hi falsified") {
		t.Fatalf("authz falsify wajah galat: %+v", hyps[0])
	}
	if !strings.Contains(hyps[1].CloseReason, "--approve idor-body") {
		t.Fatalf("gated body-id still-open wajah galat: %q", hyps[1].CloseReason)
	}
	if !strings.Contains(hyps[2].CloseReason, "api-surface cells clean 1") ||
		!strings.Contains(hyps[2].CloseReason, "falsify nahi") {
		t.Fatalf("api still-open wajah galat: %q", hyps[2].CloseReason)
	}
	if !strings.Contains(hyps[3].CloseReason, "invariant untested") {
		t.Fatalf("race still-open wajah galat: %q", hyps[3].CloseReason)
	}
	if hyps[4].Status == planner.StatusFalsified {
		t.Fatal("logic falsified galat")
	}
}

func TestNext141CloseHypothesesNoCrossClassFalsify(t *testing.T) {
	// Authz clean cell injection ko falsify nahi karega, sqli
	// clean authz ko nahi — dono disha.
	hyps := []planner.Hypothesis{
		next141Hyp(planner.ClassInjection, "GET /api/deal/123", "123"),
		next141Hyp(planner.ClassAuthz, "GET /api/search", "q"),
	}
	cells := []core.CellRecord{
		{Endpoint: "http://h/api/deal/123", Param: "123", Class: "authz", Method: "swap-read",
			Runner: "a01-access", Verdict: core.CellProvenClean, Probes: 1, ControlOK: true, Signal: "cross denied"},
		{Endpoint: "http://h/api/search", Param: "q", Class: "sqli", Method: "error+boolean",
			Runner: "sqli-deep", Verdict: core.CellProvenClean, Probes: 4, ControlOK: true, Signal: "no signal"},
		{Endpoint: "http://h/api/search", Param: "q", Class: "mystery-class", Method: "x",
			Runner: "x", Verdict: core.CellProvenClean, Probes: 1, ControlOK: true, Signal: "s"},
	}
	falsified, _ := closeHypothesesFromCells(hyps, cells)
	if falsified != 0 {
		t.Fatalf("cross-class falsify hua: %+v", hyps)
	}
	for _, h := range hyps {
		if h.Status == planner.StatusFalsified {
			t.Fatalf("cross-class falsified: %+v", h)
		}
	}
	if !strings.Contains(hyps[1].CloseReason, "mystery-class") {
		t.Fatalf("unknown class wajah me named nahi: %q", hyps[1].CloseReason)
	}
}

// next141AuthWall: cookie bina 401, test-a cookie saath 200
// benign (payload echo 0).
func next141AuthWall(t *testing.T, counter *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if counter != nil {
			counter.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.Header.Get("Cookie"), "twin-a") {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"login required"}`)
			return
		}
		fmt.Fprint(w, `{"ok":true,"result":"benign"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func next141ChainExec(srv *httptest.Server, sessions []core.Session, cells *[]core.CellRecord) chainGenerationExecutor {
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/fetch", URL: srv.URL + "/api/fetch?url=benign", Params: []string{"url"}},
	}}
	opts := core.RunOptions{OnCell: func(c core.CellRecord) { *cells = append(*cells, c) }}
	return chainGenerationExecutor{client: core.NewClient(next141Scope()), scope: next141Scope(),
		inv: inv, opts: opts, sessions: sessions}
}

func next141Hop(srv *httptest.Server) chainGenerationHop {
	return chainGenerationHop{Host: "127.0.0.1", Hop: chainNextHop{
		ChainID: "chain.sqli-auth", StepID: "validate-data-position", Hunter: "H12",
		State: "hypothesised", Endpoint: srv.URL + "/api/fetch", Param: "url", Method: "GET"}}
}

func TestNext141ChainHopCookieThreadAuthWall(t *testing.T) {
	var counter atomic.Int64
	srv := next141AuthWall(t, &counter)
	var cells []core.CellRecord
	exec := next141ChainExec(srv, []core.Session{
		{Role: "test-b", Cookie: "twin-session=twin-b"},
		{Role: "test-a", Cookie: "twin-session=twin-a"},
	}, &cells)
	hop := next141Hop(srv)
	hop.Hop.ChainID, hop.Hop.StepID = "chain.proto-pollution", "dom-xss-shape"
	probe := exec.execute(hop, 24)
	if probe.Outcome != "probed-clean" && probe.Outcome != "probed-candidate" {
		t.Fatalf("cookie thread hop outcome=%q reason=%q cells=%+v", probe.Outcome, probe.Reason, cells)
	}
	if len(cells) == 0 {
		t.Fatal("hop cell ledger me forward nahi hua")
	}
	// Bearer-only: blocked:no-cookie-session, ran 0.
	counter.Store(0)
	cells = nil
	exec = next141ChainExec(srv, []core.Session{
		{Role: "test-a", Headers: map[string]string{"Authorization": "Bearer lab-token"}},
	}, &cells)
	probe = exec.execute(next141Hop(srv), 24)
	if probe.Outcome != "blocked:no-cookie-session" || probe.Probes != 0 || counter.Load() != 0 {
		t.Fatalf("bearer hop=%+v requests=%d want blocked:no-cookie-session ran 0", probe, counter.Load())
	}
}

func TestNext141ChainHopNoCleanCellBlocked(t *testing.T) {
	srv := next141AuthWall(t, nil)
	var cells []core.CellRecord
	// Session hi nahi: anon auth-wall, probed-clean jhooth band.
	exec := next141ChainExec(srv, nil, &cells)
	probe := exec.execute(next141Hop(srv), 24)
	if probe.Outcome != "blocked:no-clean-cell" {
		t.Fatalf("auth-wall hop outcome=%q want blocked:no-clean-cell reason=%q cells=%+v",
			probe.Outcome, probe.Reason, cells)
	}
	if !strings.Contains(probe.Reason, "session-absent") {
		t.Fatalf("session-absent wajah gayab: %q", probe.Reason)
	}
}

func TestNext141RestrictedInventoryExactBind(t *testing.T) {
	inv := discovery.Inventory{Target: "app.example.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/deal/{id}", URL: "http://app.example.test/api/deal/123", Params: []string{"id"}},
		{Method: "POST", Path: "/api/deal/{id}", URL: "http://app.example.test/api/deal/123", Params: []string{"id"}},
		{Method: "GET", Path: "/api/deal/{id}", URL: "http://other.example.test/api/deal/123", Params: []string{"id"}},
		{Method: "GET", Path: "/api/deal/{id}", URL: "http://app.example.test/api/deal/123", Params: []string{"q"}},
	}}
	hop := chainNextHop{Endpoint: "http://app.example.test/api/deal/123", Param: "id", Method: "GET"}
	got, why := restrictedInventory(inv, hop)
	if len(got.Endpoints) != 1 || got.Endpoints[0].Method != "GET" ||
		!strings.Contains(got.Endpoints[0].URL, "app.example.test") {
		t.Fatalf("exact bind galat why=%q rows=%+v", why, got.Endpoints)
	}
	// Param na mile to khaali, path fallback spray 0.
	hop.Param = "missing"
	got, why = restrictedInventory(inv, hop)
	if len(got.Endpoints) != 0 || why == "" {
		t.Fatalf("param-miss fallback spray: rows=%+v why=%q", got.Endpoints, why)
	}
	// Method gayab = fail-closed blocked:no-method-bind.
	hop.Param, hop.Method = "id", ""
	got, why = restrictedInventory(inv, hop)
	if len(got.Endpoints) != 0 || why != "blocked:no-method-bind" {
		t.Fatalf("method-khaali fail-closed nahi: rows=%+v why=%q", got.Endpoints, why)
	}
	// Dusra host hop ko row nahi.
	hop.Method = "GET"
	hop.Endpoint = "http://third.example.test/api/deal/123"
	got, _ = restrictedInventory(inv, hop)
	if len(got.Endpoints) != 0 {
		t.Fatalf("dusre host ka row mila: %+v", got.Endpoints)
	}
}
