package a01_access

// NEXT141 (a)+(b): owner/peer producer existing response se,
// extra request 0, authz cell aggregate. Lab fixture hi,
// asal target 0, own test-a/test-b hi.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// next141Server: deal/123 test-a ka private object (b/guest
// 403), mixed/2 anon chhota shape owner bada, public/3 sab
// ek shape. Cookie value sirf fixture ke andar.
func next141Server(t *testing.T, counter *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if counter != nil {
			counter.Add(1)
		}
		cookie := r.Header.Get("Cookie")
		isA := strings.Contains(cookie, "twin-a")
		isB := strings.Contains(cookie, "twin-b")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/deal/123":
			if isA {
				fmt.Fprint(w, `{"id":123,"owner":"a","amount":500,"note":"own-object"}`)
			} else {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"error":"forbidden"}`)
			}
		case "/api/mixed/2":
			if isA {
				fmt.Fprint(w, `{"id":2,"owner":"a","amount":5,"note":"full","extra":"x"}`)
			} else if isB {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"error":"forbidden"}`)
			} else {
				fmt.Fprint(w, `{"id":2}`)
			}
		case "/api/public/3":
			fmt.Fprint(w, `{"id":3,"name":"pub"}`)
		case "/api/unknown/9":
			if cookie != "" {
				fmt.Fprint(w, `{"id":9,"owner":"someone"}`)
			} else {
				// Guest 500: anon na ok na refused — boundary tay nahi.
				w.WriteHeader(500)
				fmt.Fprint(w, `{"error":"boom"}`)
			}
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"not found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func next141Sessions() []core.Session {
	return []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
	}
}

func TestNext141SwapObservationRolesAndKinds(t *testing.T) {
	srv := next141Server(t, nil)
	inv := laneInv(srv, discovery.Endpoint{Path: "/api/deal/123"})
	var obs []core.ProfileObservation
	var cells []core.CellRecord
	_, rep := DeepReplayWithOpts(laneClient(), inv, next141Sessions(), "rule-engine: next141",
		DeepReplayOpts{
			OnProfileObservation: func(o core.ProfileObservation) { obs = append(obs, o) },
			OnCell:               func(c core.CellRecord) { cells = append(cells, c) },
		})
	_ = rep
	var deal []core.ProfileObservation
	for _, o := range obs {
		if strings.HasSuffix(o.Target, "/api/deal/123") {
			deal = append(deal, o)
		}
		if o.Kind == "baseline" && o.Role == "peer" && o.Status == 200 {
			t.Fatalf("cross arm baseline bana: %+v", o)
		}
	}
	// Forward disha 3 (baseline/guest/cross); reverse baseline
	// denied par probe wahi rukta hai — kul 4, ghada nahi.
	if len(deal) != 4 {
		t.Fatalf("deal observation=%d want 4: %+v", len(deal), deal)
	}
	byRoleKind := map[string]int{}
	for _, o := range deal {
		byRoleKind[o.Role+"/"+o.Kind]++
		if o.ParamKind != "path" {
			t.Fatalf("paramkind=%q want path: %+v", o.ParamKind, o)
		}
	}
	want := map[string]int{"owner/baseline": 1, "peer/baseline": 1, "anon/baseline": 1, "peer/probe": 1}
	for k, n := range want {
		if byRoleKind[k] != n {
			t.Fatalf("role/kind %s=%d want %d (all %v)", k, byRoleKind[k], n, byRoleKind)
		}
	}
	// Reverse pair me test-b baseline peer hi, status 403 denied shape bhi emit.
	foundDeniedPeer := false
	for _, o := range deal {
		if o.Role == "peer" && o.Kind == "baseline" && o.Status == 403 {
			foundDeniedPeer = true
		}
	}
	if !foundDeniedPeer {
		t.Fatalf("denied peer baseline observation gayab: %+v", deal)
	}
	if len(cells) == 0 {
		t.Fatal("authz cell emit 0")
	}
}

func TestNext141ObservationExtraRequestZero(t *testing.T) {
	var counter atomic.Int64
	srv := next141Server(t, &counter)
	inv := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/123"},
		discovery.Endpoint{Path: "/api/public/3"})
	DeepReplayWithOpts(laneClient(), inv, next141Sessions(), "rule-engine: next141", DeepReplayOpts{})
	off := counter.Load()
	counter.Store(0)
	var obsN, cellN int
	DeepReplayWithOpts(laneClient(), inv, next141Sessions(), "rule-engine: next141",
		DeepReplayOpts{
			OnProfileObservation: func(core.ProfileObservation) { obsN++ },
			OnCell:               func(core.CellRecord) { cellN++ },
		})
	on := counter.Load()
	t.Logf("sink off requests=%d sink on requests=%d obs=%d cells=%d", off, on, obsN, cellN)
	if off == 0 || on != off {
		t.Fatalf("extra request: sink off=%d on=%d barabar chahiye", off, on)
	}
	if obsN == 0 || cellN == 0 {
		t.Fatalf("sink on par obs=%d cells=%d, dono >0 chahiye", obsN, cellN)
	}
}

func TestNext141BoundaryFourStatesFromProducer(t *testing.T) {
	srv := next141Server(t, nil)
	inv := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/123"},
		discovery.Endpoint{Path: "/api/mixed/2"},
		discovery.Endpoint{Path: "/api/public/3"})
	var obs []core.ProfileObservation
	DeepReplayWithOpts(laneClient(), inv, next141Sessions(), "rule-engine: next141",
		DeepReplayOpts{OnProfileObservation: func(o core.ProfileObservation) { obs = append(obs, o) }})
	// Never endpoint profile me hai, probe kabhi nahi hua.
	invAll := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/123"},
		discovery.Endpoint{Path: "/api/mixed/2"},
		discovery.Endpoint{Path: "/api/public/3"},
		discovery.Endpoint{Path: "/api/never/9"})
	profiles, _ := discovery.BuildProfiles(invAll)
	enriched := discovery.EnrichProfiles(profiles, obs)
	byTemplate := map[string]discovery.EndpointProfile{}
	for _, p := range enriched {
		byTemplate[p.PathTemplate] = p
	}
	if got := byTemplate["/api/deal/{id}"].AuthState; got != "auth-required" {
		t.Fatalf("private boundary=%q want auth-required (%+v)", got, byTemplate)
	}
	if got := byTemplate["/api/mixed/{id}"].AuthState; got != "mixed" {
		t.Fatalf("mixed boundary=%q want mixed", got)
	}
	if got := byTemplate["/api/public/{id}"].AuthState; got != "anon-ok" {
		t.Fatalf("public boundary=%q want anon-ok", got)
	}
	// Observation na mila: enriched row nahi, offline auth-unknown hi.
	if _, ok := byTemplate["/api/never/{id}"]; ok {
		t.Fatal("never endpoint bina observation enriched hua")
	}
	// Unknown-role producer: boundary chhoota nahi, auth-unknown +
	// boundary-not-observed wajah.
	inv2 := laneInv(srv, discovery.Endpoint{Path: "/api/unknown/9"})
	var obs2 []core.ProfileObservation
	DeepReplayWithOpts(laneClient(), inv2, []core.Session{
		{Role: "test-x", Cookie: "twin-session=twin-x"},
		{Role: "test-y", Cookie: "twin-session=twin-y"},
	}, "rule-engine: next141", DeepReplayOpts{
		OnProfileObservation: func(o core.ProfileObservation) { obs2 = append(obs2, o) }})
	profiles2, _ := discovery.BuildProfiles(inv2)
	enriched2 := discovery.EnrichProfiles(profiles2, obs2)
	if len(enriched2) != 1 || enriched2[0].AuthState != "auth-unknown" {
		t.Fatalf("unknown-role boundary=%+v want auth-unknown", enriched2)
	}
	joined := strings.Join(enriched2[0].AuthBoundary, ";")
	if !strings.Contains(joined, "boundary-not-observed") {
		t.Fatalf("boundary-not-observed wajah gayab: %q", joined)
	}
}

func next141Cand() IDORCandidate {
	return IDORCandidate{
		Endpoint: discovery.Endpoint{Method: "GET", Path: "/api/deal/123",
			URL: "http://127.0.0.1/api/deal/123?token=secretvalue"},
		Kind: "path-numeric", Param: "123",
	}
}

func TestNext141AuthzCellAggregateVerdicts(t *testing.T) {
	cand := next141Cand()
	// Candidate: two-signal reconfirmed ek disha, dusri enforced.
	cells := authzCellsForCandidate(cand, []PairResult{
		{A: "test-a", B: "test-b", Leak: true, Reconfirmed: true, Verdict: "leak",
			ABase: 200, BCross: 200, GuestStatus: 403, Control: "passed-two-signal"},
		{A: "test-b", B: "test-a", Verdict: "enforced", ABase: 200, BCross: 403, GuestStatus: 403, Control: "b-refused"},
	}, nil, "")
	if len(cells) != 1 || cells[0].Verdict != core.CellCandidate || cells[0].Method != "swap-read" {
		t.Fatalf("candidate aggregate galat: %+v", cells)
	}
	if !strings.Contains(cells[0].Signal, "two-signal") || cells[0].Probes != 2 || !cells[0].ControlOK {
		t.Fatalf("candidate signal/probes galat: %+v", cells[0])
	}
	if strings.Contains(cells[0].Endpoint, "secretvalue") {
		t.Fatalf("cell endpoint me query value: %s", cells[0].Endpoint)
	}
	// Proven-clean: dono disha enforced + guest denied.
	cells = authzCellsForCandidate(cand, []PairResult{
		{A: "test-a", B: "test-b", Verdict: "enforced", ABase: 200, BCross: 403, GuestStatus: 403, Control: "b-refused"},
		{A: "test-b", B: "test-a", Verdict: "enforced", ABase: 200, BCross: 404, GuestStatus: 401, Control: "b-refused"},
	}, nil, "")
	if len(cells) != 1 || cells[0].Verdict != core.CellProvenClean || cells[0].Probes != 1 {
		t.Fatalf("proven-clean aggregate galat: %+v", cells)
	}
	// Ek disha degraded = cell degraded, disha named.
	cells = authzCellsForCandidate(cand, []PairResult{
		{A: "test-a", B: "test-b", Verdict: "enforced", ABase: 200, BCross: 403, GuestStatus: 403, Control: "b-refused"},
		{A: "test-b", B: "test-a", Verdict: "uncertain", ABase: 500, BCross: 200, GuestStatus: 403,
			Control: "uncertain", Note: "baseline transport garbled"},
	}, nil, "")
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded || !strings.Contains(cells[0].Reason, "test-b") {
		t.Fatalf("degraded aggregate galat: %+v", cells)
	}
	// Signal-1 leak reconfirm fail = degraded, candidate nahi.
	cells = authzCellsForCandidate(cand, []PairResult{
		{A: "test-a", B: "test-b", Leak: false, Verdict: "uncertain", ABase: 200, BCross: 200,
			GuestStatus: 403, Control: "reconfirm-failed", Note: "signal-2 repeat did not reproduce"},
	}, nil, "")
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded {
		t.Fatalf("reconfirm-fail degraded chahiye: %+v", cells)
	}
	// Gated write matrix row = not-tested swap-write-put/patch + DELETE.
	cells = authzCellsForCandidate(cand, nil, []MatrixCellRecord{
		{Endpoint: cand.Endpoint.URL, Arm: "write-put", Verdict: "gated-not-run",
			Actual: "method-swap planned, not run - needs --approve idor-write"},
		{Endpoint: cand.Endpoint.URL, Arm: "write-delete", Verdict: "gated-not-run",
			Actual: "DELETE arm refused by design (destructive)"},
	}, "")
	byMethod := map[string]core.CellRecord{}
	for _, c := range cells {
		byMethod[c.Method] = c
	}
	if byMethod["swap-write-put"].Verdict != core.CellNotTested ||
		!strings.Contains(byMethod["swap-write-put"].Reason, "--approve idor-write") {
		t.Fatalf("gated write cell galat: %+v", cells)
	}
	if byMethod["swap-write-delete"].Verdict != core.CellNotTested ||
		!strings.Contains(byMethod["swap-write-delete"].Reason, "refused by design") {
		t.Fatalf("DELETE cell galat: %+v", cells)
	}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			t.Fatalf("invalid cell %s: %+v", why, c)
		}
	}
}

func TestNext141AuthzCellGuestAbsentNotClean(t *testing.T) {
	cells := authzCellsForCandidate(next141Cand(), []PairResult{
		{A: "test-a", B: "test-b", Verdict: "enforced", ABase: 200, BCross: 403, GuestStatus: 0, Control: "b-refused"},
	}, nil, "")
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded ||
		!strings.Contains(cells[0].Reason, "guest-control-absent") {
		t.Fatalf("guest absent par degraded chahiye: %+v", cells)
	}
}

func TestNext141AuthzCellUnknownArmDegraded(t *testing.T) {
	cells := authzCellsForCandidate(next141Cand(), nil, []MatrixCellRecord{
		{Endpoint: "http://127.0.0.1/api/deal/123", Arm: "future-arm-x", Verdict: "uncertain", Actual: "naya arm"},
	}, "")
	found := false
	for _, c := range cells {
		if c.Verdict == core.CellDegraded && strings.Contains(c.Reason, "unknown-matrix-arm:future-arm-x") {
			found = true
		}
	}
	if !found {
		t.Fatalf("unknown arm degraded wajah gayab: %+v", cells)
	}
}

func TestNext141NoSecretInObservationOrCell(t *testing.T) {
	srv := next141Server(t, nil)
	inv := laneInv(srv, discovery.Endpoint{Path: "/api/deal/123"})
	var obs []core.ProfileObservation
	var cells []core.CellRecord
	_, rep := DeepReplayWithOpts(laneClient(), inv, next141Sessions(), "rule-engine: next141",
		DeepReplayOpts{
			OnProfileObservation: func(o core.ProfileObservation) { obs = append(obs, o) },
			OnCell:               func(c core.CellRecord) { cells = append(cells, c) },
		})
	obsJSON, _ := json.Marshal(obs) // Body json:"-" hai, disk shape yahi
	cellJSON, _ := json.Marshal(cells)
	repJSON, _ := json.Marshal(rep)
	for _, blob := range []string{string(obsJSON), string(cellJSON), string(repJSON)} {
		for _, secret := range []string{"twin-a", "twin-b", "twin-session", "own-object", "Authorization"} {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leak in %s", secret, blob)
			}
		}
	}
	if err := core.AssertCellAccounting(cells); err != nil {
		t.Fatalf("cell accounting: %v cells=%+v", err, cells)
	}
}
