package a01_access

// Master-wave IDOR/AUTH lane lab proof: discovery, swap
// matrix, two-signal reconfirm, benign catch-all control,
// body-id gate, write method-swap gate. Lab servers only.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

func laneClient() *core.Client {
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"}, RateLimitPerSec: 100}
	return core.NewClient(s)
}

func laneInv(srv *httptest.Server, eps ...discovery.Endpoint) discovery.Inventory {
	for i := range eps {
		eps[i].URL = srv.URL + eps[i].Path
		if eps[i].Method == "" {
			eps[i].Method = "GET"
		}
	}
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: eps}
}

// Discovery: inventory names only deal/123 + list; the list
// body (authenticated) names 124/456/77/78 - those must enter
// the matrix without any neighbour guessing.
func TestAdvancedDiscoveryTwoSignalMatrixTwin(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/123"},
		discovery.Endpoint{Path: "/api/user/me"},
		discovery.Endpoint{Path: "/api/idor-candidates"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
	}
	cands, rep := DeepReplay(laneClient(), inv, sessions, "rule-engine: lane")
	if rep.Discovered < 4 {
		t.Fatalf("discovery must find >=4 new object surfaces from list body, got %d (%+v)", rep.Discovered, rep.Discovery)
	}
	if len(cands) != 1 || cands[0].URL != srv.URL+"/api/deal/123" {
		t.Fatalf("want exactly deal/123 candidate, got %+v", cands)
	}
	var leak *PairResult
	for _, er := range rep.Endpoints {
		for i := range er.Pairs {
			if er.Pairs[i].Leak {
				leak = &er.Pairs[i]
			}
		}
	}
	if leak == nil || !leak.Reconfirmed || len(leak.Signals) < 3 {
		t.Fatalf("leak must be two-signal reconfirmed with named signals: %+v", leak)
	}
	arms := map[string]int{}
	for _, cell := range rep.Matrix {
		arms[cell.Arm]++
		if cell.Arm == "write-delete" && cell.Verdict != "gated-not-run" {
			t.Fatalf("write-delete must stay gated without approve: %+v", cell)
		}
	}
	for _, want := range []string{"owner", "cross", "anon", "reconfirm", "own-object-control", "write-put", "write-patch", "write-delete"} {
		if arms[want] == 0 {
			t.Fatalf("swap matrix missing arm %s (arms=%v)", want, arms)
		}
	}
	if rep.MatrixCounts["cells"] != len(rep.Matrix) || rep.MatrixCounts["leak"] == 0 {
		t.Fatalf("matrix counts wrong: %v", rep.MatrixCounts)
	}
}

// Benign control: authenticated catch-all shell returns the
// same body for every id; guest denied. Single-signal logic
// calls this a leak; own-object control must downgrade it.
func TestAdvancedCatchAllShellDowngraded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/deals", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=") {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"path":"/api/deal/1"},{"path":"/api/deal/2"}]}`))
	})
	mux.HandleFunc("/api/deal/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=") {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"shell":"dashboard","seeded":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/1"},
		discovery.Endpoint{Path: "/api/deals"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "session=aaa"},
		{Role: "test-b", Cookie: "session=bbb"},
	}
	cands, rep := DeepReplay(laneClient(), inv, sessions, "rule-engine: lane")
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("catch-all shell must produce 0 candidates, got cands=%+v leaked=%d", cands, rep.Leaked)
	}
	found := false
	for _, er := range rep.Endpoints {
		for _, pr := range er.Pairs {
			if pr.Control == "catch-all-shell" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("expected a catch-all-shell downgrade in pairs: %+v", rep.Endpoints)
	}
}

// Body-id: gated without approve (named, not run), probed
// with approve using a harvested own id.
func TestAdvancedBodyIDGate(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/idor-candidates", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=") {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"candidates":[{"path":"/api/deal/123"}]}`))
	})
	mux.HandleFunc("/api/deal/lookup", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=") {
			w.WriteHeader(401)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["deal_id"] == float64(123) {
			_, _ = w.Write([]byte(`{"id":123,"owner":"test-a","amount":100}`))
			return
		}
		w.WriteHeader(404)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "POST", Path: "/api/deal/lookup", JSONFields: []string{"deal_id"}},
		discovery.Endpoint{Path: "/api/idor-candidates"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "session=aaa"},
		{Role: "test-b", Cookie: "session=bbb"},
	}
	cands, rep := DeepReplay(laneClient(), inv, sessions, "rule-engine: lane")
	if len(cands) != 0 {
		t.Fatalf("body-id without approve must not probe, got %+v", cands)
	}
	gated := false
	for _, cell := range rep.Matrix {
		if cell.Arm == "body-id" && cell.Verdict == "gated-not-run" {
			gated = true
		}
	}
	if !gated {
		t.Fatalf("body-id gated cell missing: %+v", rep.Matrix)
	}
	cands, rep = DeepReplayWithOpts(laneClient(), inv, sessions, "rule-engine: lane",
		DeepReplayOpts{ApproveBodyID: true})
	found := false
	for _, c := range cands {
		if c.URL == srv.URL+"/api/deal/lookup" {
			found = true
		}
	}
	if !found {
		t.Fatalf("approved body-id must find lookup leak, cands=%+v rep=%+v", cands, rep.Endpoints)
	}
}

// Write method-swap approved: PUT accepted but no state
// change on owner re-read = uncertain, never proof; DELETE
// stays refused by design even when approved.
func TestAdvancedWriteGateApproved(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Path: "/api/deal/123"},
		discovery.Endpoint{Path: "/api/idor-candidates"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
	}
	_, rep := DeepReplayWithOpts(laneClient(), inv, sessions, "rule-engine: lane",
		DeepReplayOpts{ApproveWrite: true})
	seen := map[string]string{}
	for _, cell := range rep.Matrix {
		if strings.HasPrefix(cell.Arm, "write-") {
			seen[cell.Arm] = cell.Verdict + "|" + cell.Actual
		}
	}
	if !strings.HasPrefix(seen["write-delete"], "gated-not-run") {
		t.Fatalf("DELETE must stay gated even approved: %v", seen)
	}
	if strings.HasPrefix(seen["write-put"], "leak") {
		t.Fatalf("PUT 200 without state change must not be leak proof: %v", seen)
	}
	if seen["write-put"] == "" {
		t.Fatalf("write-put cell missing: %v", seen)
	}
}
