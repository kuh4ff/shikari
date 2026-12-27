package a01_access

// NEXT32 method-aware template expansion lab proof. Seeded
// httptest twin-profile shape only: chat 101 BOLA-seeded (B
// reads/shares A's chat), chat 102 clean control (B refused),
// guest denied everywhere. Seeded != payable; counts distinct
// by method+URL.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

type next32Lab struct {
	mu        sync.Mutex
	writeHits map[string]int // method+" "+path, authenticated
	guestHits map[string]int
	literal   int
	deleteHit int
}

func (l *next32Lab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		role := ""
		if strings.Contains(cookie, "session=aaa") {
			role = "test-a"
		} else if strings.Contains(cookie, "session=bbb") {
			role = "test-b"
		}
		l.mu.Lock()
		if strings.Contains(r.URL.Path, "{id}") {
			l.literal++
		}
		if r.Method == "DELETE" {
			l.deleteHit++
		}
		if isStateChangingMethod(r.Method) {
			if role == "" {
				l.guestHits[r.Method+" "+r.URL.Path]++
			} else {
				l.writeHits[r.Method+" "+r.URL.Path]++
			}
		}
		l.mu.Unlock()
		if role == "" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized","seeded":true}`))
			return
		}
		switch {
		case r.URL.Path == "/api/chats" && r.Method == "GET":
			if role == "test-a" {
				_, _ = w.Write([]byte(`{"chats":[{"id":101},{"id":102}],"seeded":true}`))
			} else {
				_, _ = w.Write([]byte(`{"chats":[],"seeded":true}`))
			}
		case r.URL.Path == "/api/chats/101":
			// SEEDED BOLA both verbs: B gets A's chat object.
			if r.Method == "POST" {
				w.WriteHeader(201)
				_, _ = w.Write([]byte(`{"id":101,"owner":"test-a","shared":true,"seeded":true}`))
			} else {
				_, _ = w.Write([]byte(`{"id":101,"owner":"test-a","title":"seeded chat","seeded":true}`))
			}
		case r.URL.Path == "/api/chats/101/share" && r.Method == "POST":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":101,"owner":"test-a","shared":true,"seeded":true}`))
		case r.URL.Path == "/api/chats/102" || r.URL.Path == "/api/chats/102/share":
			// Clean control: owner only.
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			if r.Method == "POST" {
				w.WriteHeader(201)
				_, _ = w.Write([]byte(`{"id":102,"owner":"test-a","shared":true,"seeded":true}`))
			} else {
				_, _ = w.Write([]byte(`{"id":102,"owner":"test-a","title":"clean chat","seeded":true}`))
			}
		default:
			w.WriteHeader(404)
		}
	})
}

func next32Setup(t *testing.T) (*next32Lab, *httptest.Server, discovery.Inventory, []core.Session) {
	t.Helper()
	lab := &next32Lab{writeHits: map[string]int{}, guestHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	t.Cleanup(srv.Close)
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/101"}, // concrete row: GET expansion dedup target
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"}, // duplicate row: must collapse
		discovery.Endpoint{Method: "DELETE", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "GET", Path: "/api/files/{id}/download"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "session=aaa"},
		{Role: "test-b", Cookie: "session=bbb"},
	}
	return lab, srv, inv, sessions
}

// Expansion: GET and POST on the same path are distinct rows;
// same method+path duplicates collapse; concrete GET row dedups
// only the GET expansion; unharvested template stays named.
func TestNext32MethodAwareExpansionDistinct(t *testing.T) {
	_, _, inv, sessions := next32Setup(t)
	cands := ExtractCandidates(inv)
	out := expandTemplateCandidates(laneClient(), cands, bindSessionsForClient(laneClient(), sessions))
	distinct := map[string]string{} // method+path -> kind
	for _, o := range out {
		key := methodOf(o.Endpoint) + " " + o.Endpoint.Path
		if _, dup := distinct[key]; dup {
			t.Fatalf("duplicate distinct row %s in %+v", key, out)
		}
		distinct[key] = o.Kind
	}
	want := map[string]string{
		"GET /api/chats/101":           "path-numeric",
		"GET /api/chats/102":           "path-numeric",
		"POST /api/chats/101":          "template-write",
		"POST /api/chats/102":          "template-write",
		"POST /api/chats/101/share":    "template-write",
		"POST /api/chats/102/share":    "template-write",
		"DELETE /api/chats/101":        "template-write",
		"DELETE /api/chats/102":        "template-write",
		"GET /api/files/{id}/download": "path-template",
	}
	if len(distinct) != len(want) {
		t.Fatalf("distinct expanded = %d want %d: %v", len(distinct), len(want), distinct)
	}
	for k, kind := range want {
		if distinct[k] != kind {
			t.Fatalf("row %s kind %q want %q (all %v)", k, distinct[k], kind, distinct)
		}
	}
}

// Without approve: GET template leak seeded found, every write
// row named gated-not-run, write ran 0, literal {id} ran 0.
func TestNext32TemplateWriteGatedNoApproveRanZero(t *testing.T) {
	lab, srv, inv, sessions := next32Setup(t)
	cands, rep := DeepReplay(laneClient(), inv, sessions, "rule-engine: next32")
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if len(lab.writeHits) != 0 || len(lab.guestHits) != 0 || lab.deleteHit != 0 {
		t.Fatalf("write ran without approve: auth=%v guest=%v delete=%d", lab.writeHits, lab.guestHits, lab.deleteHit)
	}
	if lab.literal != 0 {
		t.Fatalf("literal {id} probed %d times", lab.literal)
	}
	if len(cands) != 1 || cands[0].URL != srv.URL+"/api/chats/101" {
		t.Fatalf("want exactly GET chat101 seeded candidate, got %+v", cands)
	}
	gated := 0
	for _, cell := range rep.Matrix {
		if cell.Arm == "template-write" && cell.Verdict == "gated-not-run" {
			gated++
		}
	}
	if gated != 6 { // POST x2 paths x2 ids + DELETE x2 ids, distinct
		t.Fatalf("template-write gated cells = %d want 6 distinct: %+v", gated, rep.Matrix)
	}
	leakedRows := 0
	for _, er := range rep.Endpoints {
		if er.Leaked {
			leakedRows++
			if er.Method != "GET" || !strings.HasSuffix(er.URL, "/api/chats/101") {
				t.Fatalf("leaked row must be GET chat101 only: %+v", er)
			}
		}
		if strings.HasSuffix(er.URL, "/102") && er.Leaked {
			t.Fatalf("clean control 102 leaked: %+v", er)
		}
	}
	if leakedRows != 1 || rep.Leaked != 1 {
		t.Fatalf("distinct leaked rows = %d rep.Leaked=%d want 1/1", leakedRows, rep.Leaked)
	}
	t.Logf("NEXT32 no-approve distinct: extracted=%d tested=%d leaked=%d gated-write-cells=%d write-ran=0 literal=0",
		rep.Extracted, rep.Tested, rep.Leaked, gated)
}

// With approve: own-object POST rows probe with POST, seeded
// 101 leaks two-signal, clean 102 enforced, guest denied,
// DELETE still ran 0.
func TestNext32TemplateWriteApprovedOwnObject(t *testing.T) {
	lab, srv, inv, sessions := next32Setup(t)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, sessions, "rule-engine: next32",
		DeepReplayOpts{ApproveWrite: true})
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if lab.deleteHit != 0 {
		t.Fatalf("DELETE ran %d times even approved - refused by design", lab.deleteHit)
	}
	if lab.literal != 0 {
		t.Fatalf("literal {id} probed %d times", lab.literal)
	}
	if lab.writeHits["POST /api/chats/101/share"] == 0 || lab.writeHits["POST /api/chats/101"] == 0 {
		t.Fatalf("approved POST rows did not run: %v", lab.writeHits)
	}
	if len(lab.guestHits) == 0 {
		t.Fatalf("guest control never ran for write rows")
	}
	// Distinct candidates by method (proof) + URL: GET101,
	// POST101, POST101/share = 3. Clean 102 never a candidate.
	if len(cands) != 3 {
		t.Fatalf("want 3 distinct seeded candidates (GET101, POST101, POST101/share), got %+v rep=%+v", cands, rep.Endpoints)
	}
	proofs := ""
	for _, cand := range cands {
		proofs += cand.Proof + "\n"
		if strings.Contains(cand.URL, "/102") {
			t.Fatalf("clean control became candidate: %+v", cand)
		}
	}
	if !strings.Contains(proofs, "POST "+srv.URL+"/api/chats/101/share") ||
		!strings.Contains(proofs, "GET "+srv.URL+"/api/chats/101") {
		t.Fatalf("proofs must name method+URL distinctly:\n%s", proofs)
	}
	leakedDistinct := map[string]bool{}
	for _, er := range rep.Endpoints {
		if er.Leaked {
			leakedDistinct[er.Method+" "+er.URL] = true
		}
		if strings.HasSuffix(er.URL, "/102") && er.Leaked {
			t.Fatalf("clean control 102 leaked under approve: %+v", er)
		}
		for _, pr := range er.Pairs {
			if pr.Leak && !pr.Reconfirmed {
				t.Fatalf("leak without two-signal reconfirm: %+v %+v", er, pr)
			}
		}
	}
	if len(leakedDistinct) != 3 || rep.Leaked != 3 {
		t.Fatalf("distinct leaked method+URL = %v rep.Leaked=%d want 3/3", leakedDistinct, rep.Leaked)
	}
	t.Logf("NEXT32 approve distinct: extracted=%d tested=%d leaked=%d candidates=%d write-hits=%v guest-hits=%v delete=0 literal=0",
		rep.Extracted, rep.Tested, rep.Leaked, len(cands), lab.writeHits, lab.guestHits)
}

// Twin profile: GET template expands + seeded leak; POST share
// template expands distinct and stays gated without approve.
func TestNext32TwinTemplateMethodGate(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	sessions := []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
	}
	cands, rep := DeepReplay(laneClient(), inv, sessions, "rule-engine: next32-twin")
	if rep.Extracted != 4 || rep.Tested != 2 || rep.Leaked != 1 {
		t.Fatalf("twin distinct extracted/tested/leaked = %d/%d/%d want 4/2/1: %+v",
			rep.Extracted, rep.Tested, rep.Leaked, rep.Endpoints)
	}
	if len(cands) != 1 || cands[0].URL != srv.URL+"/api/chats/101" {
		t.Fatalf("twin want exactly GET chat101 seeded candidate, got %+v", cands)
	}
	gated := 0
	for _, er := range rep.Endpoints {
		if er.Method == "POST" {
			if !strings.Contains(er.Skipped, "template-write arm gated") {
				t.Fatalf("twin POST share row must be named gated: %+v", er)
			}
			gated++
		}
	}
	if gated != 2 {
		t.Fatalf("twin gated POST rows = %d want 2 distinct (101,102)", gated)
	}
}
