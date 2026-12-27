package a01_access

// NEXT33 204/empty-body verdict honesty lab proof. Seeded
// httptest shapes only; seeded != payable, counts distinct
// by method+URL. Core assertions: status alone never leaks,
// uncertain is named with its reason in the report summary,
// uncertain never becomes a candidate, clean control stays
// enforced, write without approve still runs 0.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

type next33Lab struct {
	mu        sync.Mutex
	writeHits map[string]int
	literal   int
	deleteHit int
	marker    bool // POST share 101: B gets marker body instead of 204
}

func (l *next33Lab) handler() http.Handler {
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
		if isStateChangingMethod(r.Method) && role != "" {
			l.writeHits[r.Method+" "+r.URL.Path]++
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
		case r.URL.Path == "/api/chats/101" && r.Method == "GET":
			// Seeded GET BOLA: B reads A's chat body.
			_, _ = w.Write([]byte(`{"id":101,"owner":"test-a","title":"seeded chat","seeded":true}`))
		case r.URL.Path == "/api/chats/102" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":102,"owner":"test-a","title":"clean chat","seeded":true}`))
		case r.URL.Path == "/api/chats/101/share" && r.Method == "POST":
			// 204 share-create: both accounts accepted, no body.
			if l.marker && role == "test-b" {
				w.WriteHeader(201)
				_, _ = w.Write([]byte(`{"id":101,"note":"seeded-owner-marker-101","seeded":true}`))
				return
			}
			w.WriteHeader(204)
		case r.URL.Path == "/api/chats/102/share" && r.Method == "POST":
			// Clean control: owner 204, cross refused.
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			w.WriteHeader(204)
		case r.URL.Path == "/api/notes/201" && r.Method == "GET":
			w.WriteHeader(204) // empty success for both accounts
		case r.URL.Path == "/api/notes/202" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(204)
		case r.URL.Path == "/api/deal/123" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":123,"owner":"test-a","seeded":true}`))
		case r.URL.Path == "/api/deal" && r.Method == "POST":
			var body struct {
				DealID int `json:"deal_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.DealID != 123 {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(204) // body-id empty success both accounts
		default:
			w.WriteHeader(404)
		}
	})
}

func next33Sessions() []core.Session {
	return []core.Session{
		{Role: "test-a", Cookie: "session=aaa", Markers: []string{"seeded-owner-marker-101"}},
		{Role: "test-b", Cookie: "session=bbb"},
	}
}

func pairFor(t *testing.T, rep *DeepReport, method, urlSuffix, a, b string) PairResult {
	t.Helper()
	for _, er := range rep.Endpoints {
		if er.Method == method && strings.HasSuffix(er.URL, urlSuffix) {
			for _, p := range er.Pairs {
				if p.A == a && p.B == b {
					return p
				}
			}
		}
	}
	t.Fatalf("pair %s %s %s->%s not found in %+v", method, urlSuffix, a, b, rep.Endpoints)
	return PairResult{}
}

// Approved 204 share surface: GET seeded leak stays the only
// candidate; POST 101/share is named uncertain-empty-body
// (both directions), clean POST 102/share forward pair is
// enforced from the cross refusal, uncertain summary carries
// distinct count + reasons, write ran only behind approve.
func TestNext33EmptyBody204WriteUncertainNamed(t *testing.T) {
	lab := &next33Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next33", DeepReplayOpts{ApproveWrite: true})
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if lab.literal != 0 || lab.deleteHit != 0 {
		t.Fatalf("literal=%d delete=%d want 0/0", lab.literal, lab.deleteHit)
	}
	if len(cands) != 1 || cands[0].URL != srv.URL+"/api/chats/101" {
		t.Fatalf("want exactly GET chat101 seeded candidate, got %+v", cands)
	}
	if rep.Leaked != 1 {
		t.Fatalf("leaked distinct = %d want 1 (GET 101 only)", rep.Leaked)
	}
	for _, dir := range [][2]string{{"test-a", "test-b"}, {"test-b", "test-a"}} {
		p := pairFor(t, rep, "POST", "/api/chats/101/share", dir[0], dir[1])
		if p.Leak || p.Verdict != "uncertain" || p.Control != controlUncertainEmptyBody {
			t.Fatalf("POST 101/share %s->%s must be named uncertain-empty-body, got %+v", dir[0], dir[1], p)
		}
		if p.ABase != 204 || p.BCross != 204 {
			t.Fatalf("POST 101/share %s->%s statuses %d/%d want 204/204 (cross must be probed)", dir[0], dir[1], p.ABase, p.BCross)
		}
		if !strings.Contains(p.Note, "status alone never leaks") || !strings.Contains(p.Note, "guest denied") {
			t.Fatalf("uncertain reason must name guest + status-alone rule: %q", p.Note)
		}
	}
	clean := pairFor(t, rep, "POST", "/api/chats/102/share", "test-a", "test-b")
	if clean.Leak || clean.Verdict != "enforced" || clean.BCross != 403 {
		t.Fatalf("clean 102/share forward pair must be enforced from cross refusal, got %+v", clean)
	}
	// Uncertain accounting: distinct method+URL rows with an
	// uncertain pair and no leak = POST 101/share, POST
	// 102/share (reverse no-baseline), GET 102 (reverse
	// no-baseline) = 3; named pair rows = 4.
	if rep.Uncertain != 3 || len(rep.UncertainRows) != 4 {
		t.Fatalf("uncertain distinct/rows = %d/%d want 3/4: %+v", rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	emptyRows := 0
	for _, row := range rep.UncertainRows {
		if row.Reason == "" || row.Control == "" {
			t.Fatalf("uncertain row missing control/reason: %+v", row)
		}
		if row.Control == controlUncertainEmptyBody {
			emptyRows++
			if row.Method != "POST" || !strings.HasSuffix(row.URL, "/api/chats/101/share") {
				t.Fatalf("empty-body row must be POST 101/share: %+v", row)
			}
		}
	}
	if emptyRows != 2 {
		t.Fatalf("uncertain-empty-body rows = %d want 2 (both directions)", emptyRows)
	}
	t.Logf("NEXT33 approve distinct: extracted=%d tested=%d leaked=%d candidates=%d uncertain-distinct=%d uncertain-rows=%d empty-body-rows=%d write-hits=%v literal=0 delete=0",
		rep.Extracted, rep.Tested, rep.Leaked, len(cands), rep.Uncertain, len(rep.UncertainRows), emptyRows, lab.writeHits)
}

// Without approve the 204 write surface is still gated-not-run:
// ran 0, and gated rows are not dressed up as uncertain.
func TestNext33EmptyBodyWriteGatedNoApproveRanZero(t *testing.T) {
	lab := &next33Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplay(laneClient(), inv, next33Sessions(), "rule-engine: next33")
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if len(lab.writeHits) != 0 {
		t.Fatalf("write ran without approve: %v", lab.writeHits)
	}
	if len(cands) != 1 {
		t.Fatalf("want GET 101 candidate only, got %+v", cands)
	}
	for _, row := range rep.UncertainRows {
		if row.Method == "POST" {
			t.Fatalf("gated POST row must not appear as uncertain: %+v", row)
		}
	}
	gated := 0
	for _, er := range rep.Endpoints {
		if er.Method == "POST" && strings.Contains(er.Skipped, "template-write arm gated") {
			gated++
		}
	}
	if gated != 2 {
		t.Fatalf("gated POST rows = %d want 2 distinct", gated)
	}
}

// GET 204 empty-body: both-empty is named uncertain, clean
// cross-refused is enforced, candidates 0.
func TestNext33EmptyBodyGETUncertainNamed(t *testing.T) {
	lab := &next33Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/notes/201"},
		discovery.Endpoint{Method: "GET", Path: "/api/notes/202"},
	)
	cands, rep := DeepReplay(laneClient(), inv, next33Sessions(), "rule-engine: next33")
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("204 GET surface must produce 0 candidates/leaks, got cands=%+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "GET", "/api/notes/201", "test-a", "test-b")
	if p.Leak || p.Verdict != "uncertain" || p.Control != controlUncertainEmptyBody || p.ABase != 204 || p.BCross != 204 {
		t.Fatalf("GET 201 must be named uncertain-empty-body 204/204, got %+v", p)
	}
	clean := pairFor(t, rep, "GET", "/api/notes/202", "test-a", "test-b")
	if clean.Verdict != "enforced" || clean.BCross != 403 {
		t.Fatalf("GET 202 clean must be enforced, got %+v", clean)
	}
	if rep.Uncertain != 2 {
		t.Fatalf("uncertain distinct = %d want 2 (201 empty-body + 202 reverse no-baseline): %+v", rep.Uncertain, rep.UncertainRows)
	}
}

// Body-id 204: approved arm classifies empty-body instead of
// generic no-baseline; candidates 0.
func TestNext33EmptyBodyBodyIDUncertainNamed(t *testing.T) {
	lab := &next33Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/deal/123"},
		discovery.Endpoint{Method: "POST", Path: "/api/deal", JSONFields: []string{"deal_id"}},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next33", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("body-id 204 must produce 0 candidates/leaks, got %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if p.Leak || p.Verdict != "uncertain" || p.Control != controlUncertainEmptyBody || p.ObjectID != "123" {
		t.Fatalf("body-id pair must be named uncertain-empty-body on own id 123, got %+v", p)
	}
	if !strings.Contains(p.Note, "body-id deal_id") {
		t.Fatalf("body-id uncertain reason must name the field: %q", p.Note)
	}
}

// Marker body under cross with empty owner baseline is
// signal-1 (marker oracle, not status) and still needs the
// two-signal reconfirm before it becomes a candidate.
func TestNext33EmptyBaselineMarkerSignalTwoSignal(t *testing.T) {
	lab := &next33Lab{writeHits: map[string]int{}, marker: true}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next33", DeepReplayOpts{ApproveWrite: true})
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if !p.Leak || !p.MarkerHit || !p.Reconfirmed {
		t.Fatalf("marker cross body must leak two-signal reconfirmed, got %+v", p)
	}
	// GET 101 + POST 101/share distinct candidates.
	if len(cands) != 2 || rep.Leaked != 2 {
		t.Fatalf("candidates/leaked = %d/%d want 2/2: %+v", len(cands), rep.Leaked, cands)
	}
	for _, row := range rep.UncertainRows {
		if row.Method == "POST" && strings.HasSuffix(row.URL, "/api/chats/101/share") && row.A == "test-a" {
			t.Fatalf("leaked marker row must not also be uncertain: %+v", row)
		}
	}
}

// Signal-2 repeat returning empty success downgrades with the
// empty-body wajah, not a plain reconfirm-failed.
func TestNext33ReconfirmEmptyRepeatNamed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "session=bbb") {
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()
	cand := IDORCandidate{
		Endpoint: discovery.Endpoint{Method: "GET", Path: "/api/deal/123", URL: srv.URL + "/api/deal/123"},
		Kind:     "path-numeric",
	}
	bound := bindSessionsForClient(laneClient(), []core.Session{
		{Role: "test-a", Cookie: "session=aaa"},
		{Role: "test-b", Cookie: "session=bbb"},
	})
	a, b := bound[0], bound[1]
	pr := PairResult{A: "test-a", B: "test-b", Leak: true, Verdict: "leak", Control: "passed"}
	cells := reconfirmLeak(laneClient(), cand, a, b, &pr,
		`{"id":123,"owner":"test-a","seeded":true}`, readableBodies{}, nil, DeepReplayOpts{})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("empty repeat must downgrade to named uncertain-empty-body, got %+v", pr)
	}
	if !strings.Contains(pr.Note, "empty success HTTP 204") {
		t.Fatalf("downgrade note must name empty repeat: %q", pr.Note)
	}
	if len(cells) != 1 || !strings.Contains(cells[0].Actual, "empty success") {
		t.Fatalf("reconfirm cell must name empty success: %+v", cells)
	}
}
