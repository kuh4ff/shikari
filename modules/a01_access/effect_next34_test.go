package a01_access

// NEXT34 effect re-read lab proof. Seeded httptest shapes
// only; seeded != payable, counts distinct by method+URL.
// Core assertions: a 204 cross acceptance becomes a
// candidate ONLY with owner effect re-read two-signal delta
// + guest clean control; idempotent/no-delta, guest-accepted,
// background churn and missing read-back stay named
// uncertain-empty-body with wajah; write bina approve ran 0.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/discovery"
)

type next34Lab struct {
	mu          sync.Mutex
	shareCount  map[string]int
	shared      map[string]bool
	dealCount   int
	tick        int
	guestAccept bool // guest POST share also 204 + increments
	churn       bool // GET object body changes on every read
	writeHits   map[string]int
	literal     int
	deleteHit   int
}

func (l *next34Lab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		role := ""
		if strings.Contains(cookie, "session=aaa") {
			role = "test-a"
		} else if strings.Contains(cookie, "session=bbb") {
			role = "test-b"
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if strings.Contains(r.URL.Path, "{id}") {
			l.literal++
		}
		if r.Method == "DELETE" {
			l.deleteHit++
		}
		if isStateChangingMethod(r.Method) {
			l.writeHits[r.Method+" "+r.URL.Path]++
		}
		chatID := ""
		if strings.HasPrefix(r.URL.Path, "/api/chats/") {
			chatID = strings.Split(strings.Trim(r.URL.Path, "/"), "/")[2]
		}
		switch {
		case r.URL.Path == "/api/chats" && r.Method == "GET":
			if role == "test-a" {
				_, _ = w.Write([]byte(`{"chats":[{"id":101},{"id":102},{"id":103}],"seeded":true}`))
			} else if role == "test-b" {
				_, _ = w.Write([]byte(`{"chats":[],"seeded":true}`))
			} else {
				w.WriteHeader(401)
			}
		case chatID != "" && r.Method == "GET" && !strings.HasSuffix(r.URL.Path, "/share"):
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			l.tick++
			tick := 0
			if l.churn {
				tick = l.tick
			}
			_, _ = fmt.Fprintf(w, `{"id":%s,"owner":"test-a","share_count":%d,"shared":%v,"tick":%d,"seeded":true}`,
				chatID, l.shareCount[chatID], l.shared[chatID], tick)
		case strings.HasSuffix(r.URL.Path, "/share") && r.Method == "POST":
			if role == "" && !l.guestAccept {
				w.WriteHeader(401)
				return
			}
			// 102 is the clean control: owner only.
			if chatID == "102" && role != "test-a" {
				w.WriteHeader(403)
				return
			}
			if chatID == "103" {
				l.shared[chatID] = true // idempotent flip
			} else {
				l.shareCount[chatID]++
				l.shared[chatID] = true
			}
			w.WriteHeader(204)
		case r.URL.Path == "/api/deal/123" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":123,"owner":"test-a","share_count":%d,"seeded":true}`, l.dealCount)
		case r.URL.Path == "/api/deal" && r.Method == "POST":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			var body struct {
				DealID int `json:"deal_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.DealID != 123 {
				w.WriteHeader(404)
				return
			}
			l.dealCount++
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
}

func next34LabNew() *next34Lab {
	return &next34Lab{shareCount: map[string]int{}, shared: map[string]bool{},
		writeHits: map[string]int{}}
}

// Approved 204 share surface with a real state effect:
// cross delta + guest clean control + repeat delta mints
// an effect-confirmed candidate (101). NEXT35: the
// idempotent 103 flip ALSO confirms now — cross-first
// bracket (guest controls both sides, owner last) means
// the owner no longer consumes the flip; distinct leaked
// 2, candidates 2. Clean 102 stays enforced with re-read
// corroboration.
func TestNext34EffectRereadConfirms204Write(t *testing.T) {
	lab := next34LabNew()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next34", DeepReplayOpts{ApproveWrite: true})
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if lab.literal != 0 || lab.deleteHit != 0 {
		t.Fatalf("literal=%d delete=%d want 0/0", lab.literal, lab.deleteHit)
	}
	if len(cands) != 2 {
		t.Fatalf("want 2 distinct effect candidates (101 delta + 103 idempotent flip), got %+v", cands)
	}
	candURLs := map[string]bool{}
	for _, cd := range cands {
		candURLs[cd.URL] = true
	}
	if !candURLs[srv.URL+"/api/chats/101/share"] || !candURLs[srv.URL+"/api/chats/103/share"] {
		t.Fatalf("want POST 101/share + 103/share candidates, got %+v", cands)
	}
	for _, cd := range cands {
		if !strings.Contains(cd.Title, "effect re-read confirmed") ||
			!strings.Contains(cd.Proof, "effect re-read two-signal") ||
			strings.Contains(cd.Proof, "identical body") {
			t.Fatalf("candidate must name effect proof, not identical body: %+v", cd)
		}
	}
	if rep.Leaked != 2 {
		t.Fatalf("leaked distinct = %d want 2 (POST 101/share + 103/share)", rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || !p.Reconfirmed || p.Control != "passed-effect-reread" {
		t.Fatalf("forward pair must be effect-confirmed leak, got %+v", p)
	}
	if !strings.Contains(p.Note, "share_count") || !strings.Contains(p.Note, "guest denied") {
		t.Fatalf("effect note must name delta field + guest control: %q", p.Note)
	}
	// Field names only: no state values in note/signals.
	joined := p.Note + strings.Join(p.Signals, " ")
	if strings.Contains(joined, "share_count\":") || strings.Contains(joined, "test-a\"") {
		t.Fatalf("effect proof leaks values: %q", joined)
	}
	idem := pairFor(t, rep, "POST", "/api/chats/103/share", "test-a", "test-b")
	if !idem.Leak || !idem.EffectConfirmed || idem.Control != "passed-effect-reread" ||
		!strings.Contains(idem.Note, "idempotent flip") || !strings.Contains(idem.Note, "shared") {
		t.Fatalf("NEXT35 idempotent 103 must effect-confirm via cross-first bracket, got %+v", idem)
	}
	clean := pairFor(t, rep, "POST", "/api/chats/102/share", "test-a", "test-b")
	if clean.Leak || clean.Verdict != "enforced" ||
		!strings.Contains(strings.Join(clean.Signals, " "), "owner state unchanged") {
		t.Fatalf("clean 102 must be enforced with re-read corroboration, got %+v", clean)
	}
	// Matrix carries the effect arms.
	arms := map[string]int{}
	for _, cell := range rep.Matrix {
		arms[cell.Arm]++
	}
	if arms["effect-reread"] == 0 || arms["effect-reconfirm"] == 0 || arms["effect-control"] == 0 {
		t.Fatalf("effect matrix arms missing: %v", arms)
	}
	// Uncertain rows never include the effect-confirmed pair.
	for _, row := range rep.UncertainRows {
		if row.Method == "POST" && strings.HasSuffix(row.URL, "/api/chats/101/share") && row.A == "test-a" {
			t.Fatalf("effect leak must not also be uncertain: %+v", row)
		}
		if row.Reason == "" {
			t.Fatalf("uncertain row without wajah: %+v", row)
		}
	}
	t.Logf("NEXT34 effect distinct: extracted=%d tested=%d leaked=%d candidates=%d uncertain-distinct=%d uncertain-rows=%d write-hits=%v literal=0 delete=0",
		rep.Extracted, rep.Tested, rep.Leaked, len(cands), rep.Uncertain, len(rep.UncertainRows), lab.writeHits)
}

// Bina approve: effect path bhi gated — write ran 0,
// candidate 0, gated rows uncertain me dress-up nahi.
func TestNext34EffectWriteGatedNoApproveRanZero(t *testing.T) {
	lab := next34LabNew()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplay(laneClient(), inv, next33Sessions(), "rule-engine: next34")
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if len(lab.writeHits) != 0 {
		t.Fatalf("write ran without approve: %v", lab.writeHits)
	}
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("bina approve candidate/leak = %d/%d want 0/0", len(cands), rep.Leaked)
	}
	for _, row := range rep.UncertainRows {
		if row.Method == "POST" {
			t.Fatalf("gated POST row must not appear as uncertain: %+v", row)
		}
	}
}

// Guest bhi accepted: delta attribution impossible — named
// uncertain, candidate 0, chahe state sach me badla ho.
func TestNext34EffectGuestAcceptedUncertain(t *testing.T) {
	lab := next34LabNew()
	lab.guestAccept = true
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/101"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/101/share"},
		discovery.Endpoint{Method: "GET", Path: "/api/chats"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next34", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("guest-accepted surface minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if p.Leak || p.Control != controlUncertainEmptyBody ||
		!strings.Contains(p.Note, "guest control not denied") {
		t.Fatalf("guest-accepted must be named uncertain wajah sahit, got %+v", p)
	}
}

// Background churn: state har read par badalta hai — clean
// control fail, delta attribution nahi, candidate 0.
func TestNext34EffectChurnCleanControlFails(t *testing.T) {
	lab := next34LabNew()
	lab.churn = true
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/101"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/101/share"},
		discovery.Endpoint{Method: "GET", Path: "/api/chats"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next34", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("churn surface minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if p.Leak || !strings.Contains(p.Note, "clean control failed") {
		t.Fatalf("churn must fail clean control named, got %+v", p)
	}
}

// Body-id 204 with effect: read-back GET row same own id se
// delta proof, candidate 1 distinct.
func TestNext34EffectBodyIDConfirms(t *testing.T) {
	lab := next34LabNew()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/deal/123"},
		discovery.Endpoint{Method: "POST", Path: "/api/deal", JSONFields: []string{"deal_id"}},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next34", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("body-id effect candidate/leaked = %d/%d want 1/1: %+v", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || p.ObjectID != "123" ||
		!strings.Contains(p.Note, "body-id deal_id") {
		t.Fatalf("body-id pair must be effect-confirmed on own id 123, got %+v", p)
	}
}

// Read-back row hi nahi: effect proof unavailable named,
// candidate 0 — status pattern kitna bhi saaf ho.
func TestNext34EffectNoReadbackUncertainNamed(t *testing.T) {
	lab := next34LabNew()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	// NEXT37: GET /api/chats deliberately NOT inventoried
	// here — an inventoried list row is now a list
	// read-back (listreadback_next37.go) and the wajah
	// becomes no-delta instead. Template expansion still
	// harvests the own id from the sibling list; only the
	// read-back index requires the inventoried row.
	inv := laneInv(srv,
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next34", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("no-readback surface minted candidate: %+v", cands)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if p.Leak || p.Control != controlUncertainEmptyBody ||
		!strings.Contains(p.Note, "no inventoried own-object GET read-back row") {
		t.Fatalf("no-readback must be named uncertain wajah sahit, got %+v", p)
	}
}

// Delta unit: volatile-only alag, substantive field naam
// only, values kabhi nahi.
func TestNext34EffectDeltaVolatileSplit(t *testing.T) {
	before := effectSnap{ok: true, fields: flattenEffectBody(
		`{"id":101,"share_count":1,"request_id":"r1","owner":{"name":"a"}}`)}
	after := effectSnap{ok: true, fields: flattenEffectBody(
		`{"id":101,"share_count":2,"request_id":"r2","owner":{"name":"a"}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 1 || sub[0] != "share_count" || len(vol) != 1 || vol[0] != "request_id" {
		t.Fatalf("delta split sub=%v vol=%v want [share_count]/[request_id]", sub, vol)
	}
}
