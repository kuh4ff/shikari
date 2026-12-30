package a01_access

// NEXT37 list-row read-back lab proofs (seeded httptest
// only; seeded != payable, confirmed real 0, muse.ai NOT
// PROBED). No GET object row exists in these labs — only
// the inventoried collection list. Own-row extract +
// two-signal + guest clean controls confirm; other-row
// churn is ignored; absent own row (reverse pair) stays
// named uncertain; clean cross-refused stays enforced;
// bina approve write ran 0.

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

type next37ListLab struct {
	mu        sync.Mutex
	shared    bool
	clean     bool // cross refused, owner only
	churn     int  // other-row counter, moves every list GET
	writeHits map[string]int
}

func (l *next37ListLab) role(r *http.Request) string {
	cookie := r.Header.Get("Cookie")
	if strings.Contains(cookie, "session=aaa") {
		return "test-a"
	}
	if strings.Contains(cookie, "session=bbb") {
		return "test-b"
	}
	return ""
}

// Template-write surface: POST /api/chats/101/share flip,
// state visible ONLY in GET /api/chats list row 101.
func (l *next37ListLab) chatsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := l.role(r)
		l.mu.Lock()
		defer l.mu.Unlock()
		if isStateChangingMethod(r.Method) {
			l.writeHits[r.Method+" "+r.URL.Path+" "+role]++
		}
		switch {
		case r.URL.Path == "/api/chats" && r.Method == "GET":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			l.churn++
			if role == "test-a" {
				_, _ = fmt.Fprintf(w, `{"chats":[{"id":101,"shared":%v},{"id":202,"counter":%d}],"seeded":true}`, l.shared, l.churn)
			} else {
				_, _ = fmt.Fprintf(w, `{"chats":[{"id":303,"shared":false,"counter":%d}],"seeded":true}`, l.churn)
			}
		case r.URL.Path == "/api/chats/101/share" && r.Method == "POST":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			if l.clean && role != "test-a" {
				w.WriteHeader(403)
				return
			}
			l.shared = true // idempotent flip only
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
}

func next37ChatsInv(srv *httptest.Server) discovery.Inventory {
	return laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
}

// Flip with list-only read-back + other-row churn:
// exactly 1 distinct candidate, field name list.shared,
// reverse pair (own row absent from b's list) named
// uncertain list read-back, never whole-list delta.
func TestNext37ListReadbackFlipConfirms(t *testing.T) {
	lab := &next37ListLab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.chatsHandler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next37ChatsInv(srv), next33Sessions(),
		"rule-engine: next37", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("list-readback flip: candidates=%d leaked=%d want 1/1 (%+v)", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || !strings.Contains(p.Note, "idempotent flip") ||
		!strings.Contains(p.Note, "list.shared") {
		t.Fatalf("flip pair must effect-confirm via list row, got %+v", p)
	}
	rev := pairFor(t, rep, "POST", "/api/chats/101/share", "test-b", "test-a")
	if rev.Leak || rev.Verdict != "uncertain" || !strings.Contains(rev.Note, "list read-back") {
		t.Fatalf("reverse pair (own row absent) must be named uncertain, got %+v", rev)
	}
	t.Logf("NEXT37 list flip distinct: candidates=1 leaked=1 write-hits=%v", lab.writeHits)
}

// Clean surface: cross refused, list row unchanged —
// enforced, candidate 0.
func TestNext37ListReadbackCleanEnforced(t *testing.T) {
	lab := &next37ListLab{clean: true, writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.chatsHandler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next37ChatsInv(srv), next33Sessions(),
		"rule-engine: next37", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("clean list surface minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if p.Leak || p.Verdict != "enforced" {
		t.Fatalf("clean pair must be enforced, got %+v", p)
	}
}

// Bina approve: list read-back bhi gated, write ran 0.
func TestNext37ListReadbackGatedNoApproveRanZero(t *testing.T) {
	lab := &next37ListLab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.chatsHandler())
	defer srv.Close()
	cands, rep := DeepReplay(laneClient(), next37ChatsInv(srv), next33Sessions(), "rule-engine: next37")
	if len(lab.writeHits) != 0 || len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("bina approve write/candidate/leak = %v/%d/%d want 0/0/0", lab.writeHits, len(cands), rep.Leaked)
	}
}

// Body-id flip with list-only read-back: POST /api/deal
// {deal_id:123}, state only in GET /api/deal list row.
// NEXT36 needed the object row; NEXT37 cross-firsts on
// the list row when the pre snapshot holds it.
func TestNext37BodyIDListReadbackFlipConfirms(t *testing.T) {
	lab := &next37ListLab{writeHits: map[string]int{}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := lab.role(r)
		lab.mu.Lock()
		defer lab.mu.Unlock()
		if isStateChangingMethod(r.Method) {
			lab.writeHits[r.Method+" "+r.URL.Path+" "+role]++
		}
		switch {
		case r.URL.Path == "/api/deal" && r.Method == "GET":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			if role == "test-a" {
				_, _ = fmt.Fprintf(w, `[{"deal_id":123,"shared":%v},{"deal_id":202,"shared":false}]`, lab.shared)
			} else {
				_, _ = w.Write([]byte(`[{"deal_id":456,"shared":false}]`))
			}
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
			lab.shared = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/deal"},
		discovery.Endpoint{Method: "POST", Path: "/api/deal", JSONFields: []string{"deal_id"}},
	)
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next37", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("body-id list flip: candidates=%d leaked=%d want 1/1 (%+v)", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || p.ObjectID != "123" ||
		!strings.Contains(p.Note, "body-id deal_id") ||
		!strings.Contains(p.Note, "list.shared") {
		t.Fatalf("body-id list flip pair must effect-confirm, got %+v", p)
	}
	t.Logf("NEXT37 body-id list flip distinct: candidates=1 leaked=1 write-hits=%v", lab.writeHits)
}
