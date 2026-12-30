package a01_access

// NEXT36 body-id idempotent-flip lab proofs (seeded
// httptest only; seeded != payable, confirmed real 0,
// muse.ai NOT PROBED). Cross-first bracket on an
// owner-readable read-back row: guest denied + unchanged,
// cross flip delta, guest denied + unchanged, repeat
// accepted stable, owner accepted last = effect-confirmed.
// Owner-last failure / clean cross-refused / bina approve
// write ran 0 stay honest.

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

type next36BodyLab struct {
	mu        sync.Mutex
	shared    bool
	ownerFail bool
	clean     bool // cross refused, owner only
	writeHits map[string]int
}

func (l *next36BodyLab) handler() http.Handler {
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
		if isStateChangingMethod(r.Method) {
			l.writeHits[r.Method+" "+r.URL.Path+" "+role]++
		}
		switch {
		case r.URL.Path == "/api/deal/123" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":123,"owner":"test-a","shared":%v,"seeded":true}`, l.shared)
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
			if l.ownerFail && role == "test-a" {
				w.WriteHeader(403)
				return
			}
			if l.clean && role != "test-a" {
				w.WriteHeader(403)
				return
			}
			l.shared = true // idempotent set-to-true flip only
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
}

func next36BodyInv(srv *httptest.Server) discovery.Inventory {
	return laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/deal/123"},
		discovery.Endpoint{Method: "POST", Path: "/api/deal", JSONFields: []string{"deal_id"}},
	)
}

// Flip-only body-id surface: owner-first consumed the flip
// (NEXT35 named uncertain); NEXT36 cross-first confirms
// exactly 1 distinct candidate, field name only.
func TestNext36BodyIDIdempotentFlipConfirms(t *testing.T) {
	lab := &next36BodyLab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next36BodyInv(srv), next33Sessions(),
		"rule-engine: next36", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("body-id flip: candidates=%d leaked=%d want 1/1 (%+v)", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || p.ObjectID != "123" ||
		!strings.Contains(p.Note, "body-id deal_id") ||
		!strings.Contains(p.Note, "idempotent flip") ||
		!strings.Contains(p.Note, "shared") {
		t.Fatalf("body-id flip pair must effect-confirm, got %+v", p)
	}
	joined := p.Note + strings.Join(p.Signals, " ")
	if strings.Contains(joined, `shared":`) {
		t.Fatalf("effect proof leaks values: %q", joined)
	}
	t.Logf("NEXT36 body-id flip distinct: candidates=1 leaked=1 write-hits=%v", lab.writeHits)
}

// Owner acceptance last fails: named uncertain no-baseline,
// candidate 0 — cross-first never dresses status as leak.
func TestNext36BodyIDCrossFirstOwnerFailUncertain(t *testing.T) {
	lab := &next36BodyLab{ownerFail: true, writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next36BodyInv(srv), next33Sessions(),
		"rule-engine: next36", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("owner-fail body-id minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if p.Leak || p.Verdict != "uncertain" || !strings.Contains(p.Note, "no-baseline") {
		t.Fatalf("owner-fail pair must be named uncertain, got %+v", p)
	}
}

// Clean surface: cross refused, owner flip works — enforced
// with re-read corroboration, candidate 0.
func TestNext36BodyIDCleanEnforced(t *testing.T) {
	lab := &next36BodyLab{clean: true, writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next36BodyInv(srv), next33Sessions(),
		"rule-engine: next36", DeepReplayOpts{ApproveBodyID: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("clean body-id minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/deal", "test-a", "test-b")
	if p.Leak || p.Verdict != "enforced" {
		t.Fatalf("clean pair must be enforced, got %+v", p)
	}
}

// Bina approve: cross-first bhi gated, write ran 0.
func TestNext36BodyIDFlipGatedNoApproveRanZero(t *testing.T) {
	lab := &next36BodyLab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplay(laneClient(), next36BodyInv(srv), next33Sessions(), "rule-engine: next36")
	if len(lab.writeHits) != 0 || len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("bina approve write/candidate/leak = %v/%d/%d want 0/0/0", lab.writeHits, len(cands), rep.Leaked)
	}
}
