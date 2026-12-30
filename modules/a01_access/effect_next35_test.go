package a01_access

// NEXT35 idempotent-flip lab proofs (seeded httptest only;
// seeded != payable, confirmed real 0, muse.ai NOT PROBED).
// Cross-first bracket: guest denied + unchanged, cross flip
// delta, guest denied + unchanged, repeat accepted stable,
// owner accepted last = effect-confirmed. Owner-last failure
// stays named uncertain; bina approve write ran 0.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/discovery"
)

type next35Lab struct {
	mu        sync.Mutex
	shared    bool
	ownerFail bool
	writeHits map[string]int
}

func (l *next35Lab) handler() http.Handler {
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
		case r.URL.Path == "/api/chats" && r.Method == "GET":
			if role == "test-a" {
				_, _ = w.Write([]byte(`{"chats":[{"id":101}],"seeded":true}`))
			} else if role == "test-b" {
				_, _ = w.Write([]byte(`{"chats":[],"seeded":true}`))
			} else {
				w.WriteHeader(401)
			}
		case r.URL.Path == "/api/chats/101" && r.Method == "GET":
			if role != "test-a" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden","seeded":true}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":101,"owner":"test-a","shared":%v,"seeded":true}`, l.shared)
		case r.URL.Path == "/api/chats/101/share" && r.Method == "POST":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			if l.ownerFail && role == "test-a" {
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

func next35Inv(srv *httptest.Server) discovery.Inventory {
	return laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats/{id}"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
}

// Flip-only surface: NEXT34 owner-first consumed the flip
// (uncertain by construction); NEXT35 cross-first bracket
// confirms exactly 1 distinct candidate.
func TestNext35IdempotentFlipConfirmsCrossFirst(t *testing.T) {
	lab := &next35Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next35Inv(srv), next33Sessions(),
		"rule-engine: next35", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("flip-only surface: candidates=%d leaked=%d want 1/1 (%+v)", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || !strings.Contains(p.Note, "idempotent flip") ||
		!strings.Contains(p.Note, "shared") {
		t.Fatalf("flip pair must effect-confirm naming field, got %+v", p)
	}
	joined := p.Note + strings.Join(p.Signals, " ")
	if strings.Contains(joined, "true") && strings.Contains(joined, "shared\":") {
		t.Fatalf("effect proof leaks values: %q", joined)
	}
	t.Logf("NEXT35 flip distinct: candidates=1 leaked=1 write-hits=%v", lab.writeHits)
}

// Owner acceptance last fails: cross already probed behind
// approve, verdict named uncertain no-baseline, candidate 0
// — cross-first never dresses status as leak.
func TestNext35CrossFirstOwnerFailUncertain(t *testing.T) {
	lab := &next35Lab{ownerFail: true, writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplayWithOpts(laneClient(), next35Inv(srv), next33Sessions(),
		"rule-engine: next35", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("owner-fail surface minted candidate: %+v leaked=%d", cands, rep.Leaked)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if p.Leak || p.Verdict != "uncertain" || !strings.Contains(p.Note, "no-baseline") {
		t.Fatalf("owner-fail pair must be named uncertain, got %+v", p)
	}
}

// Bina approve: cross-first bhi gated, write ran 0.
func TestNext35FlipWriteGatedNoApproveRanZero(t *testing.T) {
	lab := &next35Lab{writeHits: map[string]int{}}
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	cands, rep := DeepReplay(laneClient(), next35Inv(srv), next33Sessions(), "rule-engine: next35")
	if len(lab.writeHits) != 0 || len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("bina approve write/candidate/leak = %v/%d/%d want 0/0/0", lab.writeHits, len(cands), rep.Leaked)
	}
}
