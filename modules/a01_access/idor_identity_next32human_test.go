package a01_access

// NEXT32-human Lane 3: HUMAN16228-C section 3 — /api/deal/123
// seeded leak came back uncertain/identity-died on the CAPTURED
// session pair, both runs, while the seeded pair's order/77
// leak survived. Captured sessions carry a stored IdentityHash
// (sessions.ExtractIdentityHash domain: hash of the id field);
// the sentinel end bracket live-probed a whole-body fingerprint
// (authz.IdentityFingerprint domain). The two hashes can never
// match, so every captured arm "died" at the end bracket and
// its two-signal leaks were retroactively invalidated.
//
// These tests pin: (root) captured-like sessions keep their
// leak; (a) transient sentinel failure -> re-verify + endpoint
// re-run once -> candidate only when reconfirmed with live
// identity + guest denied; (b) identity truly dies/swaps ->
// uncertain, candidate 0; (c) clean object + sentinel failure
// -> no candidate; (d) guest control still enforced.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/core/sessions"
	"shikari/discovery"
	"shikari/twin"
)

// capturedTwinSessions mirrors a Chrome-captured pair: cookie +
// stored IdentityHash in the ExtractIdentityHash domain, exactly
// as cmd_auth_capture stores it.
func capturedTwinSessions() []core.Session {
	return []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a",
			IdentityHash: sessions.ExtractIdentityHash(`{"user":"twin-a","role":"buyer","seeded":true}`)},
		{Role: "test-b", Cookie: "twin-session=twin-b",
			IdentityHash: sessions.ExtractIdentityHash(`{"user":"twin-b","role":"buyer","seeded":true}`)},
	}
}

func TestIDORCapturedPairDealLeakNext32Human(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	cands, rep := DeepReplay(testClient(srv), twinInvFor(srv), capturedTwinSessions(), "rule-engine: test")
	urls := map[string]bool{}
	for _, c := range cands {
		urls[c.URL] = true
	}
	if !urls[srv.URL+"/api/deal/123"] {
		t.Fatalf("captured pair: deal/123 seeded leak must form a candidate, got %v (leaked=%d sentinel=%q)", urls, rep.Leaked, rep.SentinelNote)
	}
	if rep.Leaked != len(cands) {
		t.Fatalf("leaked/candidate distinct counts disagree: leaked=%d candidates=%d", rep.Leaked, len(cands))
	}
	for _, er := range rep.Endpoints {
		for _, p := range er.Pairs {
			if p.Control == "identity-died" {
				t.Fatalf("captured arm falsely identity-died on %s: %+v", er.URL, p)
			}
		}
	}
}

// dealShapeServer is a minimal own-objects lab: deal/123 owned
// by twin-a but readable by twin-b (seeded leak shape),
// deal/456 clean (cross refused), guest refused everywhere.
// meMode controls the identity route for twin-b after the start
// bracket: "transient" fails the first end-bracket probe only,
// "dead" fails every later probe, "swap" answers as twin-a.
func dealShapeServer(meMode string, guestPublic bool) (*httptest.Server, *atomic.Int32) {
	var bMeHits atomic.Int32
	mux := http.NewServeMux()
	role := func(r *http.Request) string {
		c, _ := r.Cookie("twin-session")
		if c == nil {
			return ""
		}
		return c.Value
	}
	mux.HandleFunc("/api/user/me", func(w http.ResponseWriter, r *http.Request) {
		switch role(r) {
		case "twin-a":
			_, _ = w.Write([]byte(`{"user":"twin-a","role":"buyer"}`))
		case "twin-b":
			n := bMeHits.Add(1)
			// Captured sessions seed the start bracket from
			// the stored IdentityHash (no live me hit), so
			// hit 1 is the END bracket, hit 2 the re-verify.
			switch meMode {
			case "transient":
				if n == 1 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
			case "dead":
				w.WriteHeader(http.StatusUnauthorized)
				return
			case "swap":
				_, _ = w.Write([]byte(`{"user":"twin-a","role":"buyer"}`))
				return
			}
			_, _ = w.Write([]byte(`{"user":"twin-b","role":"buyer"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	mux.HandleFunc("/api/deal/123", func(w http.ResponseWriter, r *http.Request) {
		if role(r) == "" && !guestPublic {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"id":123,"owner":"twin-a","amount":5000,"note":"seeded deal object"}`))
	})
	mux.HandleFunc("/api/deal/456", func(w http.ResponseWriter, r *http.Request) {
		switch role(r) {
		case "twin-a":
			_, _ = w.Write([]byte(`{"id":456,"owner":"twin-a","amount":900,"note":"clean deal object"}`))
		case "twin-b":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	return httptest.NewServer(mux), &bMeHits
}

func dealShapeInv(srv *httptest.Server, paths ...string) discovery.Inventory {
	var eps []discovery.Endpoint
	for _, p := range paths {
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: p, URL: srv.URL + p, Source: "lab"})
	}
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: eps}
}

func dealPair(t *testing.T, rep *DeepReport, url string) PairResult {
	t.Helper()
	for _, er := range rep.Endpoints {
		if er.URL != url {
			continue
		}
		for _, p := range er.Pairs {
			if p.A == "test-a" && p.B == "test-b" {
				return p
			}
		}
	}
	t.Fatalf("no test-a->test-b pair for %s in %+v", url, rep.Endpoints)
	return PairResult{}
}

// (a) Transient sentinel failure at the end bracket: identity
// re-verifies live and the endpoint re-run reconfirms the leak
// with guest denied, so the candidate stands.
func TestIDORTransientSentinelReconfirmNext32Human(t *testing.T) {
	srv, _ := dealShapeServer("transient", false)
	defer srv.Close()
	cands, rep := DeepReplay(testClient(srv),
		dealShapeInv(srv, "/api/deal/123", "/api/deal/456"),
		capturedTwinSessions(), "rule-engine: test")
	if len(cands) != 1 || cands[0].URL != srv.URL+"/api/deal/123" {
		t.Fatalf("transient sentinel: want 1 candidate deal/123, got %+v (leaked=%d)", cands, rep.Leaked)
	}
	p := dealPair(t, rep, srv.URL+"/api/deal/123")
	if !p.Leak || p.Verdict != "leak" {
		t.Fatalf("transient sentinel: pair must stay leak after reconfirm, got %+v", p)
	}
	if !strings.Contains(p.Note, "reconfirmed") {
		t.Fatalf("transient sentinel: note must name the reconfirm, got %q", p.Note)
	}
	if rep.Leaked != 1 {
		t.Fatalf("distinct leaked must be 1, got %d", rep.Leaked)
	}
}

// (b) Identity truly dies (or swaps to the owner) mid-run:
// reconfirm is impossible, verdict stays uncertain, no
// candidate — a swapped/expired session must never mint one.
func TestIDORIdentityDiedOrSwappedNoCandidateNext32Human(t *testing.T) {
	for _, mode := range []string{"dead", "swap"} {
		srv, _ := dealShapeServer(mode, false)
		cands, rep := DeepReplay(testClient(srv),
			dealShapeInv(srv, "/api/deal/123", "/api/deal/456"),
			capturedTwinSessions(), "rule-engine: test")
		srv.Close()
		if len(cands) != 0 {
			t.Fatalf("%s: identity gone/swapped must mint 0 candidates, got %+v", mode, cands)
		}
		p := dealPair(t, rep, srv.URL+"/api/deal/123")
		if p.Leak || p.Verdict != "uncertain" || p.Control != "identity-died" {
			t.Fatalf("%s: pair must be uncertain/identity-died, got %+v", mode, p)
		}
		if rep.Leaked != 0 {
			t.Fatalf("%s: distinct leaked must be 0, got %d", mode, rep.Leaked)
		}
	}
}

// (c) Clean object + sentinel failure: no candidate either way.
func TestIDORCleanObjectSentinelFailureNoCandidateNext32Human(t *testing.T) {
	srv, _ := dealShapeServer("transient", false)
	defer srv.Close()
	cands, rep := DeepReplay(testClient(srv),
		dealShapeInv(srv, "/api/deal/456"),
		capturedTwinSessions(), "rule-engine: test")
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("clean object must not candidate: cands=%+v leaked=%d", cands, rep.Leaked)
	}
}

// (d) Guest control: a public object (guest reads it too) is
// never a leak, sentinel healthy or not.
func TestIDORGuestControlEnforcedNext32Human(t *testing.T) {
	srv, _ := dealShapeServer("ok", true)
	defer srv.Close()
	cands, rep := DeepReplay(testClient(srv),
		dealShapeInv(srv, "/api/deal/123", "/api/deal/456"),
		capturedTwinSessions(), "rule-engine: test")
	if len(cands) != 0 || rep.Leaked != 0 {
		t.Fatalf("guest-readable object must not candidate: cands=%+v leaked=%d", cands, rep.Leaked)
	}
}
