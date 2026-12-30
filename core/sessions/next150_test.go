package sessions

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Lab twin: /login alag cookie, /api/me + /api/account
// guest 401 session 200 owner, /public anon control.
// Marker: test-a/test-b identity; control: guest.
func next150Twin(t *testing.T, guestMe200 bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		user := r.URL.Query().Get("user")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "lab-" + user, Path: "/"})
		w.Write([]byte(`{"ok":true}`))
	})
	owner := func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || (c.Value != "lab-test-a" && c.Value != "lab-test-b") {
			if guestMe200 && r.URL.Path == "/api/me" {
				w.Write([]byte(`{"id":"guest"}`))
				return
			}
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		user := strings.TrimPrefix(c.Value, "lab-")
		w.Write([]byte(`{"id":"` + user + `","email":"` + user + `@twin.lab"}`))
	}
	mux.HandleFunc("/api/me", owner)
	mux.HandleFunc("/api/account", owner)
	mux.HandleFunc("/api/orders", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		if c.Value == "lab-test-a" {
			w.Write([]byte(`{"orders":[1,2],"total":2}`))
		} else {
			w.Write([]byte(`{"orders":[],"total":0,"tier":"free"}`))
		}
	})
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func next150Probe(srv *httptest.Server) IdentityProbeFunc {
	return func(u string, headers map[string]string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return 0, "", err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		buf := make([]byte, 8192)
		n, _ := resp.Body.Read(buf)
		return resp.StatusCode, string(buf[:n]), nil
	}
}

func next150Sess(role, host string) Session {
	return Session{Role: role, Target: host,
		Cookies: []Cookie{{Name: "session", Value: "lab-" + role, Domain: host, Path: "/"}}}
}

func TestDistinctnessOwnerResponseFallbackProvenance(t *testing.T) {
	srv := next150Twin(t, false)
	host := ProbeHost(srv.URL)
	a := next150Sess("test-a", host)
	fb := OwnerResponseIdentity(next150Probe(srv), srv.URL, a)
	if fb.Hash == "" || fb.Source != "owner-response:api-account" ||
		!strings.Contains(fb.Note, "identity_source: owner-response:api-account") {
		t.Fatalf("owner-response fallback provenance: %+v", fb)
	}
	b := next150Sess("test-b", host)
	fbB := OwnerResponseIdentity(next150Probe(srv), srv.URL, b)
	if fbB.Hash == "" || fbB.Hash == fb.Hash {
		t.Fatalf("a/b hash alag: %+v %+v", fb, fbB)
	}
	// Guest session (no cookie): hash mint 0.
	guest := Session{Role: "test-a", Target: host}
	if g := OwnerResponseIdentity(next150Probe(srv), srv.URL, guest); g.Hash != "" {
		t.Fatalf("guest hash mint: %+v", g)
	}
}

func TestDistinctnessShapeOnlyStaysUnproven(t *testing.T) {
	srv := next150Twin(t, false)
	host := ProbeHost(srv.URL)
	a, b := next150Sess("test-a", host), next150Sess("test-b", host)
	// /api/orders shape farak hai par identity field nahi:
	// shape-only verdict unproven, hash 0, PairReady false.
	fb := ShapeOnlyDistinctness(next150Probe(srv), srv.URL, a, b)
	if fb.Hash != "" || !strings.Contains(fb.Note, "shape-only, unproven") {
		t.Fatalf("shape-only unproven: %+v", fb)
	}
	if ready, _ := PairReady(a, b, true, true); ready {
		t.Fatal("shape-only par PairReady ready ho gaya")
	}
	// Cookie farak akela account farak nahi: same identity
	// hash par PairReady false (cookie alag hone par bhi).
	a.IdentityHash, b.IdentityHash = "samehash", "samehash"
	if ready, _ := PairReady(a, b, true, true); ready {
		t.Fatal("same hash PairReady ready")
	}
}
