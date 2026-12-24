package accounttakeover

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestMaskTokenShort(t *testing.T) {
	// Regression (2026-11-27, hostinger.com run): the sibling
	// BC25 maskToken panicked on a 1-char cookie value
	// ("slice bounds out of range [:2] with length 1").
	// firstCookieValue admits any non-empty cookie value.
	// phase374: mask must never reveal most of a short token.
	for _, in := range []string{"1", "ab", "abcdefgh", "abcdefghi", "123456789"} {
		got := maskToken(in)
		if len(in) > 2 && strings.Contains(got, in[2:]) {
			t.Errorf("maskToken(%q) leaks token body: %q", in, got)
		}
		if !strings.Contains(got, "len=") {
			t.Errorf("maskToken(%q) must carry length: %q", in, got)
		}
	}
}

func TestTokenWeak(t *testing.T) {
	cases := []struct {
		tok  string
		weak bool
	}{
		{"123456", true},     // short numeric
		{"abc", true},        // very short
		{"abcdef", true},     // sequential
		{"aaaaaa", true},     // repeated
		{"1234567890", true}, // short numeric / timestamp-like
	}
	for _, tc := range cases[:5] {
		weak, _ := tokenWeak(tc.tok)
		if weak != tc.weak {
			t.Errorf("tokenWeak(%q) = %v, want %v", tc.tok, weak, tc.weak)
		}
	}
	if weak, _ := tokenWeak("9f2c41a7e8b3d506c7a1e9f0b4d2c8a6"); weak {
		t.Error("strong 32-char hex token must not be weak")
	}
	if weak, _ := tokenWeak("X7kQ2mZ9pL4wR8vT1yU5"); weak {
		t.Error("strong 20-char mixed token must not be weak")
	}
}

// testServer builds a fake auth server. fixation=true re-issues the
// same session on login; invalidate=false leaves the session valid
// after logout. resetToken is returned by /reset-password.
func testServer(fixation, invalidate bool, resetToken string) *httptest.Server {
	var mu sync.Mutex
	valid := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "pre-seed-123", Path: "/"})
			_, _ = w.Write([]byte("login page"))
			return
		}
		// POST login
		val := "post-seed-456"
		if fixation {
			val = "pre-seed-123"
		}
		mu.Lock()
		valid[val] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: val, Path: "/"})
		_, _ = w.Write([]byte("logged in"))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if !invalidate {
			_, _ = w.Write([]byte("logged out (session kept)"))
			return
		}
		if ck, err := r.Cookie("session"); err == nil {
			mu.Lock()
			delete(valid, ck.Value)
			mu.Unlock()
		}
		_, _ = w.Write([]byte("logged out"))
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("session")
		mu.Lock()
		ok := err == nil && valid[ck.Value]
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"user":"test"}`))
	})
	mux.HandleFunc("/reset-password", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"reset_token": "` + resetToken + `"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("home"))
	})
	return httptest.NewServer(mux)
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
		Accounts: []string{"shikari-test"},
	}
	return core.NewClient(s)
}

func invFor(srv *httptest.Server) discovery.Inventory {
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/login", URL: srv.URL + "/login"},
		{Method: "POST", Path: "/logout", URL: srv.URL + "/logout"},
		{Method: "GET", Path: "/api/me", URL: srv.URL + "/api/me", Auth: true},
		{Method: "GET", Path: "/reset-password", URL: srv.URL + "/reset-password"},
	}}
}

func scopeFor() *core.Scope {
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
		Accounts: []string{"shikari-test"},
	}
}

func TestRunHit(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	// Fixation + logout not invalidating + weak reset token.
	srv := testServer(true, false, "123456")
	defer srv.Close()
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, invFor(srv), scopeFor())
	mods := map[string]int{}
	for _, cd := range cands {
		mods[cd.Title]++
		if strings.Contains(cd.Proof, "123456") {
			t.Fatalf("proof must never contain a full token: %q", cd.Proof)
		}
	}
	if len(cands) != 3 {
		t.Fatalf("want 3 candidates (reset-token, fixation, logout), got %+v", cands)
	}
	for _, cd := range cands {
		if cd.Severity != "Medium" {
			t.Fatalf("want Medium severity (flattened, phase374), got %+v", cd)
		}
		ok, _ := (Hunter{}).Reconfirm(c, cd)
		if !ok {
			t.Fatalf("want reconfirm to reproduce %+v", cd)
		}
	}
}

func TestRunClean(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	// Fresh session + logout invalidates + strong reset token.
	srv := testServer(false, true, "X7kQ2mZ9pL4wR8vT1yU5nB3cD6")
	defer srv.Close()
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, invFor(srv), scopeFor())
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates on clean server, got %+v", cands)
	}
}

func TestRunNoAccountSkipsLoginChecks(t *testing.T) {
	srv := testServer(true, false, "X7kQ2mZ9pL4wR8vT1yU5nB3cD6")
	defer srv.Close()
	c := testClient(t)
	noAcct := scopeFor()
	noAcct.Accounts = nil
	cands, skips := Hunter{}.Run(c, invFor(srv), noAcct)
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates without a test account, got %+v", cands)
	}
	joined := strings.Join(skips, " ")
	if !strings.Contains(joined, "no own test account") {
		t.Fatalf("want skip note about test account, got %v", skips)
	}
}
