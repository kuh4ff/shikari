// X-Bug-Bounty header tests (plan/74 §1): every request the
// client sends must carry "X-Bug-Bounty: HackerOne-<user>".
// Proof is local-only — an httptest server asserts the header
// arrives; no request ever goes to hackerone.com.
package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
)

// headerRecorder records the X-Bug-Bounty value of every request
// it sees, in arrival order.
type headerRecorder struct {
	mu     sync.Mutex
	values []string
	uas    []string
}

func (r *headerRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values = append(r.values, req.Header.Get("X-Bug-Bounty"))
	r.uas = append(r.uas, req.Header.Get("User-Agent"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (r *headerRecorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.values) == 0 {
		return "<none>"
	}
	return r.values[len(r.values)-1]
}

func TestH1HeaderOnEveryRequest(t *testing.T) {
	rec := &headerRecorder{}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	// RateLimitPerSec 100 keeps the test fast (NewClient does not
	// enforce the 5/sec scope cap — that is Validate's job).
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "kuashal", AllowedMethods: []string{"GET", "HEAD", "POST"}})
	want := "HackerOne-kuashal"
	if c.H1User != "kuashal" || c.H1Header() != want {
		t.Fatalf("client resolved H1User=%q header=%q, want kuashal / %q", c.H1User, c.H1Header(), want)
	}

	// Every send path goes through doLimit: GET, no-redirect GET,
	// full-body GET, cookie GET, approved JSON POST, and a GET
	// whose caller tries to override the header.
	if _, err := c.Get(srv.URL + "/a"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, err := c.GetNoRedirect(srv.URL + "/b"); err != nil {
		t.Fatalf("GetNoRedirect: %v", err)
	}
	if _, err := c.GetFull(srv.URL + "/c"); err != nil {
		t.Fatalf("GetFull: %v", err)
	}
	if _, err := c.GetWithCookie(srv.URL+"/d", "session=test"); err != nil {
		t.Fatalf("GetWithCookie: %v", err)
	}
	if _, err := c.PostJSON(srv.URL+"/e", []byte(`{"x":1}`), true); err != nil {
		t.Fatalf("PostJSON: %v", err)
	}
	if _, err := c.GetWithHeaders(srv.URL+"/f", map[string]string{"X-Bug-Bounty": "HackerOne-evil"}); err != nil {
		t.Fatalf("GetWithHeaders: %v", err)
	}
	if _, err := c.GetNoRedirectWithHeaders(srv.URL+"/g", map[string]string{"X-Foo": "bar"}); err != nil {
		t.Fatalf("GetNoRedirectWithHeaders: %v", err)
	}
	if _, err := c.GetWithHost(srv.URL+"/h", "127.0.0.1"); err != nil {
		t.Fatalf("GetWithHost: %v", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.values) != 8 {
		t.Fatalf("server saw %d requests, want 8", len(rec.values))
	}
	for i, v := range rec.values {
		if v != want {
			t.Errorf("request %d: X-Bug-Bounty=%q, want %q", i, v, want)
		}
	}
	for i, ua := range rec.uas {
		if ua == "" {
			t.Errorf("request %d: User-Agent missing", i)
		}
	}
}

func TestResolveH1User(t *testing.T) {
	cases := []struct {
		name       string
		env        string
		envSet     bool
		scope      string
		wantUser   string
		wantSource string
	}{
		{"unset", "", false, "", "", "unset"},
		{"scope", "", false, "alice", "alice", "scope"},
		{"env wins over scope", "bob", true, "alice", "bob", "env"},
		{"empty env falls through to scope", "", true, "alice", "alice", "scope"},
		{"invalid env falls through to scope", "bad user", true, "alice", "alice", "scope"},
		{"invalid scope falls through to unset", "", false, "bad user", "", "unset"},
		{"invalid env and scope fall through to unset", "a b", true, "c d", "", "unset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envSet {
				t.Setenv(H1UserEnv, tc.env)
			}
			gotUser, gotSource := ResolveH1User(tc.scope)
			if gotUser != tc.wantUser || gotSource != tc.wantSource {
				t.Errorf("ResolveH1User(%q) = (%q, %q), want (%q, %q)",
					tc.scope, gotUser, gotSource, tc.wantUser, tc.wantSource)
			}
		})
	}
}

func TestValidH1User(t *testing.T) {
	ok := []string{"kuashal", "kuashalx", "a", "user-name_1", "A1"}
	for _, u := range ok {
		if !ValidH1User(u) {
			t.Errorf("ValidH1User(%q) = false, want true", u)
		}
	}
	bad := []string{"", "has space", "a:b", "a\nb", "a/b", "a@b", "-lead", "_lead", "a;b"}
	for _, u := range bad {
		if ValidH1User(u) {
			t.Errorf("ValidH1User(%q) = true, want false", u)
		}
	}
	if got := H1HeaderValue("kuashal"); got != "HackerOne-kuashal" {
		t.Errorf("H1HeaderValue = %q, want HackerOne-kuashal", got)
	}
}

func TestNewClientResolvesH1UserFromEnv(t *testing.T) {
	t.Setenv(H1UserEnv, "envuser")
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "scopeuser"})
	if c.H1User != "envuser" {
		t.Errorf("NewClient H1User=%q, want envuser (env beats scope)", c.H1User)
	}
}

func TestLoadScopeH1User(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/scope.yaml"
	content := "target: kuashal.tech\nrate_limit: 5\nh1_user: alice\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScope(path)
	if err != nil {
		t.Fatalf("LoadScope: %v", err)
	}
	if s.H1User != "alice" {
		t.Errorf("H1User=%q, want alice", s.H1User)
	}
}
