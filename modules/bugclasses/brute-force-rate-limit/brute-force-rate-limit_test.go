package bruteforce

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestIsProtected(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{401, `{"error":"bad credentials"}`, false},
		{429, `too many requests`, true},
		{200, `{"error":"account locked, try again later"}`, true},
		{403, `please complete the captcha`, true},
		{401, `invalid password`, false},
	}
	for _, tc := range cases {
		if got := isProtected(tc.status, tc.body); got != tc.want {
			t.Errorf("isProtected(%d, %q) = %v, want %v", tc.status, tc.body, got, tc.want)
		}
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func runWith(t *testing.T, handler http.HandlerFunc) ([]core.Candidate, []string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", handler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("home"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/login", URL: srv.URL + "/login"},
	}}
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	spec.SetKnownAccount("own-test-user")
	defer spec.SetKnownAccount("")
	return Hunter{}.Run(testClient(t), inv, &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
		Accounts: []string{"own-test-user"},
	})
}

func TestRunUnprotected(t *testing.T) {
	cands, _ := runWith(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
	})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %+v", cands)
	}
	if cands[0].Severity != "Low" || cands[0].Module != "bc_brute-force-rate-limit" {
		t.Fatalf("bad candidate %+v", cands[0])
	}
}

func TestRunProtected(t *testing.T) {
	var n int32
	cands, skips := runWith(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) >= 3 {
			w.WriteHeader(429)
			_, _ = w.Write([]byte("too many requests"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
	})
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates when 429 appears, got %+v (skips %v)", cands, skips)
	}
}

func TestReconfirm(t *testing.T) {
	// Reconfirm against the unprotected server: re-run via a fresh Run
	// candidate URL.
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/login", URL: srv.URL + "/login"},
	}}
	c := testClient(t)
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	spec.SetKnownAccount("own-test-user")
	defer spec.SetKnownAccount("")
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
		Accounts: []string{"own-test-user"},
	})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %+v", cands)
	}
	ok, _ := (Hunter{}).Reconfirm(c, cands[0])
	if !ok {
		t.Fatal("want reconfirm to reproduce")
	}
}
