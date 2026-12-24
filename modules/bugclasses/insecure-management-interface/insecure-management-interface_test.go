package insecmgmt

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestLooksLikeLoginPage(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{`<form><input type="password">Sign in</form>`, true},
		{`<h1>Admin Dashboard</h1><p>users: 42</p>`, false},
		{`<html>Please log in to continue</html>`, true},
		{`<html>Actuator endpoints</html>`, false},
	}
	for _, tc := range cases {
		if got := looksLikeLoginPage(tc.body); got != tc.want {
			t.Errorf("looksLikeLoginPage(%q) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<h1>Admin Dashboard</h1><p>users: 42</p>"))
	})
	mux.HandleFunc("/actuator", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	})
	mux.HandleFunc("/manager", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate (/admin exposed), got %+v", cands)
	}
	// Batch14: "Admin Dashboard" is a weak marker - Low, not Medium.
	if cands[0].Severity != "Low" {
		t.Fatalf("want Low severity for weak marker, got %+v", cands[0])
	}
	ok, _ := (Hunter{}).Reconfirm(c, cands[0])
	if !ok {
		t.Fatal("want reconfirm to reproduce")
	}
}

func TestRunClean(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	})
	mux.HandleFunc("/actuator", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/manager", func(w http.ResponseWriter, r *http.Request) {
		// 200 but a login page -> not flagged.
		_, _ = w.Write([]byte(`<form><input type="password">Sign in</form>`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	cands, _ := Hunter{}.Run(testClient(t), inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates on clean server, got %+v", cands)
	}
}

// TestRunProfilePagesAreNotManagementInterfaces is the regression test
// for the 23 Nov 2026 hackerone.com human run: /actuator and /manager
// there are public researcher profile pages (og:type=profile) that
// return 200 without auth. A bare 200 with no management marker must
// never be a candidate. The twin seed (actuator JSON {"status":"UP"})
// must still fire.
func TestRunProfilePagesAreNotManagementInterfaces(t *testing.T) {
	profile := `<html lang="en"><head><meta property="og:type" content="profile" />` +
		`<meta property="og:title" content="HackerOne profile - actuator" />` +
		`<meta property="og:description" content=" - https://actuator.sh" />` +
		`</head><body><h1>actuator</h1></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("/actuator", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(profile))
	})
	mux.HandleFunc("/manager", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(profile))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	cands, _ := Hunter{}.Run(testClient(t), inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates on profile pages, got %+v", cands)
	}
}

// TestRunActuatorJSONStillFires keeps the twin seed working: a real
// actuator health JSON body must still be a candidate.
func TestRunActuatorJSONStillFires(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("/actuator", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"UP","seeded":true}`))
	})
	mux.HandleFunc("/manager", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	cands, _ := Hunter{}.Run(testClient(t), inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate (actuator JSON), got %+v", cands)
	}
	ok, _ := (Hunter{}).Reconfirm(testClient(t), cands[0])
	if !ok {
		t.Fatal("want reconfirm to reproduce on actuator JSON")
	}
}
