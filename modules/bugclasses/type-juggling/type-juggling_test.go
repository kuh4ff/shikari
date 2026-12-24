package typejuggling

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectTypeJuggling(t *testing.T) {
	cases := []struct {
		name   string
		bodies []string
		want   bool
	}{
		{"hit success vs failure", []string{"welcome, admin", "invalid credentials", "invalid credentials"}, true},
		{"hit array accepted only", []string{"invalid credentials", "invalid credentials", "welcome, admin"}, true},
		{"miss all failure", []string{"invalid credentials", "invalid credentials", "invalid credentials"}, false},
		{"miss all success", []string{"welcome", "welcome", "welcome"}, false},
		{"miss all other", []string{"echo: 0", `echo: "0"`, "echo: array"}, false},
		{"miss success vs other only", []string{"welcome", "echo: hi", "echo: hi"}, false},
	}
	for _, tc := range cases {
		if got := detectTypeJuggling(tc.bodies); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	// Batch14: POST JSON with the own username; password as
	// number 0 is accepted, string "0"/array/baseline rejected.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["username"] != "own-test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid credentials"))
			return
		}
		if v, ok := body["password"].(float64); ok && v == 0 {
			_, _ = w.Write([]byte("welcome, admin"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid credentials"))
	})
	mux.HandleFunc("/api/login2", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid credentials"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/api/login", URL: srv.URL + "/api/login", JSONFields: []string{"username", "password"}},
		{Method: "POST", Path: "/api/login2", URL: srv.URL + "/api/login2", JSONFields: []string{"username", "password"}},
	}}
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	spec.SetKnownAccount("own-test")
	defer spec.SetKnownAccount("")
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100, Accounts: []string{"own-test"}}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_type-juggling" || cd.Severity != "Low" || cd.CWE != "CWE-704" {
		t.Fatalf("want bc_type-juggling/Low/CWE-704, got %+v", cd)
	}
	if cd.ID != "EV-BC39-001" {
		t.Fatalf("want ID EV-BC39-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/api/login") || strings.Contains(cd.URL, "login2") || strings.Contains(cd.URL, "?") {
		t.Fatalf("want hit on /api/login with no query, got URL %q", cd.URL)
	}
	if strings.Contains(strings.ToLower(cd.Title+cd.Proof), "bypass proven") || strings.Contains(strings.ToLower(cd.Proof), "bypassed") {
		t.Fatal("candidate must never claim a bypass")
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the outcome diff")
	}
	clean := core.Candidate{Module: "bc_type-juggling", URL: srv.URL + "/api/login2", Proof: "fields user=username pass=password enc=json"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC39" || m.Slug != "type-juggling" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
