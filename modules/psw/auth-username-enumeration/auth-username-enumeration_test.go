package userenum

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectEnumeration(t *testing.T) {
	cases := []struct {
		name string
		ks   int
		kb   string
		us   int
		ub   string
		want bool
	}{
		{"hit password vs user error", 401, `{"error":"incorrect password"}`, 404, `{"error":"user not found"}`, true},
		{"hit same status diff text", 401, `{"error":"incorrect password"}`, 401, `{"error":"user not found"}`, true},
		{"miss identical generic", 401, `{"error":"invalid credentials"}`, 401, `{"error":"invalid credentials"}`, false},
		{"miss known has no password phrase", 401, `{"error":"user not found"}`, 404, `{"error":"user not found"}`, false},
	}
	for _, tc := range cases {
		if got := detectEnumeration(tc.ks, tc.kb, tc.us, tc.ub); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	spec.SetKnownAccount("test-a")
	defer spec.SetKnownAccount("")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Username == "test-a" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"incorrect password"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"user not found"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/api/login", URL: srv.URL + "/api/login"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100, Accounts: []string{"test-a"}}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_auth-username-enumeration" || cd.Severity != "Low" || cd.ID != "EV-PSW14-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the enumeration")
	}
	// No named account in scope: skip, never guess a username.
	scope2 := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100}
	got2, skips := Hunter{}.Run(core.NewClient(scope2), inv, scope2)
	if len(got2) != 0 || len(skips) == 0 {
		t.Fatalf("want skip with no accounts, got %d candidates skips %v", len(got2), skips)
	}
}
