package samesite

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectMissingSameSite(t *testing.T) {
	cases := []struct {
		name    string
		cookies []string
		want    string
	}{
		{"hit session no samesite", []string{"session=1234; Path=/; HttpOnly"}, "session"},
		{"miss samesite lax", []string{"session=1234; Path=/; SameSite=Lax"}, ""},
		{"miss samesite strict", []string{"session=1234; SameSite=Strict"}, ""},
		{"miss analytics only", []string{"_ga=abc; Path=/"}, ""},
		{"miss no cookies", nil, ""},
		{"hit auth token", []string{"auth_token=xyz; Path=/"}, "auth_token"},
	}
	for _, tc := range cases {
		if got := detectMissingSameSite(tc.cookies); got != tc.want {
			t.Errorf("%s: want %q, got %q", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=1234; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`{"session":"1234"}`))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=abcd; Path=/; SameSite=Lax")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/token", URL: srv.URL + "/api/token"},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_csrf-samesite-cookie" || cd.Severity != "Low" || cd.ID != "EV-PSW07-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the missing SameSite")
	}
}
