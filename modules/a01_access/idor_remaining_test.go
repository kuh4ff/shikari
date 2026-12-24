package a01_access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Bearer-only sessions leak through semantic diff; guest refused.
func TestDeepReplayBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/user/me") || strings.HasPrefix(r.URL.Path, "/api/me") || r.URL.Path == "/me" {
			switch r.Header.Get("Authorization") {
			case "Bearer aaa":
				w.Write([]byte(`{"id":1,"email":"a@x.io"}`))
			case "Bearer bbb":
				w.Write([]byte(`{"id":2,"email":"b@x.io"}`))
			default:
				w.WriteHeader(401)
			}
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"id":100,"owner":"alice","amount":50}`))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/deal/100", URL: srv.URL + "/api/deal/100"},
	}}
	sessions := []core.Session{
		{Role: "test-a", Headers: map[string]string{"Authorization": "Bearer aaa"}},
		{Role: "test-b", Headers: map[string]string{"Authorization": "Bearer bbb"}},
	}
	cands, rep := DeepReplay(testClient(srv), inv, sessions, "test")
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("bearer leak: cands=%d rep=%+v", len(cands), rep)
	}
	if rep.SentinelState != "ok" {
		t.Fatalf("sentinel %s %s", rep.SentinelState, rep.SentinelNote)
	}
}

// Same principal two Bearer logins: pair invalid, no leak.
func TestDeepReplaySamePrincipal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "me") {
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"id":1,"email":"a@x.io"}`))
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"id":100,"owner":"alice"}`))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/deal/100", URL: srv.URL + "/api/deal/100"},
	}}
	sessions := []core.Session{
		{Role: "test-a", Headers: map[string]string{"Authorization": "Bearer aaa"}},
		{Role: "test-b", Headers: map[string]string{"Authorization": "Bearer aaa2"}},
	}
	cands, rep := DeepReplay(testClient(srv), inv, sessions, "test")
	if len(cands) != 0 || rep.SentinelState != "invalid-same-principal" {
		t.Fatalf("same principal: cands=%d state=%s", len(cands), rep.SentinelState)
	}
}
