package nosql

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectNoSQL(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit mongo error", "MongoError: unknown operator $ne", "users: []", true},
		{"hit cast error", "CastError: Cast to ObjectId failed", "users: []", true},
		{"miss no signature", "users: []", "users: []", false},
		{"baseline contains signature", "MongoError: unknown operator $ne", "MongoError: bad config", false},
		// A reflected probe operator is not an error: "$ne" and
		// "$gt" are the sent values, not error words (plan/39
		// smoke: the homepage echoed the query and the reflected
		// $ne counted as a "NoSQL error").
		{"miss reflected operator", `{"q": "{\"$ne\": \"\"}"}`, "users: []", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectNoSQL(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("filter"), "$ne") {
			_, _ = w.Write([]byte("MongoError: unknown operator $ne"))
			return
		}
		_, _ = w.Write([]byte("users: []"))
	})
	// Clean route: never emits a NoSQL signature.
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/users", URL: srv.URL + "/api/users", Params: []string{"filter"}},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status", Params: []string{"filter"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_nosql-injection" || cd.Severity != "Low" || cd.CWE != "CWE-943" {
		t.Fatalf("want bc_nosql-injection/Low/CWE-943, got %+v", cd)
	}
	if cd.ID != "EV-BC31-001" {
		t.Fatalf("want ID EV-BC31-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/api/users?") {
		t.Fatalf("want hit on /api/users, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the NoSQL signature")
	}
	clean := core.Candidate{Module: "bc_nosql-injection", URL: srv.URL + "/api/status?filter=%7B%22%24ne%22%3A+%22%22%7D"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC31" || m.Slug != "nosql-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
