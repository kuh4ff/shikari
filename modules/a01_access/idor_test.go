package a01_access

import (
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

func TestExtractCandidates(t *testing.T) {
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/deal/123", URL: "http://127.0.0.1:1/api/deal/123"},
		{Method: "GET", Path: "/api/order/550e8400-e29b-41d4-a716-446655440000", URL: "http://127.0.0.1:1/api/order/550e8400-e29b-41d4-a716-446655440000"},
		{Method: "GET", Path: "/api/user", URL: "http://127.0.0.1:1/api/user?id=1", Params: []string{"id"}},
		{Method: "GET", Path: "/admin", URL: "http://127.0.0.1:1/admin"},
		{Method: "GET", Path: "/api/idor-candidates", URL: "http://127.0.0.1:1/api/idor-candidates"},
		{Method: "GET", Path: "/api/search", URL: "http://127.0.0.1:1/api/search", Params: []string{"q"}},
	}}
	got := ExtractCandidates(inv)
	want := map[string]string{
		"/api/deal/123": "path-numeric",
		"/api/order/550e8400-e29b-41d4-a716-446655440000": "path-uuid",
		"/api/user":            "query-id",
		"/admin":               "gated",
		"/api/idor-candidates": "list",
	}
	if len(got) != len(want) {
		t.Fatalf("want %d candidates, got %d: %+v", len(want), len(got), got)
	}
	for _, c := range got {
		if want[c.Endpoint.Path] != c.Kind {
			t.Errorf("path %s: kind %q, want %q", c.Endpoint.Path, c.Kind, want[c.Endpoint.Path])
		}
	}
}

func TestEncodedIDURL(t *testing.T) {
	u := encodedIDURL("http://127.0.0.1:1/api/deal/123")
	if !strings.Contains(u, "%31%32%33") {
		t.Fatalf("encoded URL must carry %%31%%32%%33, got %s", u)
	}
	if strings.Contains(u, "%25") {
		t.Fatalf("encoded URL must not double-escape: %s", u)
	}
	if encodedIDURL("http://127.0.0.1:1/api/user?id=1") != "" {
		t.Fatal("query-id endpoint has no path segment to encode")
	}
}

// TestIDMutationURLs locks the plan/56 §7 fix: the old
// u.Path[loc[1]-1:] spelling returned the id's last digit for a
// trailing id, so bumpID(".../deal/123") produced ".../deal/1243"
// — a control that hit a 404
// and "passed" by accident.
func TestIDMutationURLs(t *testing.T) {
	if got := bumpID("http://127.0.0.1:1/api/deal/123"); got != "http://127.0.0.1:1/api/deal/124" {
		t.Fatalf("bumpID trailing: got %s", got)
	}
	if got := bumpID("http://127.0.0.1:1/api/deal/123/edit"); got != "http://127.0.0.1:1/api/deal/124/edit" {
		t.Fatalf("bumpID mid-path: got %s", got)
	}
	if got := bumpIDBy("http://127.0.0.1:1/api/deal/123", -1); got != "http://127.0.0.1:1/api/deal/122" {
		t.Fatalf("bumpIDBy -1: got %s", got)
	}
}

func twinInvFor(srv *httptest.Server) discovery.Inventory {
	mk := func(path string, params ...string) discovery.Endpoint {
		return discovery.Endpoint{Method: "GET", Path: path, URL: srv.URL + path, Params: params, Source: "twin"}
	}
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		mk("/api/deal/123"),
		mk("/api/deal/456"),
		mk("/api/order/77"),
		mk("/api/order/78"),
		mk("/api/user/me"),
		mk("/api/idor-candidates"),
	}}
}

func twinSessions() []core.Session {
	return []core.Session{
		{Role: "test-a", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Cookie: "twin-session=twin-b"},
		{Role: "test-c", Cookie: "twin-session=twin-c"},
		{Role: "test-d", Cookie: "twin-session=twin-d"},
	}
}

func TestDeepReplayTwin(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	cands, rep := DeepReplay(testClient(srv), twinInvFor(srv), twinSessions(), "rule-engine: test")
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates (deal/123 + order/77), got %d: %+v", len(cands), cands)
	}
	urls := map[string]bool{}
	for _, c := range cands {
		urls[c.URL] = true
		if c.Title != "Cross-account replay: session B receives session A's object (candidate)" || c.CWE != "CWE-639" {
			t.Errorf("candidate shape wrong: %+v", c)
		}
	}
	if !urls[srv.URL+"/api/deal/123"] || !urls[srv.URL+"/api/order/77"] {
		t.Fatalf("candidate URLs wrong: %v", urls)
	}
	// Advanced lane: discovery adds deal/124 from the list
	// body (distinct inventory 6 + discovered 1 = 7).
	if rep.Extracted != 7 || rep.Tested != 6 || rep.Leaked != 2 || rep.Discovered != 1 {
		t.Fatalf("report counts wrong: %+v", rep)
	}
	// Per-endpoint detail: deal/456 clean, user/me clean,
	// idor-candidates listed but skipped.
	byURL := map[string]EndpointResult{}
	for _, er := range rep.Endpoints {
		byURL[er.URL] = er
	}
	if byURL[srv.URL+"/api/deal/456"].Leaked {
		t.Fatal("deal/456 must not leak")
	}
	if byURL[srv.URL+"/api/user/me"].Leaked {
		t.Fatal("user/me must not leak")
	}
	if byURL[srv.URL+"/api/idor-candidates"].Skipped == "" {
		t.Fatal("idor-candidates must be recorded as skipped, not probed")
	}
	if len(byURL[srv.URL+"/api/deal/456"].Pairs) == 0 {
		t.Fatal("clean endpoint must still record its pair results (rule engine tries each cookie)")
	}
	// Leaked endpoints carry deep variants.
	if len(byURL[srv.URL+"/api/deal/123"].Variants) == 0 {
		t.Fatal("leaked endpoint must carry deep variants")
	}
	names := map[string]bool{}
	for _, v := range byURL[srv.URL+"/api/deal/123"].Variants {
		names[v.Name] = true
	}
	for _, want := range []string{"field-level", "encoded-id"} {
		if !names[want] {
			t.Errorf("variant %q missing from deal/123 variants", want)
		}
	}
	// phase374 H01: enumeration variants must be ABSENT entirely
	// (neighbour ids may be strangers' objects, never probed).
	// The field-level variant DOES leak:
	// the twin ignores the query string, so B still receives A's
	// exact body with ?fields=.
	for _, v := range byURL[srv.URL+"/api/deal/123"].Variants {
		if v.Name == "enumeration" {
			t.Errorf("enumeration variant must not exist (phase374 neighbour ban): %+v", v)
		}
	}
	fieldLeaked := false
	for _, v := range byURL[srv.URL+"/api/deal/123"].Variants {
		if v.Name == "field-level" && v.Leaked {
			fieldLeaked = true
		}
	}
	if !fieldLeaked {
		t.Fatal("field-level variant on deal/123 should leak (twin ignores ?fields=)")
	}
}

func TestDeepReplayFixed(t *testing.T) {
	srv := stubServer("fixed")
	defer srv.Close()
	sessions := []core.Session{{Role: "usera", Cookie: "session-a"}, {Role: "userb", Cookie: "session-b"}}
	cands, rep := DeepReplay(testClient(srv), invFor(srv), sessions, "rule-engine: test")
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates on fixed stub, got %+v", cands)
	}
	if rep.Leaked != 0 || rep.Tested != 1 {
		t.Fatalf("report: %+v", rep)
	}
}

func TestDeepReplayNeedsTwoSessions(t *testing.T) {
	srv := stubServer("vuln")
	defer srv.Close()
	cands, _ := DeepReplay(testClient(srv), invFor(srv), []core.Session{{Role: "usera", Cookie: "session-a"}}, "rule-engine: test")
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates with one session, got %+v", cands)
	}
}
