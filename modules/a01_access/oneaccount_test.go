package a01_access

// One-account enumeration tests (3 Dec 2026). Dummy sessions
// and a loopback stub only — no real target, no real cookies.
import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// oneAccountStub models /api/user?id=N (any session sees any
// id's data — vuln-style) and /api/orders (a list endpoint
// returning A's own orders as JSON).
func oneAccountStub() *httptest.Server {
	owners := map[string]string{"1": "Alice", "2": "Bob", "7": "Alice-order-7", "8": "Bob-order-8"}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/orders" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"orders":[{"id":7,"owner":"Alice"},{"id":8,"owner":"Bob"}]}`))
			return
		}
		id := r.URL.Query().Get("id")
		name, ok := owners[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(name))
	}))
}

// oneAccountFixedStub models a fixed site: session-a sees only
// its own id (1), anything else is 403.
func oneAccountFixedStub() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if r.Header.Get("Cookie") == "session-a" && id == "1" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("Alice"))
			return
		}
		w.WriteHeader(403)
	}))
}

func oneAccountInv(srv *httptest.Server) discovery.Inventory {
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/user", URL: srv.URL + "/api/user?id=1", Params: []string{"id"}, Source: "crawl"},
		{Method: "GET", Path: "/api/orders", URL: srv.URL + "/api/orders", Source: "crawl"},
	}}
}

func TestOneAccountHarvest(t *testing.T) {
	srv := oneAccountStub()
	defer srv.Close()
	sess := core.Session{Role: "test-a", Cookie: "session-a"}
	got := HarvestObjectIDs(testClient(srv), oneAccountInv(srv), sess)
	want := map[string]bool{"1": false, "7": false, "8": false}
	for _, o := range got {
		want[o.Value] = true
		if o.Kind != "numeric-id" {
			t.Fatalf("harvest kind must be numeric-id: %+v", o)
		}
	}
	for v, seen := range want {
		if !seen {
			t.Fatalf("harvest must find id %s: %+v", v, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("want exactly 3 harvested ids, got %+v", got)
	}
}

func TestOneAccountReplayVulnApproved(t *testing.T) {
	srv := oneAccountStub()
	defer srv.Close()
	sess := core.Session{Role: "test-a", Cookie: "session-a"}
	rep := OneAccountReplay(testClient(srv), oneAccountInv(srv), sess, true,
		[]HarvestedObject{{Kind: "numeric-id", Value: "1", Source: "test"}})
	if rep.Mode != "one-account" || rep.Role != "test-a" {
		t.Fatalf("report mode/role wrong: %+v", rep)
	}
	// phase374 H01: neighbour enumeration deleted even under
	// --approve, so the one-account lane can no longer mint an
	// L1 candidate by reading id+1 (Bob). No enumeration
	// variation may appear; baseline still recorded below.
	if len(rep.Candidates) != 0 || rep.Leaked != 0 {
		t.Fatalf("want 0 candidates after neighbour ban, got %+v", rep)
	}
	for _, v := range rep.Variations {
		if strings.HasPrefix(v.Name, "enumeration") {
			t.Fatalf("enumeration variation must not exist: %+v", v)
		}
	}
	if len(rep.Baselines) != 1 || rep.Baselines[0].Status != 200 {
		t.Fatalf("baseline must be recorded: %+v", rep.Baselines)
	}
	if rep.Baselines[0].BodyHash == "" {
		t.Fatal("baseline must record a body hash, never the body")
	}
}

func TestOneAccountReplayFixedApproved(t *testing.T) {
	srv := oneAccountFixedStub()
	defer srv.Close()
	sess := core.Session{Role: "test-a", Cookie: "session-a"}
	rep := OneAccountReplay(testClient(srv), oneAccountInv(srv), sess, true,
		[]HarvestedObject{{Kind: "numeric-id", Value: "1", Source: "test"}})
	if len(rep.Candidates) != 0 || rep.Leaked != 0 {
		t.Fatalf("fixed site must yield no L1 candidates: %+v", rep)
	}
}

func TestOneAccountReplayNotApproved(t *testing.T) {
	srv := oneAccountStub()
	defer srv.Close()
	sess := core.Session{Role: "test-a", Cookie: "session-a"}
	rep := OneAccountReplay(testClient(srv), oneAccountInv(srv), sess, false,
		[]HarvestedObject{{Kind: "numeric-id", Value: "1", Source: "test"}})
	if len(rep.Candidates) != 0 || len(rep.Variations) != 0 {
		t.Fatalf("without --approve no variations may run: %+v", rep)
	}
	if len(rep.Baselines) != 1 {
		t.Fatalf("without --approve baselines must still be recorded: %+v", rep)
	}
	if !strings.Contains(rep.Note, "--approve") {
		t.Fatalf("report must say enumeration needs --approve: %+v", rep)
	}
}

func TestOneAccountHarvestEmpty(t *testing.T) {
	srv := oneAccountStub()
	defer srv.Close()
	sess := core.Session{Role: "test-a", Cookie: "session-a"}
	rep := OneAccountReplay(testClient(srv), discovery.Inventory{}, sess, true, nil)
	if len(rep.Candidates) != 0 || !strings.Contains(rep.Note, "no object ids harvested") {
		t.Fatalf("empty harvest must report so: %+v", rep)
	}
}

// G2 on the core.Session form: a foreign-domain cookie must not
// ride to the target, and a /api-path cookie must not ride to /.
func TestCoreSessionHeaderForURL(t *testing.T) {
	sess := core.Session{Role: "test-a", Cookie: "audit-a=audit-dummy-a; audit-b=audit-dummy-b",
		Cookies: []core.SessionCookie{
			{Name: "audit-a", Value: "audit-dummy-a", Domain: "hostinger.com", Path: "/"},
			{Name: "audit-b", Value: "audit-dummy-b", Domain: "evil.example", Path: "/"},
			{Name: "audit-d", Value: "audit-dummy-d", Domain: "hostinger.com", Path: "/api"},
		}}
	h := sess.HeaderForURL("https://www.hostinger.com/api/user/me")
	if !strings.Contains(h, "audit-a=") || !strings.Contains(h, "audit-d=") || strings.Contains(h, "audit-b=") {
		t.Fatalf("api URL header wrong: %q", h)
	}
	h = sess.HeaderForURL("https://www.hostinger.com/")
	if strings.Contains(h, "audit-d=") || strings.Contains(h, "audit-b=") {
		t.Fatalf("root header must drop /api + foreign cookies: %q", h)
	}
	// Legacy load (no structured cookies) falls back to the
	// stored header string ONLY when target-bound (bugs lane
	// C: unbound legacy material has no provable owner).
	legacy := core.Session{Role: "test-a", Target: "hostinger.com", Cookie: "audit-a=audit-dummy-a"}
	if legacy.HeaderForURL("https://www.hostinger.com/") != "audit-a=audit-dummy-a" {
		t.Fatal("bound legacy session must fall back to its header string")
	}
	unbound := core.Session{Role: "test-a", Cookie: "audit-a=audit-dummy-a"}
	if unbound.HeaderForURL("https://www.hostinger.com/") != "" {
		t.Fatal("unbound legacy session must send nothing")
	}
}
