package twin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func get(t *testing.T, h http.Handler, path string, cookie string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, rec.Result().Header, string(body)
}

func TestTwinH13Seeded(t *testing.T) {
	h := New(DefaultPort).Handler()
	// Baseline: not cacheable, Age: 0 (the shape that fooled the
	// old detector — plan/30).
	status, hdr, body := get(t, h, "/api/public", "", nil)
	if status != 200 {
		t.Fatalf("baseline status: want 200, got %d", status)
	}
	if cc := hdr.Get("Cache-Control"); !strings.Contains(cc, "no-cache") {
		t.Fatalf("baseline must be no-cache, got %q", cc)
	}
	// Probe: Accept carrying the marker -> cacheable.
	_, phdr, pbody := get(t, h, "/api/public", "", map[string]string{"Accept": MarkerValue})
	if cc := phdr.Get("Cache-Control"); cc != "public, max-age=60" {
		t.Fatalf("probe must be public max-age=60, got %q", cc)
	}
	if pbody != body {
		t.Fatalf("body must be identical baseline vs probe (only headers move): %q vs %q", body, pbody)
	}
	// Other headers carrying the marker must NOT flip it: the cache
	// keys on Accept alone.
	_, ohdr, _ := get(t, h, "/api/public", "", map[string]string{"Accept-Charset": MarkerValue})
	if cc := ohdr.Get("Cache-Control"); !strings.Contains(cc, "no-cache") {
		t.Fatalf("Accept-Charset marker must stay no-cache, got %q", cc)
	}
	_, ohdr2, _ := get(t, h, "/api/public", "", map[string]string{"Accept-Application": MarkerValue})
	if cc := ohdr2.Get("Cache-Control"); !strings.Contains(cc, "no-cache") {
		t.Fatalf("Accept-Application marker must stay no-cache, got %q", cc)
	}
}

func TestTwinBOLASeeded(t *testing.T) {
	h := New(DefaultPort).Handler()
	_, _, aBody := get(t, h, "/api/deal/123", "twin-a", nil)
	status, _, bBody := get(t, h, "/api/deal/123", "twin-b", nil)
	if status != 200 {
		t.Fatalf("B with session: want 200, got %d", status)
	}
	if aBody != bBody {
		t.Fatalf("B must receive A's exact body:\nA: %s\nB: %s", aBody, bBody)
	}
	// Guest: no object at all.
	if st, _, _ := get(t, h, "/api/deal/123", "", nil); st != 401 {
		t.Fatalf("guest on /api/deal/123: want 401, got %d", st)
	}
	// Random-id control: 404, so the challenge passes.
	if st, _, _ := get(t, h, "/api/deal/999999999", "twin-a", nil); st != 404 {
		t.Fatalf("random id: want 404, got %d", st)
	}
	// Bumped-id control: a different object, a different body.
	_, _, bumped := get(t, h, "/api/deal/124", "twin-a", nil)
	if bumped == aBody {
		t.Fatalf("bumped id must return a different body, got the baseline body")
	}
}

func TestTwinCleanRoutes(t *testing.T) {
	h := New(DefaultPort).Handler()
	// Clean BOLA control: B is refused on /api/deal/456.
	if st, _, _ := get(t, h, "/api/deal/456", "twin-b", nil); st != 403 {
		t.Fatalf("B on /api/deal/456: want 403, got %d", st)
	}
	if st, _, _ := get(t, h, "/api/deal/456", "twin-a", nil); st != 200 {
		t.Fatalf("A on /api/deal/456: want 200, got %d", st)
	}
	// Per-role route: different bodies per session.
	_, _, aBody := get(t, h, "/api/user/me", "twin-a", nil)
	_, _, bBody := get(t, h, "/api/user/me", "twin-b", nil)
	if aBody == bBody {
		t.Fatalf("/api/user/me must differ per role, got identical bodies")
	}
	if st, _, _ := get(t, h, "/api/user/me", "", nil); st != 401 {
		t.Fatalf("guest on /api/user/me: want 401, got %d", st)
	}
	// Gated route: 403 for everyone.
	if st, _, _ := get(t, h, "/admin", "", nil); st != 403 {
		t.Fatalf("guest on /admin: want 403, got %d", st)
	}
	if st, _, _ := get(t, h, "/admin", "twin-a", nil); st != 403 {
		t.Fatalf("session on /admin: want 403, got %d", st)
	}
	// Search point: never reflects input, never redirects.
	st, _, body := get(t, h, "/api/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "", nil)
	if st != 200 {
		t.Fatalf("/api/search: want 200, got %d", st)
	}
	if strings.Contains(body, "script") || strings.Contains(body, "alert") {
		t.Fatalf("/api/search must never reflect input, got %q", body)
	}
	if body != `{"results":[]}` {
		t.Fatalf("/api/search must return the fixed body, got %q", body)
	}
}

func TestTwinSecurityHeaders(t *testing.T) {
	h := New(DefaultPort).Handler()
	for _, p := range []string{"/", "/api/public", "/api/deal/123", "/api/search"} {
		_, hdr, _ := get(t, h, p, "", nil)
		for _, name := range []string{
			"Strict-Transport-Security", "Content-Security-Policy",
			"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
		} {
			if hdr.Get(name) == "" {
				t.Fatalf("%s: missing %s (a05 would flag this route)", p, name)
			}
		}
	}
}

func TestTwinLoopbackOnly(t *testing.T) {
	s := New(0) // port 0 -> ephemeral, still loopback
	addr, stop, err := s.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer stop()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("twin must bind 127.0.0.1 only, got %s", addr)
	}
	resp, err := http.Get("http://" + addr + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("/api/health: want 200, got %d", resp.StatusCode)
	}
}

// TestTwinSecondPairBOLASeeded (plan/56): the second seeded
// account pair — twin-d receives twin-c's exact object on
// /api/order/77, twin-a/twin-b get 403, guest gets 401, and the
// bumped/random controls behave.
func TestTwinSecondPairBOLASeeded(t *testing.T) {
	h := New(DefaultPort).Handler()
	_, _, cBody := get(t, h, "/api/order/77", "twin-c", nil)
	status, _, dBody := get(t, h, "/api/order/77", "twin-d", nil)
	if status != 200 {
		t.Fatalf("D with session: want 200, got %d", status)
	}
	if cBody != dBody {
		t.Fatalf("D must receive C's exact body:\nC: %s\nD: %s", cBody, dBody)
	}
	if st, _, _ := get(t, h, "/api/order/77", "twin-a", nil); st != 403 {
		t.Fatalf("twin-a on /api/order/77: want 403, got %d", st)
	}
	if st, _, _ := get(t, h, "/api/order/77", "", nil); st != 401 {
		t.Fatalf("guest on /api/order/77: want 401, got %d", st)
	}
	if st, _, _ := get(t, h, "/api/order/999999999", "twin-c", nil); st != 404 {
		t.Fatalf("random id: want 404, got %d", st)
	}
	_, _, bumped := get(t, h, "/api/order/78", "twin-c", nil)
	if bumped == cBody {
		t.Fatal("bumped id must return a different body")
	}
	if st, _, _ := get(t, h, "/api/order/78", "twin-d", nil); st != 403 {
		t.Fatalf("twin-d on /api/order/78: want 403, got %d", st)
	}
	// The first pair must NOT leak the second family, and vice versa.
	if st, _, _ := get(t, h, "/api/deal/123", "twin-c", nil); st == 200 {
		t.Fatal("twin-c must not read the deal family")
	}
	if st, _, _ := get(t, h, "/api/order/77", "twin-b", nil); st == 200 {
		t.Fatal("twin-b must not read the order family")
	}
}

// TestTwinIDORCandidatesEndpoint (plan/56): the list endpoint
// names the parameterized routes, is session-gated, and is not
// itself an object route.
func TestTwinIDORCandidatesEndpoint(t *testing.T) {
	h := New(DefaultPort).Handler()
	if st, _, _ := get(t, h, "/api/idor-candidates", "", nil); st != 401 {
		t.Fatalf("guest on /api/idor-candidates: want 401, got %d", st)
	}
	_, _, body := get(t, h, "/api/idor-candidates", "twin-a", nil)
	for _, want := range []string{"/api/deal/123", "/api/order/77", "path-numeric"} {
		if !strings.Contains(body, want) {
			t.Fatalf("list body must contain %q, got %s", want, body)
		}
	}
	// Every listed path is a real twin route.
	_, _, cBody := get(t, h, "/api/order/77", "twin-c", nil)
	if cBody == "" {
		t.Fatal("listed /api/order/77 must be a real route")
	}
}

// TestTwinUserMeSecondPair (plan/56): twin-c/twin-d see their OWN
// profiles on /api/user/me — the live-check probe works for the
// second pair too.
func TestTwinUserMeSecondPair(t *testing.T) {
	h := New(DefaultPort).Handler()
	_, _, cBody := get(t, h, "/api/user/me", "twin-c", nil)
	_, _, dBody := get(t, h, "/api/user/me", "twin-d", nil)
	if cBody == dBody {
		t.Fatalf("twin-c and twin-d must see different profiles:\nC: %s\nD: %s", cBody, dBody)
	}
	if !strings.Contains(cBody, "twin-c") || !strings.Contains(dBody, "twin-d") {
		t.Fatalf("profiles must name their own user: %s / %s", cBody, dBody)
	}
}

// getBody GETs a real URL (the twin must be listening — /api/fetch
// makes a real outbound request, so the in-process Handler is not
// enough) and returns the response body.
func getBody(t *testing.T, rawURL string) string {
	t.Helper()
	resp, err := http.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// TestTwinSSRFSeeded (plan/84 Batch B): /api/fetch fetches ?url=
// server-side; a marker pointing at the twin's own /oast/<token>
// records the hit, and /oast-check/<token> reports it. Metadata
// hosts are refused, never fetched.
func TestTwinSSRFSeeded(t *testing.T) {
	srv := httptest.NewServer(New(0).Handler())
	defer srv.Close()
	if body := getBody(t, srv.URL+"/oast-check/shikari-test1"); !strings.Contains(body, `"hit":false`) {
		t.Fatalf("unseen token must check false: %s", body)
	}
	fetchBody := getBody(t, srv.URL+"/api/fetch?url="+url.QueryEscape(srv.URL+"/oast/shikari-test1"))
	if !strings.Contains(fetchBody, `"status":200`) {
		t.Fatalf("fetch must return the fetched status: %s", fetchBody)
	}
	if body := getBody(t, srv.URL+"/oast-check/shikari-test1"); !strings.Contains(body, `"hit":true`) {
		t.Fatalf("callback must check true after the fetch: %s", body)
	}
	metaBody := getBody(t, srv.URL+"/api/fetch?url="+url.QueryEscape("http://169.254.169.254/latest/meta-data/"))
	if !strings.Contains(metaBody, "metadata host refused") {
		t.Fatalf("metadata fetch must be refused: %s", metaBody)
	}
	missing := getBody(t, srv.URL+"/api/fetch")
	if !strings.Contains(missing, "missing url param") {
		t.Fatalf("missing url must be a 400: %s", missing)
	}
}
