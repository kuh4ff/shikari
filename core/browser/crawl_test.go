package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// testScope returns a Scope allowing host with GET+POST (the
// empty AllowedMethods default is GET/HEAD only — a POST row
// needs the method listed, the same rule the real scope.yaml
// enforces).
func testScope(host string) *core.Scope {
	return &core.Scope{
		Target:         host,
		AllowedMethods: []string{"GET", "POST", "HEAD"},
	}
}

func testWriter(t *testing.T, runID string) (*RunWriter, string) {
	return testWriterBases(t, runID, []string{"https://example.test/"})
}

func testWriterBases(t *testing.T, runID string, bases []string) (*RunWriter, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	w, err := NewRunWriter(dir, runID, "browser-"+runID, bases, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, dir
}

// TestCrawlMockEventsRecordRows: the crawl driver emits
// RecordedRequest rows from mocked CDP network events (no Chrome
// needed) — method, URL, headers, body, AuthType from headers,
// SessionID browser-<run-id>, monotonic IDs.
func TestCrawlMockEventsRecordRows(t *testing.T) {
	m := NewMockDriver()
	w, dir := testWriter(t, "r6test1")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	m.EmitNetwork(NetworkEvent{
		CDPRequestID: "1", Method: "GET", URL: "https://example.test/",
		Headers:      map[string]string{"Accept": "text/html"},
		ResourceType: "document", IsNavigation: true,
	})
	m.EmitNetwork(NetworkEvent{
		CDPRequestID: "2", Method: "POST", URL: "https://example.test/api/login",
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer sekrit-token-value",
		},
		Body:         []byte(`{"user":"alice","password":"hunter2"}`),
		ResourceType: "xhr",
	})
	m.EmitResponse(ResponseEvent{CDPRequestID: "2", Status: 200, URL: "https://example.test/api/login"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests != 2 {
		t.Fatalf("requests = %d, want 2", res.Requests)
	}
	if res.StreamCut {
		t.Fatal("clean shutdown close must not report a stream cut")
	}
	data, err := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("requests.jsonl has %d lines, want 2", len(lines))
	}
	var row0, row1 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &row0); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &row1); err != nil {
		t.Fatal(err)
	}
	if row0["id"] != "req-r6test1-000001" || row1["id"] != "req-r6test1-000002" {
		t.Fatalf("ids = %v / %v, want monotonic req-r6test1-000001/2", row0["id"], row1["id"])
	}
	if row0["session_id"] != "browser-r6test1" || row1["session_id"] != "browser-r6test1" {
		t.Fatalf("session_id = %v / %v, want browser-r6test1", row0["session_id"], row1["session_id"])
	}
	if row1["auth_type"] != "bearer" {
		t.Fatalf("auth_type = %v, want bearer (from the Authorization header)", row1["auth_type"])
	}
	if row1["method"] != "POST" || row1["url"] != "https://example.test/api/login" {
		t.Fatalf("row1 = %v %v", row1["method"], row1["url"])
	}
	// Redaction (D-A, via intercept.Classify): the live bearer
	// token and the password must never reach the file.
	if strings.Contains(string(data), "sekrit-token-value") || strings.Contains(string(data), "hunter2") {
		t.Fatal("requests.jsonl contains a live secret (bearer token or password)")
	}
	if !strings.Contains(string(data), "[REDACTED:") {
		t.Fatal("requests.jsonl should carry [REDACTED:...] markers for the secret fields")
	}
	// The paired response status landed in responses.jsonl.
	respData, err := os.ReadFile(filepath.Join(dir, "responses.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(respData), `"request_id":"req-r6test1-000002"`) || !strings.Contains(string(respData), `"status":200`) {
		t.Fatalf("responses.jsonl missing the paired 200: %s", respData)
	}
	if res.Routes != 1 {
		t.Fatalf("distinct routes = %d, want 1", res.Routes)
	}
	if res.XHREndpoints != 1 {
		t.Fatalf("distinct XHR endpoints = %d, want 1", res.XHREndpoints)
	}
}

// TestCrawlNavigateErrorFailsLoud (gap-fix F6): the R6 live hunt
// swallowed a Navigate error and exited 0 with zero bytes. A
// crawl whose only base fails to navigate must return an error
// (and count the failure as skipped), not a clean zero.
func TestCrawlNavigateErrorFailsLoud(t *testing.T) {
	m := NewMockDriver()
	m.NavigateErr = fmt.Errorf("browser: navigation failed (test)")
	w, _ := testWriter(t, "r6f1")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err == nil {
		t.Fatalf("Crawl with a failed Navigate returned nil error (res=%+v) — the R6 silent zero", res)
	}
	if res == nil || res.Navigated != 0 {
		t.Fatalf("navigated = %v, want 0", res)
	}
	if res.Skipped < 1 {
		t.Fatalf("skipped = %d, want >= 1 (the failed navigation must be counted)", res.Skipped)
	}
}

// TestCrawlZeroEventsFailsLoud (gap-fix F6): a crawl that
// navigates "successfully" yet observes zero network events must
// not return a clean zero — the page never started.
func TestCrawlZeroEventsFailsLoud(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6f2")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err == nil {
		t.Fatalf("Crawl with zero observed events returned nil error (res=%+v) — the R6 silent zero", res)
	}
	if res == nil || res.Requests != 0 {
		t.Fatalf("requests = %v, want 0", res)
	}
}

// TestCrawlScopeGuard: an XHR to an out-of-scope host is NOT
// recorded (same assertion shape as R1 §3.10, on browser
// traffic). Only the skipped count grows — no host, no URL.
func TestCrawlScopeGuard(t *testing.T) {
	m := NewMockDriver()
	w, dir := testWriter(t, "r6test2")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "2", Method: "GET", URL: "https://evil.test/collect?x=1", ResourceType: "xhr"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "3", Method: "GET", URL: "https://tracker.example.net/pixel", ResourceType: "image"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests != 1 {
		t.Fatalf("requests = %d, want 1 (only the in-scope navigation)", res.Requests)
	}
	if res.Skipped != 2 {
		t.Fatalf("skipped = %d, want 2", res.Skipped)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if strings.Contains(string(data), "evil.test") || strings.Contains(string(data), "tracker.example.net") {
		t.Fatal("requests.jsonl contains an out-of-scope host")
	}
}

// TestCrawlNilScopeRecordsNothing: a nil scope is fail-closed —
// the crawl observes nothing (R1 DecideScope posture).
func TestCrawlNilScopeRecordsNothing(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6test3")
	c := NewCrawler(m, nil, w, CrawlOptions{Bases: []string{"https://example.test/"}, Depth: 0})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests != 0 || res.Skipped != 1 {
		t.Fatalf("requests = %d skipped = %d, want 0 / 1", res.Requests, res.Skipped)
	}
}

// TestCrawlStreamCut: the CDP event stream cut mid-crawl ends
// the crawl with what was captured — no invented rows. The mock
// closes its channels after emitting two events; the crawl must
// return exactly those two rows and report StreamCut.
func TestCrawlStreamCut(t *testing.T) {
	m := NewMockDriver()
	w, dir := testWriter(t, "r6test4")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "2", Method: "GET", URL: "https://example.test/a", ResourceType: "xhr"})
	// Cut the stream now, before Crawl even starts: the events
	// are buffered, the close is the cut signal, and the drain
	// must deliver the buffered rows before noticing it.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res.StreamCut {
		t.Fatal("stream cut not reported")
	}
	if res.Requests != 2 {
		t.Fatalf("requests = %d, want exactly the 2 captured rows (no invented rows)", res.Requests)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if len(strings.Split(strings.TrimSpace(string(data)), "\n")) != 2 {
		t.Fatalf("requests.jsonl should hold exactly 2 rows, got:\n%s", data)
	}
}

// TestCrawlClickGateOff: without --approve the crawl never
// clicks a link — zero clicks, zero POSTs from clicks, and the
// depth-1 routes never appear.
func TestCrawlClickGateOff(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6test5")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases:    []string{"https://example.test/"},
		Depth:    2,
		Approved: false,
	})
	m.SetLinks([]string{"/page2", "/page3"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Clicked()) != 0 {
		t.Fatalf("clicked = %v, want zero clicks without --approve", m.Clicked())
	}
	if res.Routes != 1 {
		t.Fatalf("routes = %d, want 1 (the base only)", res.Routes)
	}
	if got := m.Navigated(); len(got) != 1 {
		t.Fatalf("navigated = %v, want exactly the base (no click-through re-navigation)", got)
	}
}

// TestCrawlClickGateOn: with --approve the crawl clicks
// same-origin links to the bounded depth, and the clicked routes
// appear.
func TestCrawlClickGateOn(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6test6")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases:    []string{"https://example.test/"},
		Depth:    2,
		Approved: true,
	})
	m.SetLinks([]string{"/page2"})
	// The base navigation + the click target's document event.
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "2", Method: "GET", URL: "https://example.test/page2", ResourceType: "document", IsNavigation: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Clicked()) == 0 {
		t.Fatal("expected at least one click with --approve")
	}
	if m.Clicked()[0] != "/page2" {
		t.Fatalf("clicked = %v, want [/page2]", m.Clicked())
	}
	if res.Routes != 2 {
		t.Fatalf("routes = %d, want 2 (base + clicked route)", res.Routes)
	}
}

// TestCrawlOutOfScopeLinkNotClicked: a link to another host is
// never clicked, even with --approve (same-host only, §10.3).
func TestCrawlOutOfScopeLinkNotClicked(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6test7")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases:    []string{"https://example.test/"},
		Depth:    2,
		Approved: true,
	})
	m.SetLinks([]string{"https://other.test/page", "/local"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: "https://example.test/", ResourceType: "document", IsNavigation: true})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "2", Method: "GET", URL: "https://example.test/local", ResourceType: "document", IsNavigation: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Crawl(ctx); err != nil {
		t.Fatal(err)
	}
	for _, clicked := range m.Clicked() {
		if strings.Contains(clicked, "other.test") {
			t.Fatalf("clicked an out-of-scope link: %v", m.Clicked())
		}
	}
}

// TestCrawlFixtureSPA is the DESIGN §10.7 fixture-SPA test: a
// local httptest page + fixture JS. The page links to a JS-only
// route (/spa-route, reachable only by clicking the SPA link)
// and its bundle fetches /api/items — an endpoint static
// crawling would miss (it appears nowhere in the HTML). The
// mock driver replays the CDP events a real browser would emit
// for this fixture; the assertions prove the pipeline captures
// the rendered route + the XHR + the bundle endpoint. The
// live-Chrome gate (a real headless run against Juice Shop) is
// owed on the laptop — this test does not claim to be it.
func TestCrawlFixtureSPA(t *testing.T) {
	const appJS = `
		fetch("/api/items", {method: "GET"});
		fetch("https://example.test/api/external", {method: "POST"});
		const routes = [{path: "/spa-route"}, {path: "/admin"}];
	`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/spa-route">SPA route</a><script src="/app.js"></script></body></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, appJS)
	})
	mux.HandleFunc("/spa-route", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>spa route rendered by JS</body></html>`)
	})
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"items":[]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	hostOnly := host
	if i := strings.LastIndex(host, ":"); i >= 0 {
		hostOnly = host[:i]
	}

	m := NewMockDriver()
	w, dir := testWriterBases(t, "r6spa", []string{srv.URL + "/"})
	c := NewCrawler(m, testScope(hostOnly), w, CrawlOptions{
		Bases:    []string{srv.URL + "/"},
		Depth:    2,
		Approved: true,
	})
	// What a real browser would emit for this fixture.
	m.SetLinks([]string{"/spa-route"})
	m.SetScripts([]string{srv.URL + "/app.js"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "1", Method: "GET", URL: srv.URL + "/", ResourceType: "document", IsNavigation: true})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "2", Method: "GET", URL: srv.URL + "/app.js", ResourceType: "script"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "3", Method: "GET", URL: srv.URL + "/api/items", ResourceType: "xhr"})
	m.EmitNetwork(NetworkEvent{CDPRequestID: "4", Method: "GET", URL: srv.URL + "/spa-route", ResourceType: "document", IsNavigation: true})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The JS-only route appears.
	if res.Routes < 2 {
		t.Fatalf("routes = %d, want >= 2 (base + JS-only /spa-route)", res.Routes)
	}
	// The static-crawl-missed XHR endpoint is found.
	if res.XHREndpoints < 1 {
		t.Fatalf("xhr endpoints = %d, want >= 1 (/api/items, only referenced in JS)", res.XHREndpoints)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if !strings.Contains(string(data), "/api/items") {
		t.Fatal("requests.jsonl missing /api/items — the static-crawl-missed endpoint was not captured")
	}
	if !strings.Contains(string(data), "/spa-route") {
		t.Fatal("requests.jsonl missing /spa-route — the JS-only route was not captured")
	}
	// The bundle was really fetched over HTTP and mined: the
	// route-table entries from app.js are candidates.
	jsData, _ := os.ReadFile(filepath.Join(dir, "js-endpoints.jsonl"))
	if !strings.Contains(string(jsData), "/spa-route") || !strings.Contains(string(jsData), "/admin") {
		t.Fatalf("js-endpoints.jsonl missing the bundle route-table entries:\n%s", jsData)
	}
	if !strings.Contains(string(jsData), `"confidence":"candidate"`) {
		t.Fatal("JS candidates must carry confidence candidate")
	}
	if res.JSCandidates < 2 {
		t.Fatalf("js candidates = %d, want >= 2", res.JSCandidates)
	}
}
