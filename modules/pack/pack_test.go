package pack

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T, srv *httptest.Server) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRunLiveProbes(t *testing.T) {
	// RunLive writes h16-trace.json, crypto-inventory.json and
	// sbom.json to "." — run it in a temp dir, never the package
	// dir (plan/47: every `go test` used to leave those three
	// stale files in modules/pack/).
	dir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Next.js")
		w.Header().Set("Set-Cookie", "session=abc; Path=/") // missing Secure/HttpOnly/SameSite
		w.Header().Set("Cache-Control", "public")
		_, _ = w.Write([]byte(`<html data-nextjs>__NEXT_DATA__</html>`))
	})
	mux.HandleFunc("/api/v1/deals", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"v":1}`))
	})
	mux.HandleFunc("/api/v2/deals", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"v":2,"extra":true}`))
	})
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`self.addEventListener('fetch',()=>{})`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`x.innerHTML = userInput; postMessage(data, "*");`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/api/v1/deals", URL: srv.URL + "/api/v1/deals"},
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		},
	}
	c := testClient(t, srv)
	cands, _ := RunLive(c, inv, srv.URL)
	mods := map[string]bool{}
	for _, cd := range cands {
		mods[cd.Module] = true
	}
	for _, want := range []string{"h04_nexthunt", "h09_session", "h10_versiondiff", "h13_cache", "h16_clientside", "h25_pwa"} {
		if !mods[want] {
			t.Fatalf("want candidate from %s, got modules %v", want, mods)
		}
	}
}

func TestSinkScan(t *testing.T) {
	if got := SinkScan(`a.innerHTML=b; eval(x);`); len(got) != 2 {
		t.Fatalf("want 2 sinks, got %v", got)
	}
	if got := SinkScan(`const x = 1;`); len(got) != 0 {
		t.Fatalf("want 0 sinks, got %v", got)
	}
}

// TestTaintTraceFrameworkInternal (plan/20 EV-H16-004/005): React/Next
// internals must never be candidates — constant strings, the scheduler
// MessageChannel, and the Next <Script> loader.
func TestTaintTraceFrameworkInternal(t *testing.T) {
	body := `(a=o.createElement("div")).innerHTML="<script></script>";` +
		`L.postMessage(null);` +
		`h.innerHTML=s.__html||""; self.__next_s=self.__next_s||[]; JSON.stringify(s);` +
		`e.innerHTML=n; dangerouslySetInnerHTML:{__html:r.__html};` +
		`F.postMessage(o,"*"); o="axios@"+Math.random();`
	got := TaintCandidates(TaintTrace(body, "test://framework.js"))
	if len(got) != 0 {
		t.Fatalf("want 0 candidates for framework internals, got %+v", got)
	}
}

// TestTaintTraceUserInput (plan/20 spec (b)): a URL source flowing into
// innerHTML is a candidate with the source named.
func TestTaintTraceUserInput(t *testing.T) {
	body := `const q=new URLSearchParams(location.search).get("x"); el.innerHTML=q;`
	got := TaintCandidates(TaintTrace(body, "test://app.js"))
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %+v", got)
	}
	if got[0].Source != "location.search" && got[0].Source != "URLSearchParams" {
		t.Fatalf("want source location.search/URLSearchParams, got %q", got[0].Source)
	}
	if got[0].Sink != "innerHTML" {
		t.Fatalf("want sink innerHTML, got %q", got[0].Sink)
	}
}

// TestTaintTraceConstant: static markup is no-taint, never a candidate.
func TestTaintTraceConstant(t *testing.T) {
	body := `e.innerHTML=" &times;"; x.innerHTML="<svg><path/></svg>"; window.postMessage({type:"LOGOUT"},"*");`
	if got := TaintCandidates(TaintTrace(body, "test://const.js")); len(got) != 0 {
		t.Fatalf("want 0 candidates for constant sinks, got %+v", got)
	}
}

// TestTaintTraceUnprovenVariable (plan/20 spec (a)): a bare variable
// reaching a sink is a Low candidate — source unproven, needs a live
// DOM trace. This preserves the old RunLive fixture behaviour.
func TestTaintTraceUnprovenVariable(t *testing.T) {
	body := `x.innerHTML = userInput; postMessage(data, "*");`
	got := TaintCandidates(TaintTrace(body, "test://app.js"))
	if len(got) != 2 {
		t.Fatalf("want 2 candidates for unproven variables, got %+v", got)
	}
	for _, c := range got {
		if c.Source != "unproven variable" {
			t.Fatalf("want source 'unproven variable', got %q", c.Source)
		}
	}
}

// TestTaintTraceDangerouslySetInnerHTML: app code passing a variable
// __html is a candidate; the Next Script JSON.stringify pattern is not.
func TestTaintTraceDangerouslySetInnerHTML(t *testing.T) {
	app := `h({dangerouslySetInnerHTML:{__html:userBio}})`
	if got := TaintCandidates(TaintTrace(app, "test://app.js")); len(got) != 1 {
		t.Fatalf("want 1 candidate for variable __html, got %+v", got)
	}
	script := `self.__next_s=self.__next_s||[]; JSON.stringify(s); h({dangerouslySetInnerHTML:{__html:s.__html}})`
	if got := TaintCandidates(TaintTrace(script, "test://next.js")); len(got) != 0 {
		t.Fatalf("want 0 candidates for Next Script loader, got %+v", got)
	}
}

// TestFetchJSChunksFullBody (plan/22): the core client truncates normal
// responses at 64 KiB, but FetchJSChunks must see the whole bundle —
// a sink past the 64 KiB cut must still be traced.
func TestFetchJSChunksFullBody(t *testing.T) {
	padding := strings.Repeat("// filler\n", 7000) // ~77 KiB of padding
	body := padding + `el.innerHTML = location.search;`
	mux := http.NewServeMux()
	mux.HandleFunc("/big.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/big.js", URL: srv.URL + "/big.js"},
	}}
	c := testClient(t, srv)
	chunks := FetchJSChunks(c, inv, 5)
	if len(chunks) != 1 {
		t.Fatalf("want 1 chunk, got %d", len(chunks))
	}
	if chunks[0].Size <= 64*1024 {
		t.Fatalf("want full body (>64 KiB), got size %d", chunks[0].Size)
	}
	got := TaintCandidates(TaintTrace(chunks[0].Body, chunks[0].URL))
	if len(got) != 1 || got[0].Source != "location.search" {
		t.Fatalf("want 1 candidate from location.search past the cut, got %+v", got)
	}
}

func TestIsDanglingCNAME(t *testing.T) {
	if !IsDanglingCNAME("foo.github.io") || !IsDanglingCNAME("x.s3.amazonaws.com.") {
		t.Fatal("want dangling for known provider suffixes")
	}
	if IsDanglingCNAME("kuashal.tech") || IsDanglingCNAME("cdn.example.com") {
		t.Fatal("want not-dangling for own/unrelated domains")
	}
}

func TestRunInventoryDetectors(t *testing.T) {
	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/api/share", URL: "http://127.0.0.1/api/share", Params: []string{"url", "email"}, Protocol: "rest"},
			{Method: "GET", Path: "/ws/live", URL: "http://127.0.0.1/ws/live", Protocol: "websocket"},
			{Method: "GET", Path: "/app.wasm", URL: "http://127.0.0.1/app.wasm", Protocol: "rest"},
		},
	}
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	cands, _ := RunInventory(nil, inv, s)
	mods := map[string]bool{}
	for _, cd := range cands {
		mods[cd.Module] = true
	}
	for _, want := range []string{"h07_ssrf", "h21_privacy", "h11_websocket", "h27_wasm", "h56_liveuser"} {
		if !mods[want] {
			t.Fatalf("want candidate from %s, got %v", want, mods)
		}
	}
	_ = strings.Contains
}

func TestH43ReferenceOnlyIsInfoNotMedium(t *testing.T) {
	// plan/29 §2: EV-H43-003 (Azure backend, js-api/js-ws refs) and
	// EV-H43-004 (Cloudflare beacon, deep-page ref) were Medium
	// "contamination" candidates although SHIKARI never sent either
	// host a request. Reference-only hosts are Info notes now; only
	// a host an external fetch actually touched (katana) stays Medium.
	inv := discovery.Inventory{
		Target: "kuashal.tech",
		Endpoints: []discovery.Endpoint{
			{Method: "POST", Path: "/api/v1/auth/login", URL: "https://api-escrower-backend-2026.azurewebsites.net/api/v1/auth/login", Subdomain: "api-escrower-backend-2026.azurewebsites.net", Source: "js-api", Protocol: "rest"},
			{Method: "GET", Path: "/api/v1/ws/{id}", URL: "wss://api-escrower-backend-2026.azurewebsites.net/api/v1/ws/{id}?token=", Subdomain: "api-escrower-backend-2026.azurewebsites.net", Source: "js-ws", Protocol: "websocket"},
			{Method: "GET", Path: "/beacon.min.js", URL: "https://static.cloudflareinsights.com/beacon.min.js", Subdomain: "static.cloudflareinsights.com", Source: "deep-page", Protocol: "rest"},
			{Method: "GET", Path: "/leaked", URL: "https://evil.example.com/leaked", Subdomain: "evil.example.com", Source: "katana", Protocol: "rest"},
			{Method: "GET", Path: "/", URL: "https://kuashal.tech/", Subdomain: "kuashal.tech", Source: "crawl-homepage", Protocol: "rest"},
		},
	}
	s := &core.Scope{Target: "kuashal.tech", InScope: []string{"kuashal.tech"}}
	cands, _ := RunInventory(nil, inv, s)
	byHost := map[string]core.Candidate{}
	for _, cd := range cands {
		if cd.Module == "h43_egress" {
			byHost[cd.URL] = cd
		}
	}
	azure := byHost["https://api-escrower-backend-2026.azurewebsites.net"]
	if azure.Severity != "Info" || !strings.Contains(azure.Title, "never probed") {
		t.Fatalf("want Azure host as Info/never-probed, got %+v", azure)
	}
	beacon := byHost["https://static.cloudflareinsights.com"]
	if beacon.Severity != "Info" {
		t.Fatalf("want Cloudflare beacon as Info, got %+v", beacon)
	}
	evil := byHost["https://evil.example.com"]
	if evil.Severity != "Medium" || !strings.Contains(evil.Title, "contamination") {
		t.Fatalf("want katana-fetched host as Medium contamination, got %+v", evil)
	}
	if _, ok := byHost["https://kuashal.tech"]; ok {
		t.Fatal("in-scope host must not produce an h43 candidate")
	}
}

func readSBOMComponents(t *testing.T, dir string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "sbom.json"))
	if err != nil {
		t.Fatalf("read sbom.json: %v", err)
	}
	var doc struct {
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse sbom.json: %v", err)
	}
	return doc.Components
}

// TestWriteSBOMMergesSeeded (plan/46 §8): a pre-existing sbom.json
// — the twin-seeded lodash 4.17.20 + @internal/shared that BC07/BC14
// read — must survive WriteSBOM, with the live chunk components
// appended, not clobbered. A second write must not duplicate.
func TestWriteSBOMMergesSeeded(t *testing.T) {
	dir := t.TempDir()
	seeded := `{"components":[{"name":"lodash","version":"4.17.20"},{"name":"@internal/shared","version":"1.0.0"}]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte(seeded), 0o644); err != nil {
		t.Fatalf("seed sbom.json: %v", err)
	}
	chunks := []JSChunk{{URL: "http://127.0.0.1:12777/static/app.js", SHA256: "aa"}}
	WriteSBOM(dir, chunks)
	WriteSBOM(dir, chunks) // idempotent: no duplicates
	got := readSBOMComponents(t, dir)
	if len(got) != 3 {
		t.Fatalf("want 3 merged components, got %d: %v", len(got), got)
	}
	byName := map[string]string{}
	for _, c := range got {
		byName[c["name"].(string)] = c["version"].(string)
	}
	if byName["lodash"] != "4.17.20" {
		t.Fatalf("seeded lodash lost or changed: %v", byName)
	}
	if byName["@internal/shared"] != "1.0.0" {
		t.Fatalf("seeded @internal/shared lost or changed: %v", byName)
	}
	if byName["http://127.0.0.1:12777/static/app.js"] != "unknown" {
		t.Fatalf("live chunk component missing: %v", byName)
	}
}

// TestWriteSBOMFreshWhenAbsent: no pre-existing sbom.json — the old
// live-only behaviour is unchanged.
func TestWriteSBOMFreshWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	WriteSBOM(dir, []JSChunk{{URL: "http://example.com/a.js", SHA256: "bb"}})
	got := readSBOMComponents(t, dir)
	if len(got) != 1 || got[0]["name"] != "http://example.com/a.js" {
		t.Fatalf("want 1 live component, got %v", got)
	}
}

// TestWriteSBOMMalformedExisting: an unreadable/malformed sbom.json
// falls back to the live-only SBOM instead of failing the hunt.
func TestWriteSBOMMalformedExisting(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatalf("seed malformed sbom.json: %v", err)
	}
	WriteSBOM(dir, []JSChunk{{URL: "http://example.com/a.js", SHA256: "bb"}})
	got := readSBOMComponents(t, dir)
	if len(got) != 1 || got[0]["name"] != "http://example.com/a.js" {
		t.Fatalf("want live-only fallback, got %v", got)
	}
}

func TestRunLiveH13Dedup(t *testing.T) {
	// H13 must fire once per host, not once per endpoint: on
	// hpanel 11 static assets each returned Cache-Control:
	// public + Set-Cookie and produced 11 identical Low
	// findings for one condition (session
	// 20261126-223230-hpanel.hostinger.com).
	dir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	mux := http.NewServeMux()
	for _, p := range []string{"/a.png", "/b.svg", "/c.txt"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public")
			w.Header().Set("Set-Cookie", "x=1; Path=/")
			_, _ = w.Write([]byte(`ok`))
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/a.png", URL: srv.URL + "/a.png"},
			{Method: "GET", Path: "/b.svg", URL: srv.URL + "/b.svg"},
			{Method: "GET", Path: "/c.txt", URL: srv.URL + "/c.txt"},
		},
	}
	c := testClient(t, srv)
	cands, _ := RunLive(c, inv, srv.URL)
	n := 0
	for _, cd := range cands {
		if cd.Module == "h13_cache" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly 1 h13_cache candidate (one per host), got %d", n)
	}
}

// h13FixtureServer simulates the five cache behaviours
// ReconfirmH13 must distinguish. Modes:
//
//	"cached"   — plain GETs share the first-minted cookie (a stored
//	             response served to every role); busted GETs mint fresh.
//	"fresh"    — every GET mints a fresh cookie (nothing is cached).
//	"static"   — every GET returns the same cookie value (the server
//	             is deterministic; the value is not per-role data).
//	"private"  — Cache-Control: private (the condition is gone).
//	"bodyleak" — plain GETs share the first token in the BODY; the
//	             Set-Cookie is only issued on the first plain GET and
//	             on busted GETs (fresh each time) — a cache serving a
//	             stored body while the cookie is only set on a miss.
func h13FixtureServer(t *testing.T, mode string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var stored string
	var n int32
	mint := func() string {
		return fmt.Sprintf("sess-%08d", atomic.AddInt32(&n, 1))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		busted := r.URL.Query().Get("shikari-cb") != ""
		w.Header().Set("Cache-Control", "public")
		mu.Lock()
		defer mu.Unlock()
		switch mode {
		case "fresh":
			w.Header().Set("Set-Cookie", "sess="+mint()+"; Path=/")
			_, _ = w.Write([]byte(`ok`))
		case "static":
			w.Header().Set("Set-Cookie", "sess=static-1; Path=/")
			_, _ = w.Write([]byte(`ok`))
		case "private":
			w.Header().Set("Cache-Control", "private")
			w.Header().Set("Set-Cookie", "sess="+mint()+"; Path=/")
			_, _ = w.Write([]byte(`ok`))
		case "bodyleak":
			if busted {
				v := mint()
				w.Header().Set("Set-Cookie", "sess="+v+"; Path=/")
				_, _ = w.Write([]byte(`<html>token ` + v + `</html>`))
				return
			}
			if stored == "" {
				stored = mint()
				w.Header().Set("Set-Cookie", "sess="+stored+"; Path=/")
			}
			_, _ = w.Write([]byte(`<html>token ` + stored + `</html>`))
		default: // "cached"
			if busted {
				w.Header().Set("Set-Cookie", "sess="+mint()+"; Path=/")
				_, _ = w.Write([]byte(`ok`))
				return
			}
			if stored == "" {
				stored = mint()
			}
			w.Header().Set("Set-Cookie", "sess="+stored+"; Path=/")
			_, _ = w.Write([]byte(`ok`))
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func h13ReconfirmCandidate(url string) core.Candidate {
	return core.Candidate{ID: "EV-H13-001", Module: "h13_cache",
		Title: "Cacheable response sets a cookie (cache deception surface, candidate)",
		URL:   url, Severity: "Low", Confidence: "Low",
		OWASP: "OWASP:2025 A05", CWE: "CWE-524",
		Proof: "Response has Cache-Control: public AND Set-Cookie."}
}

func h13Scope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
}

// TestReconfirmH13SecondRoleConfirms: the cached fixture serves the
// same session cookie to both anonymous roles, and a cache-busted
// fetch mints a fresh value — the shared value came from the cache.
// This is the only shape that confirms.
func TestReconfirmH13SecondRoleConfirms(t *testing.T) {
	srv := h13FixtureServer(t, "cached")
	c := testClient(t, srv)
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate(srv.URL+"/page"))
	if !ok {
		t.Fatalf("want confirm for the cached fixture, got reject: %s", reason)
	}
	if !strings.Contains(reason, "cross-role") {
		t.Fatalf("want cross-role wording in the confirmation, got %q", reason)
	}
	if strings.Contains(reason, "sess-00000001") {
		t.Fatalf("reason must never carry a raw cookie value: %q", reason)
	}
}

// TestReconfirmH13SecondRoleRejectsFreshCookie: the server mints a
// fresh cookie per request — nothing is cached, so the second role
// gets a different value and the candidate is rejected.
func TestReconfirmH13SecondRoleRejectsFreshCookie(t *testing.T) {
	srv := h13FixtureServer(t, "fresh")
	c := testClient(t, srv)
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate(srv.URL+"/page"))
	if ok {
		t.Fatalf("want reject for the fresh-per-request fixture, got confirm: %s", reason)
	}
	if !strings.Contains(reason, "fresh/no session cookie") {
		t.Fatalf("want fresh-cookie reason, got %q", reason)
	}
}

// TestReconfirmH13RejectsDeterministicCookie: the server returns the
// same cookie value to every role AND to the cache-busted fetch —
// the value is static server output, not per-role session data.
func TestReconfirmH13RejectsDeterministicCookie(t *testing.T) {
	srv := h13FixtureServer(t, "static")
	c := testClient(t, srv)
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate(srv.URL+"/page"))
	if ok {
		t.Fatalf("want reject for the deterministic fixture, got confirm: %s", reason)
	}
	if !strings.Contains(reason, "static value") {
		t.Fatalf("want static-value reason, got %q", reason)
	}
}

// TestReconfirmH13RejectsNotCacheable: Cache-Control: private on
// re-probe — the cache-deception condition is gone.
func TestReconfirmH13RejectsNotCacheable(t *testing.T) {
	srv := h13FixtureServer(t, "private")
	c := testClient(t, srv)
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate(srv.URL+"/page"))
	if ok {
		t.Fatalf("want reject for the private fixture, got confirm: %s", reason)
	}
	if !strings.Contains(reason, "no longer cacheable") {
		t.Fatalf("want not-cacheable reason, got %q", reason)
	}
}

// TestReconfirmH13BodyLeakConfirms: the second role gets no
// Set-Cookie, but the cached body still carries the first role's
// session value — and the cache-busted fetch mints a fresh one.
// The body path confirms the same way as the header path.
func TestReconfirmH13BodyLeakConfirms(t *testing.T) {
	srv := h13FixtureServer(t, "bodyleak")
	c := testClient(t, srv)
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate(srv.URL+"/page"))
	if !ok {
		t.Fatalf("want confirm for the body-leak fixture, got reject: %s", reason)
	}
	if !strings.Contains(reason, "response body") {
		t.Fatalf("want body-path wording in the confirmation, got %q", reason)
	}
}

// TestReconfirmH13Role1FetchFails: an unreachable candidate URL
// rejects with the role-1 reason instead of hanging or confirming.
func TestReconfirmH13Role1FetchFails(t *testing.T) {
	c := core.NewClient(h13Scope())
	ok, reason := ReconfirmH13(c, h13ReconfirmCandidate("http://127.0.0.1:1/page"))
	if ok {
		t.Fatalf("want reject for the unreachable URL, got confirm: %s", reason)
	}
	if !strings.Contains(reason, "role-1 re-probe failed") {
		t.Fatalf("want role-1 failure reason, got %q", reason)
	}
}

// TestMaskCookieValue: the BC25 lesson (2026-11-27) — a 1-char
// cookie value panicked maskToken with "slice bounds out of range
// [:2] with length 1". The masker must never slice past the length.
func TestMaskCookieValue(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1", "1..."},
		{"ab", "ab..."},
		{"abcdefgh", "ab..."},
		{"abcdefghi", "abcd...fghi"},
	}
	for _, tc := range cases {
		if got := maskCookieValue(tc.in); got != tc.want {
			t.Errorf("maskCookieValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
