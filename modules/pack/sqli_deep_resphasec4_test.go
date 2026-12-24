// Resilience Phase C C4a tests (DESIGN.md §6 C4): the login-bypass
// goes through the shared wafProbe loop (§4.2), the method variant
// is never offered on login points, and the session-establishment
// GET (§4.3) verifies the session before a candidate is emitted.
package pack

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/waf"
	"shikari/discovery"
)

const loginFormHTML = `<html><body><form action="/login" method="post"><input name="username"><input name="password" type="password"><input type="submit" value="Login"></form></body></html>`

// loginShellHTML is a marker-free JS-rendered login shell (a React/Vue
// mount point): it carries NO "login" / "sign in" / "password" marker
// in its first 4 KiB, so only the final-URL check (§4.3 conjunct (c))
// can tell it is still the login page — the body-marker check alone
// would misread it as authenticated.
const loginShellHTML = `<html><body><div id="app"></div><script src="/app.js"></script></body></html>`

// loginWAFServer is a fake login endpoint behind a fake WAF.
// wafMode "double-decode": the WAF blocks a bare quote, but the app
// decodes once more — so a double-encoded quote passes the WAF and
// still bypasses the login (302 + session cookie).
// wafMode "full-block": the WAF fully normalises encodings
// (decodes 3x) — no variant gets through, every payload 403s.
// dashboardMode "ok": /dashboard serves a dashboard page when the
// session cookie is present (else redirects to /login).
// dashboardMode "login-again": /dashboard always serves the login
// form again (a fake away — the POST redirected, but no session was
// ever created). dashboardMode "forbidden": /dashboard always 403s
// (the verification read is blocked).
// dashboardMode "redirect-js-login" (C4 fixround): /dashboard always
// 302-redirects to /js-login, which serves the marker-free JS shell
// (loginShellHTML) — the session GET ends on a login page whose body
// has NO markers, so only the final-URL check can reject it.
func loginWAFServer(t *testing.T, wafMode, dashboardMode string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		blocked, doubleEncoded := false, false
		for _, vals := range r.Form {
			for _, v := range vals {
				if strings.Contains(v, "'") {
					blocked = true
				}
				if dec, err := url.QueryUnescape(v); err == nil && strings.Contains(dec, "'") {
					doubleEncoded = true
				}
			}
		}
		if blocked {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Access Denied")
			return
		}
		if wafMode == "full-block" {
			for _, vals := range r.Form {
				for _, v := range vals {
					dec := v
					for i := 0; i < 3; i++ {
						if u, err := url.QueryUnescape(dec); err == nil {
							dec = u
						} else {
							break
						}
					}
					if strings.Contains(dec, "'") {
						w.WriteHeader(http.StatusForbidden)
						fmt.Fprint(w, "Access Denied")
						return
					}
				}
			}
		} else if doubleEncoded {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		fmt.Fprint(w, loginFormHTML)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		switch dashboardMode {
		case "login-again":
			fmt.Fprint(w, loginFormHTML)
			return
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Forbidden")
			return
		case "redirect-js-login":
			http.Redirect(w, r, "/js-login", http.StatusFound)
			return
		}
		if c, err := r.Cookie("session"); err == nil && c.Value == "abc123" {
			fmt.Fprint(w, `<html><body><h1>Welcome to your dashboard</h1><p>Account overview</p></body></html>`)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("/js-login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, loginShellHTML)
	})
	return httptest.NewServer(mux)
}

func loginInventory(srv *httptest.Server) discovery.Inventory {
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/login", URL: srv.URL + "/login",
			Forms: []discovery.Form{{Action: "/login", Method: "POST", Inputs: []string{"username", "password"}}}},
	}}
}

func loginScope() *core.Scope {
	// POST must be allowed: the login-bypass sends POST forms
	// (an empty AllowedMethods list allows GET/HEAD only, so
	// every form send would be refused by the scope guard).
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST"}}
}

func findLoginBypassCandidate(cands []core.Candidate) core.Candidate {
	for _, cd := range cands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.Proof, "scenario=login-bypass") {
			return cd
		}
	}
	return core.Candidate{}
}

// TestLoginBypassWAF (the headline test): the fake WAF 403s the
// plain login payload and lets the double-encoded one through
// (302 + session cookie); the session GET then returns 200 with
// no login form. The runner must emit a candidate with
// encoding=double-encode + session=confirmed, and the reconfirm
// must reproduce it (replayed encoding + session GET).
func TestLoginBypassWAF(t *testing.T) {
	srv := loginWAFServer(t, "double-decode", "ok")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	cands, stats, _ := RunSQLIDeep(c, loginInventory(srv), scope, true, "")
	cd := findLoginBypassCandidate(cands)
	if cd.Module == "" {
		t.Fatalf("want an inj_sqli login-bypass candidate (plain 403, double-encode 302, session GET 200), got %+v (stats %+v)", cands, stats)
	}
	if !strings.Contains(cd.Proof, "encoding=double-encode") {
		t.Errorf("want encoding=double-encode in the proof, got %q", cd.Proof)
	}
	if !strings.Contains(cd.Proof, "session=confirmed") {
		t.Errorf("want session=confirmed in the proof, got %q", cd.Proof)
	}
	if cd.Severity != "High" {
		t.Errorf("severity = %q, want High (the session GET must not change it)", cd.Severity)
	}
	if !strings.Contains(cd.Proof, "session GET") || !strings.Contains(cd.Proof, "not login page") {
		t.Errorf("want the session-GET confirmation in the proof detail, got %q", cd.Proof)
	}
	if stats.BypassHits < 1 {
		t.Errorf("BypassHits = %d, want >= 1", stats.BypassHits)
	}
	if ok, reason := ReconfirmSQLIDeep(c, cd); !ok {
		t.Fatalf("want the login-bypass candidate to re-confirm (replayed encoding + session GET), got %s: %+v", reason, cd)
	}
}

// TestLoginBypassNoMethodVariant: the fake WAF blocks every
// delivery (full normalisation), so all login variants are tried
// and none works — no candidate. The audit trail is the
// variant-set proof: the variants the Session offered on the
// "login:" points must be exactly 2 encoding + 1 header = 3,
// with no method variant ever.
func TestLoginBypassNoMethodVariant(t *testing.T) {
	srv := loginWAFServer(t, "full-block", "ok")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	dir := t.TempDir()
	cands, _, _ := RunSQLIDeepOpts(c, loginInventory(srv), scope, true, "", core.RunOptions{WAFAuditDir: dir})
	for _, cd := range cands {
		if strings.Contains(cd.Proof, "scenario=login-bypass") {
			t.Fatalf("want NO login-bypass candidate (every variant 403s), got %+v", cd)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json not written: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	seen := map[string]bool{}
	for _, rec := range recs {
		pk, _ := rec["point_key"].(string)
		if !strings.HasPrefix(pk, "login:") {
			continue
		}
		vs, _ := rec["variants"].([]any)
		for _, v := range vs {
			if s, ok := v.(string); ok {
				seen[s] = true
			}
		}
	}
	want := map[string]bool{"double-encode": true, "comment-spaces": true, "browser-ua": true}
	if len(seen) != len(want) {
		t.Fatalf("login-point variants = %v, want exactly %v (2 encoding + 1 header)", seen, want)
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("login-point variants = %v, missing %q", seen, id)
		}
	}
	if seen["get-method"] || seen["post-method"] {
		t.Errorf("login-point variants = %v, want NO method variant ever", seen)
	}
}

// TestLoginBypassSessionNotAuth: the POST signals away (302 +
// cookie), but the session GET shows the login form again — the
// candidate must be REJECTED (no candidate, only a skip note).
func TestLoginBypassSessionNotAuth(t *testing.T) {
	srv := loginWAFServer(t, "double-decode", "login-again")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	cands, _, skips := RunSQLIDeep(c, loginInventory(srv), scope, true, "")
	for _, cd := range cands {
		if strings.Contains(cd.Proof, "scenario=login-bypass") {
			t.Fatalf("want NO login-bypass candidate (session GET shows the login form again), got %+v", cd)
		}
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, "not authenticated") {
			found = true
		}
	}
	if !found {
		t.Errorf("want the not-authenticated skip note, got %v", skips)
	}
}

// TestLoginBypassSessionInconclusive: the POST signals away, but
// the session GET is 403 (blocked verification read — the retry
// 403s again). The candidate is still emitted with
// session=inconclusive and UNCHANGED severity (the POST signal
// is the evidence; the session is UNCONFIRMED).
func TestLoginBypassSessionInconclusive(t *testing.T) {
	srv := loginWAFServer(t, "double-decode", "forbidden")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	cands, _, _ := RunSQLIDeep(c, loginInventory(srv), scope, true, "")
	cd := findLoginBypassCandidate(cands)
	if cd.Module == "" {
		t.Fatalf("want an inj_sqli login-bypass candidate with session=inconclusive (session GET 403), got %+v", cands)
	}
	if !strings.Contains(cd.Proof, "session=inconclusive") {
		t.Errorf("want session=inconclusive in the proof, got %q", cd.Proof)
	}
	if strings.Contains(cd.Proof, "session=confirmed") {
		t.Errorf("want NO session=confirmed in the proof, got %q", cd.Proof)
	}
	if cd.Severity != "High" {
		t.Errorf("severity = %q, want High (unchanged — the session GET must not change it)", cd.Severity)
	}
	if !strings.Contains(cd.Proof, "UNCONFIRMED") {
		t.Errorf("want the UNCONFIRMED session note in the proof detail, got %q", cd.Proof)
	}
}

// TestLoginBypassNegativeControlPlainSendsFail: the pre-C4 login
// step (plain sends only — the nil-session wafProbe is the same
// plain send, "no bypass") against the SAME fake WAF as the
// headline test must NOT signal: the plain payload 403s, no
// away, no new cookie. If the headline test passed on plain
// sends alone, the fixture (not the loop) would be doing the
// work. Restoring the wafProbe loop (the headline test) makes
// it pass.
func TestLoginBypassNegativeControlPlainSendsFail(t *testing.T) {
	srv := loginWAFServer(t, "double-decode", "ok")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	points, _ := CollectSQLIDeepPoints(loginInventory(srv), "")
	var pt sqliDeepPoint
	for _, p := range points {
		if p.kind == "post-form" && p.param == "username" {
			pt = p
			break
		}
	}
	if pt.param == "" {
		t.Fatal("no post-form username point in the login inventory")
	}
	baseB, _ := sqliDeepSendForm(c, scope, pt, BaselineMarker, true)
	if baseB == nil {
		t.Fatal("baseline form send failed")
	}
	res, variant := wafProbe(nil, "login:"+pt.action+":"+pt.param, "post-form", func(vv waf.Variant) (*core.Result, bool) {
		r, _ := sqliDeepLoginSend(c, scope, pt, "' OR '1'='1", vv, true)
		return r, true
	})
	if variant.ID != "" {
		t.Errorf("nil-session wafProbe returned variant %q, want zero (plain only)", variant.ID)
	}
	if res == nil {
		t.Fatal("plain login send failed")
	}
	if res.Status != 403 {
		t.Fatalf("plain login send status = %d, want 403 (the fake WAF must block the plain payload)", res.Status)
	}
	loc := res.Headers.Get("Location")
	baseLoc := baseB.Headers.Get("Location")
	away := (res.Status == 302 || res.Status == 303) && loc != "" && !strings.Contains(strings.ToLower(loc), "login") && loc != baseLoc
	newCookie := len(res.Headers.Values("Set-Cookie")) > len(baseB.Headers.Values("Set-Cookie"))
	if away || newCookie {
		t.Fatalf("plain sends must NOT signal away/newCookie on the fake WAF (away=%v newCookie=%v) — the negative control failed, so the headline test would pass without the loop", away, newCookie)
	}
}

// TestLoginBypassSessionFinalURLIsLoginPage (C4 fixround, DESIGN §4.3
// conjunct (c), path branch): the POST signals away (302 + cookie),
// but the session GET is redirected back to a JS-rendered login page
// (/js-login serves the marker-free shell — no "login" / "sign in" /
// "password" in the body). Status is 200 and the body has no markers,
// so conjuncts (a)+(b) alone would call this authenticated; the final
// URL's path contains "login", so the candidate must be REJECTED (no
// candidate, only the not-authenticated skip note).
func TestLoginBypassSessionFinalURLIsLoginPage(t *testing.T) {
	srv := loginWAFServer(t, "double-decode", "redirect-js-login")
	defer srv.Close()
	scope := loginScope()
	c := core.NewClient(scope)
	cands, _, skips := RunSQLIDeep(c, loginInventory(srv), scope, true, "")
	for _, cd := range cands {
		if strings.Contains(cd.Proof, "scenario=login-bypass") {
			t.Fatalf("want NO login-bypass candidate (session GET ends on the JS login page), got %+v", cd)
		}
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, "not authenticated") {
			found = true
		}
	}
	if !found {
		t.Errorf("want the not-authenticated skip note, got %v", skips)
	}
}

// TestLoginBypassFinalURLEqualsLoginPage (C4 fixround, DESIGN §4.3
// conjunct (c), equality branch): the session GET fetches the login
// page itself (pt.page) and gets a 200 with no markers (the
// marker-free JS shell). The final URL equals pt.page, so the
// verdict must be not-auth — even though status is 200 and the body
// has no login markers. Without the final-URL check this returns
// authenticated.
func TestLoginBypassFinalURLEqualsLoginPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, loginShellHTML)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewClient(loginScope())
	pt := sqliDeepPoint{target: srv.URL + "/login", page: srv.URL + "/login"}
	res := &core.Result{Status: 200, Headers: http.Header{}}
	verdict, _ := sqliDeepSessionCheck(c, pt, res, nil, "")
	if verdict != "not-auth" {
		t.Fatalf("session GET 200 + no markers + final URL == login page: verdict = %q, want not-auth", verdict)
	}
}

// TestLoginBypassFinalURLDashboardOK (C4 fixround — the (ii)
// counter-guard): the session GET lands on a real post-login page
// (/dashboard, 200, no markers, final URL neither the login page
// nor equal to pt.page). The verdict must stay authenticated —
// conjunct (c) must not over-reject a genuine dashboard.
func TestLoginBypassFinalURLDashboardOK(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, loginFormHTML)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Welcome to your dashboard</h1><p>Account overview</p></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewClient(loginScope())
	pt := sqliDeepPoint{target: srv.URL + "/login", page: srv.URL + "/login"}
	res := &core.Result{Status: 302, Headers: http.Header{"Location": []string{"/dashboard"}}}
	verdict, detail := sqliDeepSessionCheck(c, pt, res, nil, "")
	if verdict != "authenticated" {
		t.Fatalf("session GET 200 + no markers + final URL /dashboard: verdict = %q, want authenticated", verdict)
	}
	if !strings.Contains(detail, "not login page") {
		t.Errorf("want the session-GET confirmation in the detail, got %q", detail)
	}
}

// TestLoginBypassFinalURLEmptyFallsBack (C4 fixround — the empty
// FinalURL rule): a session GET whose Result carries no FinalURL
// (a Result built without a live request) falls back to the
// status + markers verdict only — an unknown final URL never
// rejects. The fake login POST's Location is resolved against
// pt.target, so the GET itself still records a real FinalURL;
// this test pins the predicate instead: an empty final URL is
// never the login page, even when pt.page is set.
func TestLoginBypassFinalURLEmptyFallsBack(t *testing.T) {
	if sqliFinalURLIsLoginPage("", "http://127.0.0.1/login") {
		t.Fatal("empty FinalURL must never count as the login page")
	}
	if !sqliFinalURLIsLoginPage("http://127.0.0.1/js-login", "http://127.0.0.1/login") {
		t.Error("final-URL path containing login must count as the login page")
	}
	if !sqliFinalURLIsLoginPage("HTTPS://127.0.0.1/Login/", "http://127.0.0.1/login") {
		t.Error("final URL equal to the login page after normalisation (case + trailing slash) must count as the login page")
	}
	if sqliFinalURLIsLoginPage("http://127.0.0.1/dashboard", "http://127.0.0.1/login") {
		t.Error("a dashboard final URL must not count as the login page")
	}
}

// TestClientResultFinalURLFollowsRedirects (C4 fixround — FinalURL
// threading): a GET that 302-redirects must report the post-redirect
// URL in Result.FinalURL, and a GET with no redirect must report
// the requested URL. The session check reads this field, so a
// wrong value here would silently re-open the false-confirmation
// gap it closes.
func TestClientResultFinalURLFollowsRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new", http.StatusFound)
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "final page")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewClient(loginScope())
	res, err := c.Get(srv.URL + "/old")
	if err != nil {
		t.Fatalf("GET /old failed: %v", err)
	}
	if res.Status != 200 {
		t.Fatalf("GET /old status = %d, want 200 (redirect followed)", res.Status)
	}
	if res.FinalURL != srv.URL+"/new" {
		t.Errorf("FinalURL = %q, want %q (the post-redirect URL)", res.FinalURL, srv.URL+"/new")
	}
	if res.URL != srv.URL+"/old" {
		t.Errorf("URL = %q, want %q (the requested URL is kept)", res.URL, srv.URL+"/old")
	}
	direct, err := c.Get(srv.URL + "/new")
	if err != nil {
		t.Fatalf("GET /new failed: %v", err)
	}
	if direct.FinalURL != srv.URL+"/new" {
		t.Errorf("no-redirect FinalURL = %q, want %q", direct.FinalURL, srv.URL+"/new")
	}
}
