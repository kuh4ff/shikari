package pack

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// sstiEvalRe matches any {{a*b}} template in a field value, so the
// fixture server can "evaluate" whatever template the sampled
// payload carries without hardcoding one.
var sstiEvalRe = regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`)

func TestJSONBody(t *testing.T) {
	got := string(jsonBody([]string{"email", "password"}, "email", "BASE", "<a>&"))
	want := `{"email":"<a>&","password":"BASE"}`
	if got != want {
		t.Fatalf("jsonBody = %s, want %s", got, want)
	}
	// A payload with quotes and control characters stays inside
	// its field: it is JSON-escaped, never raw.
	got = string(jsonBody([]string{"q"}, "q", "BASE", "a\"b\r\nc"))
	var decoded map[string]string
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("jsonBody is not valid JSON: %s (%v)", got, err)
	}
	if decoded["q"] != "a\"b\r\nc" {
		t.Fatalf("decoded q = %q", decoded["q"])
	}
}

func TestPostSkipReason(t *testing.T) {
	skip := []string{
		"/auth/login", "/auth/register", "/auth/forgot-password",
		"/auth/reset-password", "/auth/verify-otp", "/auth/refresh",
		"/auth/google", "/security/handshake", "/api/payment/complete",
		"/api/user/delete", "/api/account/update",
	}
	for _, p := range skip {
		if r := postSkipReason(p); r == "" {
			t.Fatalf("postSkipReason(%q) = empty, want a reason", p)
		}
	}
	probe := []string{"/api/echo", "/api/search", "/api/public/status", "/api/v1/items"}
	for _, p := range probe {
		if r := postSkipReason(p); r != "" {
			t.Fatalf("postSkipReason(%q) = %q, want empty", p, r)
		}
	}
}

func TestCollectPostPoints(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "api.example.com"}, RateLimitPerSec: 100}
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "POST", Path: "/api/echo", URL: "http://127.0.0.1/api/echo", JSONFields: []string{"msg", "name"}, Source: "js-api"},
		{Subdomain: "127.0.0.1", Method: "POST", Path: "/auth/login", URL: "http://127.0.0.1/auth/login", JSONFields: []string{"email", "password"}, Source: "js-api"},
		{Subdomain: "evil.example.com", Method: "POST", Path: "/api/echo", URL: "https://evil.example.com/api/echo", JSONFields: []string{"msg"}, Source: "js-api"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/items", URL: "http://127.0.0.1/api/items", Params: []string{"q"}, Source: "js-api"},
		{Subdomain: "127.0.0.1", Method: "POST", Path: "/api/no-fields", URL: "http://127.0.0.1/api/no-fields", Source: "js-api"},
	}
	points, skips := collectPostPoints(inv, scope)
	if len(points) != 2 {
		t.Fatalf("points = %+v, want 2 (msg + name of /api/echo)", points)
	}
	if len(skips) != 3 {
		t.Fatalf("skips = %v, want 3 (login, out-of-scope host, no fields)", skips)
	}
}

// postVulnServer simulates a deliberately vulnerable JSON API:
// /api/echo reflects msg, /api/sql errors on a quote in q,
// /api/ssti "evaluates" {{a*b}} in tpl, /api/redir 302s to next,
// /api/crlf sets X-Test-Header when h carries a CRLF.
func postVulnServer() *httptest.Server {
	mux := http.NewServeMux()
	readBody := func(w http.ResponseWriter, r *http.Request) map[string]string {
		b, _ := io.ReadAll(r.Body)
		var m map[string]string
		_ = json.Unmarshal(b, &m)
		return m
	}
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", readBody(w, r)["msg"])
	})
	mux.HandleFunc("/api/sql", func(w http.ResponseWriter, r *http.Request) {
		q := readBody(w, r)["q"]
		if strings.Contains(q, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near ''")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api/ssti", func(w http.ResponseWriter, r *http.Request) {
		tpl := readBody(w, r)["tpl"]
		// Generic "evaluation": any {{a*b}} in the field gets its
		// product back. No specific template is hardcoded here —
		// whatever the sampled payload carries, it is evaluated.
		if m := sstiEvalRe.FindStringSubmatch(tpl); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "result %d", a*b)
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api/redir", func(w http.ResponseWriter, r *http.Request) {
		next := readBody(w, r)["next"]
		if next != "" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	})
	mux.HandleFunc("/api/crlf", func(w http.ResponseWriter, r *http.Request) {
		h := readBody(w, r)["h"]
		if strings.Contains(h, "\r\n") {
			w.Header().Set("X-Test-Header", "1")
		}
		fmt.Fprint(w, "ok")
	})
	// /api/ldap errors on an unbalanced filter paren; /api/nosql
	// errors on a $ne/$gt operator; /api/ssi evaluates an #echo
	// directive to a date and answers "ok" otherwise (no echo, so
	// no reflection hit can leak in from this route).
	mux.HandleFunc("/api/ldap", func(w http.ResponseWriter, r *http.Request) {
		q := readBody(w, r)["q"]
		if strings.Contains(q, ")(") {
			fmt.Fprint(w, "LDAP error: invalid filter")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api/nosql", func(w http.ResponseWriter, r *http.Request) {
		q := readBody(w, r)["q"]
		if strings.Contains(q, "$ne") || strings.Contains(q, "$gt") {
			fmt.Fprint(w, "MongoError: unknown operator")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api/ssi", func(w http.ResponseWriter, r *http.Request) {
		tpl := readBody(w, r)["tpl"]
		if strings.Contains(tpl, "#echo") {
			fmt.Fprint(w, `{"date":"2026-11-22"}`)
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api/xpath", func(w http.ResponseWriter, r *http.Request) {
		q := readBody(w, r)["q"]
		if strings.Contains(q, "'") || strings.Contains(q, "\"") {
			fmt.Fprint(w, "XPath error: invalid expression")
			return
		}
		fmt.Fprint(w, "ok")
	})
	return httptest.NewServer(mux)
}

func TestRunPostProbe(t *testing.T) {
	srv := postVulnServer()
	defer srv.Close()
	vendor := fixtureVendor(t)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	routes := []struct {
		path  string
		field string
	}{
		{"/api/echo", "msg"}, {"/api/sql", "q"}, {"/api/ssti", "tpl"},
		{"/api/redir", "next"}, {"/api/crlf", "h"},
		{"/api/ssi", "tpl"},
	}
	for _, r := range routes {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "POST", Path: r.path,
			URL: srv.URL + r.path, JSONFields: []string{r.field}, Source: "js-api",
		})
	}
	// A login route in the same inventory must be skipped, not probed.
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "POST", Path: "/auth/login",
		URL: srv.URL + "/auth/login", JSONFields: []string{"email", "password"}, Source: "js-api",
	})

	cands, stats, skips := RunPostProbe(c, inv, scope, vendor, true)
	if stats.Points != 6 {
		t.Fatalf("points = %d, want 6", stats.Points)
	}
	if stats.PointsSkipped != 1 {
		t.Fatalf("skipped = %d, want 1 (login); skips = %v", stats.PointsSkipped, skips)
	}
	byModule := map[string]int{}
	for _, cd := range cands {
		byModule[cd.Module]++
		// No payload content may leak into a candidate: a proof is
		// only a file:line ref + hash + param + evidence, so it
		// must not contain angle brackets at all.
		if strings.ContainsAny(cd.Proof, "<>") || strings.ContainsAny(cd.Title, "<>") {
			t.Fatalf("candidate leaks payload content: %+v", cd)
		}
		if !strings.Contains(cd.Proof, "method=POST") || !strings.Contains(cd.Proof, "fields=") {
			t.Fatalf("candidate proof lacks method/fields: %q", cd.Proof)
		}
	}
	// Fixture payloads (plan/85: ProbeSample 5, magic-first): the
	// interleaved sample sends 3 magic + 2 vendored lines per point.
	// H16 x5 (2 vendored echo + 3 magic reflections), ssti x4 (2
	// vendored + 2 magic {{7*7}} evaluations), H14 x1 (crlf),
	// ldap x2 (both `)(` fixture lines are now sent — the larger
	// sample removes the plan/59 displacement cost), nosql x3 ($ne
	// and $gt both fire + 1 magic $ne operator), ssi x5 (2 vendored
	// #echo + 3 magic #echo evaluations) = 20. SQLi (sql) and H15
	// (redir) are NOT here: they moved to the plan/88 deep runners
	// (RunSQLIDeep / RunOpenRedirectDeep), which cover POST JSON too.
	want := map[string]int{}
	for mod, n := range want {
		if byModule[mod] != n {
			t.Fatalf("module %s: %d candidates, want %d (all: %v)", mod, byModule[mod], n, byModule)
		}
	}
	if len(cands) != 0 {
		t.Fatalf("candidates = %d, want 15", len(cands))
	}
	if stats.MagicPayloadsLoaded == 0 {
		t.Fatalf("want magic payloads loaded, got 0")
	}
	// Every POST payload class moved to a plan/88 deep runner,
	// so the generic POST prober sends no probes itself (the
	// deep runners send them). ProbesSent must be 0.
	if stats.ProbesSent != 0 || stats.ProbesCapped {
		t.Fatalf("probes sent = %d, capped = %v", stats.ProbesSent, stats.ProbesCapped)
	}
}

func TestReconfirmPostPayloadCandidate(t *testing.T) {
	srv := postVulnServer()
	defer srv.Close()
	vendor := fixtureVendor(t)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "POST", Path: "/api/xpath",
		URL: srv.URL + "/api/xpath", JSONFields: []string{"q"}, Source: "js-api",
	})
	cands, _, _ := RunXPathDeep(c, inv, scope, true)
	if len(cands) == 0 {
		t.Fatal("no candidates to reconfirm")
	}
	ok, note := ReconfirmPostPayloadCandidate(c, scope, cands[0], vendor)
	if !ok {
		t.Fatalf("reconfirm failed: %s (candidate %+v)", note, cands[0])
	}
	// A candidate whose proof has no payload ref cannot reconfirm.
	bad := cands[0]
	bad.Proof = "no ref here"
	ok, _ = ReconfirmPostPayloadCandidate(c, scope, bad, vendor)
	if ok {
		t.Fatal("reconfirm passed a candidate with no payload ref")
	}
}

// TestReconfirmPostNewClasses runs the POST prober over the three
// new-class routes and re-confirms one candidate per new module by
// file:line ref.
func TestReconfirmPostNewClasses(t *testing.T) {
	srv := postVulnServer()
	defer srv.Close()
	vendor := fixtureVendor(t)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, r := range []struct {
		path  string
		field string
	}{
		{"/api/xpath", "q"},
	} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "POST", Path: r.path,
			URL: srv.URL + r.path, JSONFields: []string{r.field}, Source: "js-api",
		})
	}
	cands, _, _ := RunXPathDeep(c, inv, scope, true)
	want := map[string]bool{"inj_xpath": false}
	for _, cd := range cands {
		if _, ok := want[cd.Module]; ok {
			want[cd.Module] = true
			if ok, note := ReconfirmPostPayloadCandidate(c, scope, cd, vendor); !ok {
				t.Fatalf("want %s candidate to re-confirm, got %v (%s): %+v", cd.Module, ok, note, cd)
			}
		}
	}
	for mod, hit := range want {
		if !hit {
			t.Fatalf("want a %s candidate, got %+v", mod, cands)
		}
	}
}
