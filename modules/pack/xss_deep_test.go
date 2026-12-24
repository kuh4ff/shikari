package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Plan/89 v2 XSS deep runner tests.

func TestCollectXSSDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/page?q=x",
				Params: []string{"q"},
			},
			{
				URL: "http://127.0.0.1:18080/comment",
				Forms: []discovery.Form{
					{Action: "/comment", Method: "POST", Inputs: []string{"text"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/note",
				JSONFields: []string{"body"},
			},
		},
	}
	// No session: 3 base points + 9 header points (3 per
	// input endpoint), cookie points skipped with a note.
	points, skips := CollectXSSDeepPoints(inv, "")
	if len(points) != 12 {
		t.Fatalf("expected 12 points, got %d: %+v", len(points), points)
	}
	kinds := map[string]int{}
	for _, p := range points {
		kinds[p.kind]++
	}
	if kinds["query"] != 1 || kinds["post-form"] != 1 || kinds["post-json"] != 1 || kinds["header"] != 9 || kinds["cookie"] != 0 {
		t.Errorf("kinds = %v, want query 1, post-form 1, post-json 1, header 9, cookie 0", kinds)
	}
	if len(skips) != 1 || !strings.Contains(skips[0], "no session cookie") {
		t.Errorf("want the no-session-cookie skip, got %v", skips)
	}
	// With a session cookie: one cookie point per cookie name,
	// per endpoint (2 cookies x 3 endpoints = 6).
	points2, skips2 := CollectXSSDeepPoints(inv, "lang=en; session=abc123")
	if len(points2) != 18 {
		t.Fatalf("expected 18 points with a session cookie, got %d", len(points2))
	}
	kinds2 := map[string]int{}
	for _, p := range points2 {
		kinds2[p.kind]++
	}
	if kinds2["cookie"] != 6 {
		t.Errorf("cookie points = %d, want 6", kinds2["cookie"])
	}
	if len(skips2) != 0 {
		t.Errorf("want no skips with a session cookie, got %v", skips2)
	}
}

func TestClassifyXSSContext(t *testing.T) {
	marker := "shikari7x7-0"
	cases := []struct {
		name string
		body string
		want string
		expl bool
		tag  string
	}{
		{
			"script", `<html><script>var x="` + marker + `";</script></html>`,
			"script", true, "",
		},
		{
			"event-handler", `<html><img src=x onerror="` + marker + `"></html>`,
			"event-handler", true, "",
		},
		{
			"attr-unquoted", `<html><a title=` + marker + `>x</a></html>`,
			"attr-unquoted", true, "",
		},
		{
			// v2: attr-quoted HAS a payload path (the quote
			// breakout, research gap #6) — v1 said not
			// exploitable without checking the quote.
			"attr-quoted", `<html><input value="` + marker + `"></html>`,
			"attr-quoted", true, "",
		},
		{
			// v2: href/src is its own context — a javascript:
			// scheme executes on click (GitLab #526325).
			"href", `<html><a href="` + marker + `">x</a></html>`,
			"href", true, "",
		},
		{
			"html-text", `<html><p>Hello ` + marker + `</p></html>`,
			"html-text", true, "",
		},
		{
			"comment", `<html><!-- ` + marker + ` --></html>`,
			"comment", false, "",
		},
		{
			// v2: a <style> block is CSS text, not HTML — a
			// tag payload needs a </style> breakout.
			"style", `<html><style>.a{content:"` + marker + `"}</style></html>`,
			"style", true, "",
		},
		{
			// v2: raw-text elements parse no tags until their
			// close tag — same breakout rule as <style>.
			"raw-text-title", `<html><title>` + marker + `</title></html>`,
			"raw-text", true, "title",
		},
		{
			"raw-text-textarea", `<html><textarea>` + marker + `</textarea></html>`,
			"raw-text", true, "textarea",
		},
	}
	for _, tc := range cases {
		off := strings.Index(tc.body, marker)
		if off < 0 {
			t.Fatalf("%s: marker not found in body", tc.name)
		}
		ctx := classifyXSSContext(tc.body, off, marker)
		if ctx.kind != tc.want {
			t.Errorf("%s: kind = %q, want %q", tc.name, ctx.kind, tc.want)
		}
		if ctx.exploitable != tc.expl {
			t.Errorf("%s: exploitable = %v, want %v", tc.name, ctx.exploitable, tc.expl)
		}
		if ctx.tag != tc.tag {
			t.Errorf("%s: tag = %q, want %q", tc.name, ctx.tag, tc.tag)
		}
	}
}

// Plan/89 v2: the payload step. /reflect echoes verbatim in
// HTML text, so the <svg/onload> payload lands in an executable
// (event-handler) context. The reconfirm must replay it.
func TestRunXSSDeepPayload(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/reflect", URL: srv.URL + "/reflect", Params: []string{"q"}},
	}}
	cands, _, skips := RunXSSDeep(c, inv, scope, true, "")
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, "no session cookie") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want the no-session-cookie skip, got %v", skips)
	}
	var payloadCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=reflected") {
			payloadCd = cd
		}
	}
	if payloadCd.Module == "" {
		t.Fatalf("want an h16_payload reflected candidate for /reflect, got %+v", cands)
	}
	if !strings.Contains(payloadCd.Proof, "context=html-text") {
		t.Errorf("want context=html-text in the proof, got %q", payloadCd.Proof)
	}
	if ok, reason := ReconfirmXSSDeep(c, payloadCd); !ok {
		t.Fatalf("want the /reflect reflected candidate to re-confirm, got %s: %+v", reason, payloadCd)
	}
}

// Plan/89 v2: the quote breakout. /xss-attr reflects q inside a
// double-quoted attribute value, so the " onmouseover= payload
// breaks out and lands in an event-handler context.
func TestRunXSSDeepAttrBreakout(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-attr", URL: srv.URL + "/xss-attr", Params: []string{"q"}},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	var breakoutCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=reflected") {
			breakoutCd = cd
		}
	}
	if breakoutCd.Module == "" {
		t.Fatalf("want an h16_payload reflected candidate for /xss-attr, got %+v", cands)
	}
	if !strings.Contains(breakoutCd.Proof, "context=attr-quoted") {
		t.Errorf("want context=attr-quoted in the proof, got %q", breakoutCd.Proof)
	}
	if ok, reason := ReconfirmXSSDeep(c, breakoutCd); !ok {
		t.Fatalf("want the /xss-attr candidate to re-confirm, got %s: %+v", reason, breakoutCd)
	}
}

// Plan/89 v2: the scheme payload. /xss-href reflects q inside an
// href attribute, so javascript:SHIKARI_XSS_7x9 survives as the
// attribute value (click-required).
func TestRunXSSDeepScheme(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-href", URL: srv.URL + "/xss-href", Params: []string{"q"}},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	var schemeCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=reflected") {
			schemeCd = cd
		}
	}
	if schemeCd.Module == "" {
		t.Fatalf("want an h16_payload reflected candidate for /xss-href, got %+v", cands)
	}
	if !strings.Contains(schemeCd.Proof, "context=href") {
		t.Errorf("want context=href in the proof, got %q", schemeCd.Proof)
	}
	if ok, reason := ReconfirmXSSDeep(c, schemeCd); !ok {
		t.Fatalf("want the /xss-href candidate to re-confirm, got %s: %+v", reason, schemeCd)
	}
}

// Plan/89 v2: the bypass ladder. /xss-filter strips < > and the
// word "script" from the raw input, then entity-decodes before
// reflecting — so the plain payload and the case-mix payload are
// stripped, and only the entities bypass lands (Imgur #484434).
func TestRunXSSDeepBypass(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-filter", URL: srv.URL + "/xss-filter", Params: []string{"q"}},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	var bypassCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=reflected") {
			bypassCd = cd
		}
	}
	if bypassCd.Module == "" {
		t.Fatalf("want an h16_payload reflected candidate for /xss-filter, got %+v", cands)
	}
	if !strings.Contains(bypassCd.Proof, "encoding=entities") {
		t.Errorf("want encoding=entities in the proof, got %q", bypassCd.Proof)
	}
	if ok, reason := ReconfirmXSSDeep(c, bypassCd); !ok {
		t.Fatalf("want the /xss-filter bypass candidate to re-confirm, got %s: %+v", reason, bypassCd)
	}
}

// Plan/89 v2: the stored two-step. /xss-stored keeps a POSTed
// message and returns it verbatim on GET — the immediate POST
// response does not reflect, so only the submit + re-fetch
// finds it.
func TestRunXSSDeepStored(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	// POST must be in the scope's allowed methods, or the
	// client's scope guard refuses every POST send (the pack
	// tests' default scope allows GET/HEAD only).
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "POST"}}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-stored", URL: srv.URL + "/xss-stored",
			Forms: []discovery.Form{{Action: "/xss-stored", Method: "POST", Inputs: []string{"message"}}}},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	var storedCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=stored") {
			storedCd = cd
		}
	}
	if storedCd.Module == "" {
		t.Fatalf("want an h16_payload stored candidate for /xss-stored, got %+v", cands)
	}
	if !strings.Contains(storedCd.Proof, "method=POST fields=message") {
		t.Errorf("want method=POST fields=message in the proof, got %q", storedCd.Proof)
	}
	if !strings.Contains(storedCd.Proof, "view=") {
		t.Errorf("want view= in the proof, got %q", storedCd.Proof)
	}
	if ok, reason := ReconfirmXSSDeep(c, storedCd); !ok {
		t.Fatalf("want the /xss-stored stored candidate to re-confirm, got %s: %+v", reason, storedCd)
	}
}

// Plan/89 v2: the DOM sink scan. /xss-dom.js feeds a URL source
// (location.search via URLSearchParams) into innerHTML — a
// TaintCandidate. /xss-dom-clean.js has a constant sink — no
// candidate. The DOM candidate's reconfirm re-fetches the chunk.
func TestRunXSSDeepDOM(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-dom", URL: srv.URL + "/xss-dom"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-dom.js", URL: srv.URL + "/xss-dom.js"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-dom-clean.js", URL: srv.URL + "/xss-dom-clean.js"},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	var domCd core.Candidate
	domN := 0
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=dom") {
			domCd = cd
			domN++
		}
	}
	if domN != 1 {
		t.Fatalf("want exactly 1 h16_payload DOM candidate, got %d: %+v", domN, cands)
	}
	if !strings.Contains(domCd.URL, "/xss-dom.js") || strings.Contains(domCd.URL, "clean") {
		t.Errorf("want the DOM candidate on /xss-dom.js, got URL %q", domCd.URL)
	}
	if !strings.Contains(domCd.Proof, "param=innerHTML") {
		t.Errorf("want param=innerHTML in the proof, got %q", domCd.Proof)
	}
	// Xss lane: static trace re-run is the same signal - the
	// DOM candidate reconfirms needs-review, never confirmed,
	// until a live DOM trace executes it.
	if ok, reason := ReconfirmXSSDeep(c, domCd); ok || !strings.Contains(reason, "needs-review:") {
		t.Fatalf("want DOM reconfirm needs-review, got ok=%v reason=%s", ok, reason)
	}
}

// Plan/89 v2: blind XSS without an OAST URL is skipped with a
// note, never faked — no blind candidates, and the skip names
// the two ways to configure the collaborator.
func TestRunXSSDeepBlindSkipped(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	// POST allowed so the point is actually attempted (the
	// blind skip is about the missing OAST URL, not the method).
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "POST"}}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-stored", URL: srv.URL + "/xss-stored",
			Forms: []discovery.Form{{Action: "/xss-stored", Method: "POST", Inputs: []string{"message"}}}},
	}}
	cands, _, skips := RunXSSDeep(c, inv, scope, true, "")
	for _, cd := range cands {
		if strings.Contains(cd.Proof, "scenario=blind") {
			t.Fatalf("want no blind candidate without an OAST URL, got %+v", cd)
		}
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, "no OAST collaborator") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want the no-OAST skip note, got %v", skips)
	}
}

// Resilience Phase B: the WAF-bypass pilot. /xss-waf 403s a
// bare "<" (the tag payload is blocked, the inert marker is
// not); the runner must retry with the entities bypass, land
// the payload via it, record encoding=entities in the proof,
// and the reconfirm must reproduce it (a bypassed 200 is NOT
// auto-confirmed — it still goes through the normal
// reconfirmation).
func TestRunXSSDeepWAFBypass(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-waf", URL: srv.URL + "/xss-waf", Params: []string{"q"}},
	}}
	cands, stats, _ := RunXSSDeep(c, inv, scope, true, "lang=en")
	var bypassCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=reflected") {
			bypassCd = cd
		}
	}
	if bypassCd.Module == "" {
		t.Fatalf("want an h16_payload reflected candidate for /xss-waf (via the bypass), got %+v (stats %+v)", cands, stats)
	}
	if !strings.Contains(bypassCd.Proof, "encoding=entities") {
		t.Errorf("want encoding=entities in the proof, got %q", bypassCd.Proof)
	}
	if stats.WAFAttempts < 1 {
		t.Errorf("WAFAttempts = %d, want >= 1 (the plain tag payload was blocked)", stats.WAFAttempts)
	}
	if stats.WAFWorked < 1 {
		t.Errorf("WAFWorked = %d, want >= 1 (the bypass got a 200)", stats.WAFWorked)
	}
	if ok, reason := ReconfirmXSSDeep(c, bypassCd); !ok {
		t.Fatalf("want the /xss-waf bypass candidate to re-confirm (via the replayed encoding), got %s: %+v", reason, bypassCd)
	}
}
