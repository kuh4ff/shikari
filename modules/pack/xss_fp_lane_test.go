package pack

import (
	"net/http"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Xss lane 2026-12-18 FP lab: occurrence-level landing guards.
func TestXSSPayloadLandedFPGuards(t *testing.T) {
	m := "SHIKARI_XSS_7x9_abcd1234"
	tag := "<svg/onload=" + m + ">"
	cases := []struct {
		name, body, payload string
		want                bool
	}{
		{"html-text tag", "<html><p>" + tag + "</p></html>", tag, true},
		{"json echo", `{"q":"` + tag + `"}`, tag, false},
		{"quoted outer attr", `<html><div title="` + tag + `">x</div></html>`, tag, false},
		{"single-quoted outer attr", `<html><div title='` + tag + `'>x</div></html>`, tag, false},
		{"script string tag", `<html><script>var x="` + tag + `";</script></html>`, tag, false},
		{"comment tag", "<html><!-- " + tag + " --></html>", tag, false},
		{"style enclosed", "<html><style>.a{content:\"" + tag + "\"}</style></html>", tag, false},
		{"style breakout", "<html><style>.a{}</style>" + tag + "</html>", "</style>" + tag, true},
		{"textarea enclosed", "<html><textarea>" + tag + "</textarea></html>", tag, false},
		{"href scheme at start", `<html><a href="javascript:` + m + `">x</a></html>`, "javascript:" + m, true},
		{"href scheme buried", `<html><a href="/r?u=javascript:` + m + `">x</a></html>`, "javascript:" + m, false},
		{"img src scheme", `<html><img src="javascript:` + m + `"></html>`, "javascript:" + m, false},
		{"quote breakout dq", `<html><input value="" onmouseover=` + m + `"></html>`, `" onmouseover=` + m, true},
		{"quote breakout in sq attr", `<html><input value='" onmouseover=` + m + `'></html>`, `" onmouseover=` + m, false},
		{"attr breakout as text", "<html><p>\" onmouseover=" + m + "</p></html>", `" onmouseover=` + m, false},
		{"script breakout sq", "<html><script>var x='';" + m + ";//';</script></html>", "';" + m + ";//", true},
		{"script breakout dq string", `<html><script>var x="';` + m + `;//";</script></html>`, "';" + m + ";//", false},
	}
	for _, tc := range cases {
		if got := xssPayloadLanded(tc.body, tc.payload, m); got != tc.want {
			t.Errorf("%s: landed=%v want %v body=%s", tc.name, got, tc.want, tc.body)
		}
	}
}

func TestXSSRenderableAndCSP(t *testing.T) {
	mk := func(ct, body, csp string) *core.Result {
		h := http.Header{}
		if ct != "" {
			h.Set("Content-Type", ct)
		}
		if csp != "" {
			h.Set("Content-Security-Policy", csp)
		}
		return &core.Result{Status: 200, Body: body, Headers: h}
	}
	if xssRenderable(mk("application/json", `{"q":"<svg>"}`, "")) {
		t.Error("JSON must not render")
	}
	if xssRenderable(mk("text/html", `{"q":"<svg>"}`, "")) {
		t.Error("JSON-shaped body mislabelled html must not render")
	}
	if xssRenderable(mk("text/plain", "<svg/onload=x>", "")) {
		t.Error("text/plain must not render")
	}
	if !xssRenderable(mk("text/html; charset=utf-8", "<html><p>x</p></html>", "")) {
		t.Error("html must render")
	}
	if !xssCSPBlocksInline(mk("text/html", "<html></html>", "default-src 'self'")) {
		t.Error("default-src self blocks inline")
	}
	if xssCSPBlocksInline(mk("text/html", "<html></html>", "script-src 'self' 'unsafe-inline'")) {
		t.Error("unsafe-inline allows inline")
	}
	if xssCSPBlocksInline(mk("text/html", "<html></html>", "img-src 'self'")) {
		t.Error("img-src only does not block inline script")
	}
}

func TestCollectXSSDeepPointsDedupAndGETForm(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://127.0.0.1/search", Params: []string{"q", "q"}},
		{URL: "http://127.0.0.1/search", Params: []string{"q"}},
		{URL: "http://127.0.0.1/find", Forms: []discovery.Form{{Action: "/find", Method: "GET", Inputs: []string{"term"}}}},
	}}
	points, _ := CollectXSSDeepPoints(inv, "")
	query := 0
	for _, pt := range points {
		if pt.kind == "query" {
			query++
		}
	}
	if query != 2 {
		t.Fatalf("query points=%d want 2 (dedup q + GET form term): %+v", query, points)
	}
}

func TestXSSUniqueMarkerDistinct(t *testing.T) {
	a, b := xssUniqueMarker(), xssUniqueMarker()
	if a == b || !strings.HasPrefix(a, xssMarker+"_") {
		t.Fatalf("markers not unique/prefixed: %q %q", a, b)
	}
}

func TestTaintTraceNewDOMSinks(t *testing.T) {
	for _, body := range []string{
		"el.insertAdjacentHTML('beforeend', location.hash);",
		"document.writeln(location.search);",
		"frame.srcdoc = location.hash;",
		"$('#x').html(location.hash);",
	} {
		found := false
		for _, r := range TaintCandidates(TaintTrace(body, "http://127.0.0.1/a.js")) {
			if r.Source != "unproven variable" {
				found = true
			}
		}
		if !found {
			t.Errorf("no proven taint candidate for %q", body)
		}
	}
	// Constant into a new sink stays no-taint.
	for _, r := range TaintCandidates(TaintTrace("el.insertAdjacentHTML('beforeend', '<b>hi</b>');", "http://127.0.0.1/a.js")) {
		t.Errorf("constant insertAdjacentHTML must not candidate: %+v", r)
	}
}
