package detect

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const laneMarker = "SHIKARI7X7"

func TestReflectionOccurrencesMultiContext(t *testing.T) {
	body := "<html><head><title>" + laneMarker + "</title></head>" +
		"<body><div title=\"" + laneMarker + "\">x</div><p>" + laneMarker + "</p>" +
		"<!-- " + laneMarker + " --></body></html>"
	occs := ReflectionOccurrences(body, laneMarker)
	if len(occs) != 4 {
		t.Fatalf("occurrences=%d want 4: %+v", len(occs), occs)
	}
	want := []DeepSinkKind{DeepRCDATA, DeepAttrDouble, DeepHTMLText, DeepComment}
	for i, w := range want {
		if occs[i].Sink != w {
			t.Errorf("occ[%d]=%s want %s", i, occs[i].Sink, w)
		}
	}
	best, ok := BestOccurrence(occs)
	if !ok || best.Sink != DeepHTMLText {
		t.Errorf("best=%+v ok=%v want html-text (first-reflection-only would have judged title)", best, ok)
	}
}

func TestClassifySinkDeepContexts(t *testing.T) {
	cases := []struct {
		body string
		want DeepSinkKind
	}{
		{`<a href="` + laneMarker + `">x</a>`, DeepURLAttr},
		{`<div onclick="` + laneMarker + `">x</div>`, DeepEventHandler},
		{`<iframe srcdoc="` + laneMarker + `"></iframe>`, DeepSrcdoc},
		{`<div class=` + laneMarker + `>x</div>`, DeepAttrUnquoted},
		{`<div class='` + laneMarker + `'>x</div>`, DeepAttrSingle},
		{`<svg><text>` + laneMarker + `</text></svg>`, DeepForeignContent},
		{`<math><mi>` + laneMarker + `</mi></math>`, DeepForeignContent},
		{"<script>var s=`hi " + laneMarker + "`;</script>", DeepJSTemplate},
		{"<script>var s='" + laneMarker + "';</script>", DeepJSString},
		{"<style>.a{content:'" + laneMarker + "'}</style>", DeepStyle},
		{`<textarea>` + laneMarker + `</textarea>`, DeepRCDATA},
	}
	for _, c := range cases {
		off := strings.Index(c.body, laneMarker)
		got, _, _ := ClassifySinkDeep(c.body, off)
		if got != c.want {
			t.Errorf("body %q: got %s want %s", c.body, got, c.want)
		}
	}
}

func TestCharSurvivalAndVariantFiltering(t *testing.T) {
	// Filter strips < and > but leaves quotes: html-text shapes
	// must all drop, attr-double breakout-by-quote must survive.
	profile := AnalyzeCharSurvival("<p>"+laneMarker+"\"'`/=;(){}[]"+laneMarker+"</p>", laneMarker)
	if profile['<'] || profile['>'] {
		t.Fatalf("stripped angle brackets counted as surviving: %v", profile)
	}
	if !profile['"'] || !profile['='] {
		t.Fatalf("surviving quote/equals missed: %v", profile)
	}
	if got := PayloadVariants(DeepHTMLText, laneMarker, profile); len(got) != 0 {
		t.Errorf("html-text variants with < stripped: %v want none", got)
	}
	got := PayloadVariants(DeepAttrDouble, laneMarker, profile)
	if len(got) == 0 || !strings.HasPrefix(got[0], "\" onmouseover=") {
		t.Errorf("attr-double variants=%v want quote-breakout first", got)
	}
	// Entity-encoded reflection: nothing survives.
	enc := AnalyzeCharSurvival(laneMarker+"&lt;&gt;&quot;"+laneMarker, laneMarker)
	if enc['<'] || enc['>'] || enc['"'] {
		t.Errorf("entity-encoded chars counted surviving: %v", enc)
	}
	// Backslash-escaped quote does not survive.
	esc := AnalyzeCharSurvival(laneMarker+"\\\""+laneMarker, laneMarker)
	if esc['"'] {
		t.Errorf("backslash-escaped quote counted surviving")
	}
}

func TestAssessCSP(t *testing.T) {
	if a := AssessCSP(""); a.Present || a.InlineAttrBlocked {
		t.Errorf("no CSP: %+v want absent+not blocked", a)
	}
	if a := AssessCSP("default-src 'self'; script-src 'self'"); !a.InlineAttrBlocked {
		t.Errorf("script-src self must block inline attrs: %+v", a)
	}
	if a := AssessCSP("script-src 'unsafe-inline'"); a.InlineAttrBlocked {
		t.Errorf("unsafe-inline must not block: %+v", a)
	}
	if a := AssessCSP("script-src 'nonce-abc' 'unsafe-inline'"); !a.InlineAttrBlocked {
		t.Errorf("nonce makes browsers ignore unsafe-inline: %+v", a)
	}
	a := AssessCSP("default-src 'none'; object-src 'none'; base-uri 'self'")
	if !a.ObjectSrcNone || !a.BaseURISet || !a.InlineAttrBlocked {
		t.Errorf("hardened CSP misread: %+v", a)
	}
}

func TestScanDOMRisks(t *testing.T) {
	doc := `<html><body><div id="config"></div><noscript><p>x</p></noscript>
<script>
window.addEventListener('message', e => { document.body.innerHTML = e.data; });
$('#out').html(name);
location.href = next;
</script></body></html>`
	risks := ScanDOMRisks(doc)
	kinds := map[string]bool{}
	for _, r := range risks {
		kinds[r.Kind] = true
	}
	for _, want := range []string{"postmessage-no-origin", "jquery-html-sink", "location-sink", "dom-clobbering", "mxss-risk", "no-trusted-types"} {
		if !kinds[want] {
			t.Errorf("missing DOM risk %s in %v", want, risks)
		}
	}
	// Benign control: origin-checked handler, textContent only.
	clean := `<script>window.addEventListener('message', e => {
if (e.origin !== 'https://app.example') return;
document.body.textContent = e.data; });</script>`
	if got := ScanDOMRisks(clean); len(got) != 0 {
		t.Errorf("clean control produced risks: %v", got)
	}
}

func TestDeepRegistryRows(t *testing.T) {
	for _, class := range []string{"cors", "csrf", "jwt", "race-condition", "command-injection", "lfi-traversal", "ssti", "crlf", "prototype-pollution", "subdomain-takeover", "deserialization", "request-smuggling", "dom-xss"} {
		row, ok := ClassByName(class)
		if !ok {
			t.Errorf("registry row %s missing", class)
			continue
		}
		if !row.Confirmable || row.Signal1 == row.Signal2 || row.Control == "" {
			t.Errorf("row %s malformed: %+v", class, row)
		}
	}
	for mod, want := range map[string]string{
		"bc_cors-misconfiguration": "cors", "psw_csrf-samesite-cookie": "csrf",
		"psw_jwt-header-injection": "jwt", "bc_command-injection": "command-injection",
		"bc_directory-traversal": "lfi-traversal", "psw_ssti-variants": "ssti",
		"bc_prototype-pollution": "prototype-pollution",
	} {
		if got := DeepClassForModule(mod); got != want {
			t.Errorf("DeepClassForModule(%q)=%q want %q", mod, got, want)
		}
	}
}

// Lab proof: a local twin with (a) multi-context reflection,
// (b) angle-bracket-stripping filter on one param, (c) CSP
// blocking inline handlers, (d) escaped control param. The
// deep layer must pick the exploitable occurrence, tailor the
// variant to surviving chars, and refuse executable-context
// under blocking CSP — while the escaped control yields no
// surviving chars and no variants.
func TestXSSDeepLabTwin(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'")
		// title (RCDATA) + attr + body: three contexts, one value.
		io.WriteString(w, "<html><head><title>"+q+"</title></head><body><div title=\""+q+"\">"+q+"</div></body></html>")
	})
	mux.HandleFunc("/filtered", func(w http.ResponseWriter, r *http.Request) {
		q := strings.NewReplacer("<", "", ">", "").Replace(r.URL.Query().Get("q"))
		io.WriteString(w, "<div title=\""+q+"\">x</div>")
	})
	mux.HandleFunc("/escaped", func(w http.ResponseWriter, r *http.Request) {
		q := strings.NewReplacer("<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&#39;").Replace(r.URL.Query().Get("q"))
		io.WriteString(w, "<div>"+q+"</div>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func(path string) (string, http.Header) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header
	}

	// (a)+(c): best occurrence is body html-text, CSP blocks inline.
	body, hdr := get("/reflect?q=" + laneMarker)
	occs := ReflectionOccurrences(body, laneMarker)
	if len(occs) != 3 {
		t.Fatalf("lab occurrences=%d want 3", len(occs))
	}
	best, _ := BestOccurrence(occs)
	if best.Sink != DeepHTMLText {
		t.Errorf("lab best=%s want html-text", best.Sink)
	}
	if a := AssessCSP(hdr.Get("Content-Security-Policy")); !a.InlineAttrBlocked {
		t.Errorf("lab CSP must block inline: %+v", a)
	}

	// (b): filtered param — char profile kills tag shapes,
	// quote-breakout variant remains for the attr context.
	fbody, _ := get("/filtered?q=" + url.QueryEscape(CharProbe(laneMarker)))
	profile := AnalyzeCharSurvival(fbody, laneMarker)
	if profile['<'] || profile['>'] || !profile['"'] {
		t.Fatalf("lab filter profile wrong: %v body=%s", profile, fbody)
	}
	if v := PayloadVariants(DeepAttrDouble, laneMarker, profile); len(v) == 0 {
		t.Errorf("lab filtered: attr variant must remain")
	}
	if v := PayloadVariants(DeepHTMLText, laneMarker, profile); len(v) != 0 {
		t.Errorf("lab filtered: html-text variants must drop, got %v", v)
	}

	// (d): escaped control — no surviving metachars, no variants.
	ebody, _ := get("/escaped?q=" + url.QueryEscape(CharProbe(laneMarker)))
	eprof := AnalyzeCharSurvival(ebody, laneMarker)
	for _, c := range []byte{'<', '>', '"', '\''} {
		if eprof[c] {
			t.Errorf("escaped control: %q counted surviving", c)
		}
	}
	if v := PayloadVariants(DeepHTMLText, laneMarker, eprof); len(v) != 0 {
		t.Errorf("escaped control variants=%v want none", v)
	}
}
