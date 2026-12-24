package detect

import (
	"fmt"
	"strings"
)

// xssctx.go — response-context-aware XSS (DESIGN.md §6.3,
// xssctx.go). The input is classified by WHERE it lands in the
// response, and the probe is tailored to the sink: a payload for
// an HTML context is not fired at a JS-string sink. Stored
// payloads are confirmed ON RENDER, not on reflect: a reflection
// without a render context is "needs-review", never a finding.

// SinkKind is where reflected input lands in the response.
type SinkKind string

const (
	// SinkHTMLText is plain HTML text between tags.
	SinkHTMLText SinkKind = "html-text"
	// SinkAttribute is an attribute value inside a tag.
	SinkAttribute SinkKind = "attribute"
	// SinkJSString is a JavaScript string literal inside <script>.
	SinkJSString SinkKind = "js-string"
	// SinkJSSink is a JavaScript sink call argument (eval,
	// innerHTML, document.write, ...) inside <script>.
	SinkJSSink SinkKind = "js-sink"
	// SinkURL is a URL attribute value (href / src / action).
	SinkURL SinkKind = "url"
	// SinkUnknown covers comments, style blocks and anything
	// the classifier cannot place — never exploitable on its
	// own.
	SinkUnknown SinkKind = "unknown"
)

// jsSinkCalls are the sink-call names that make a <script>
// reflection a js-sink rather than a js-string.
var jsSinkCalls = []string{"eval(", "innerhtml", "outerhtml", "document.write", "insertadjacenthtml", "settimeout(", "setinterval("}

// ClassifySink parses WHERE the marker at offset lands in body.
// offset must be the byte offset of the reflected marker. The
// classification is static (no browser); a live DOM check is
// still the final confirmation. A body that parses as JSON is
// never a render context — a JSON string echo is reflection,
// not rendering (see RendersOnRender).
func ClassifySink(body string, offset int) SinkKind {
	if offset < 0 || offset > len(body) {
		return SinkUnknown
	}
	before := body[:offset]
	lowerBefore := strings.ToLower(before)
	// Comment: the nearest open <!-- is after the last -->.
	if strings.LastIndex(before, "<!--") > strings.LastIndex(before, "-->") {
		return SinkUnknown
	}
	// Script: the nearest open <script is after the last </script>.
	if strings.LastIndex(lowerBefore, "<script") > strings.LastIndex(lowerBefore, "</script") {
		tail := lowerBefore
		if len(tail) > 400 {
			tail = tail[len(tail)-400:]
		}
		for _, call := range jsSinkCalls {
			if strings.Contains(tail, call) {
				return SinkJSSink
			}
		}
		return SinkJSString
	}
	// Style / raw-text elements parse no tags until their
	// close tag (xss lane: these classified as html-text, so
	// a tag payload echoed inside <style>/<title>/<textarea>
	// counted as rendered). Unknown - never a render.
	for _, tag := range []string{"style", "title", "textarea"} {
		if strings.LastIndex(lowerBefore, "<"+tag) > strings.LastIndex(lowerBefore, "</"+tag) {
			return SinkUnknown
		}
	}
	// Inside a tag: the last '<' is after the last '>'.
	if lt := strings.LastIndex(before, "<"); lt > strings.LastIndex(before, ">") {
		tag := lowerBefore[lt:]
		if strings.Contains(tag, "href=") || strings.Contains(tag, "src=") || strings.Contains(tag, "action=") {
			return SinkURL
		}
		return SinkAttribute
	}
	return SinkHTMLText
}

// PayloadForSink returns the inert-marker probe tailored to the
// sink, mirroring the per-context payloads of the deep XSS
// runner (modules/pack xssPayloadForContext): the marker proves
// the payload landed in an executable position; the payload's
// SHAPE is the exploit, never alert(1). Unknown sinks get no
// payload — firing a generic payload at an unplaced reflection
// is exactly what this engine does not do.
func PayloadForSink(kind SinkKind, marker string) (string, bool) {
	switch kind {
	case SinkHTMLText:
		return "<svg/onload=" + marker + ">", true
	case SinkAttribute:
		return "\" onmouseover=" + marker, true
	case SinkJSString:
		return "';" + marker + ";//", true
	case SinkJSSink:
		// The reflection is already the sink argument (JS) —
		// the marker itself is the payload.
		return marker, true
	case SinkURL:
		return "javascript:" + marker, true
	}
	return "", false
}

// isJSONBody reports whether body parses as a JSON document for
// the render check: a trimmed body starting with '{' or '['.
func isJSONBody(body string) bool {
	t := strings.TrimSpace(body)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// RendersOnRender reports whether payload appears in body in a
// live render context: verbatim (not HTML-escaped) AND in one of
// the executable sink kinds (html-text, attribute, js-string,
// js-sink). A payload that appears only inside a JSON document,
// an HTML comment, or escaped (&lt;...) is reflection, not a
// render. It returns the sink of the first rendering occurrence.
func RendersOnRender(body, payload string) (rendered bool, sink SinkKind) {
	if payload == "" || isJSONBody(body) {
		return false, SinkUnknown
	}
	// An HTML-escaped echo is not a render: the browser shows
	// the text, it does not parse the tag. A body that only
	// carries the escaped form (&lt;...) contains no verbatim
	// payload, so the search below finds nothing — no special
	// case is needed here.
	searchFrom := 0
	for {
		rel := strings.Index(body[searchFrom:], payload)
		if rel < 0 {
			return false, SinkUnknown
		}
		start := searchFrom + rel
		// Xss lane occurrence guards: a javascript: payload
		// counts only at the start of an href/action value;
		// a quote-breakout payload only inside a double-quoted
		// attribute (its quote cannot close a single-quoted
		// one); a JS-breakout only inside a single-quoted
		// string. Verbatim presence alone fooled all three.
		if strings.HasPrefix(payload, "javascript:") {
			before := strings.TrimRight(strings.ToLower(body[:start]), " \t\r\n\"'")
			if !strings.HasSuffix(before, "href=") && !strings.HasSuffix(before, "action=") {
				searchFrom = start + 1
				continue
			}
		}
		sink = ClassifySink(body, start)
		switch sink {
		case SinkHTMLText, SinkAttribute, SinkJSString, SinkJSSink:
			return true, sink
		}
		searchFrom = start + 1
	}
}

// StoredPlant is one planted stored-XSS payload: a uniquely
// marked payload (canary marker) submitted through the user's
// own test account. The plant uses the operator's test account
// only, and only under --approve (DESIGN §6.5).
type StoredPlant struct {
	ID       string // "stored-<n>"
	Param    string
	Endpoint string
	Payload  string
	Canary   string
}

// StoredStatus is the outcome of a stored-XSS revisit.
const (
	// StoredConfirmedOnRender: the payload rendered on a
	// revisited page — a confirmed stored XSS (still needs the
	// second signal in confirm.go before it is a finding).
	StoredConfirmedOnRender = "confirmed-on-render"
	// StoredPlantedUnrendered: the payload never appeared on
	// any revisited page — not a finding, not a rejection;
	// stored XSS can render later (§6.3.3).
	StoredPlantedUnrendered = "planted-unrendered"
	// StoredNeedsReview: the payload reflected somewhere but
	// never rendered — a reflection without a render context
	// is never a finding.
	StoredNeedsReview = "needs-review"
)

// EvaluateStored judges a stored plant against the revisit
// bodies (the recorded inventory + the flow's own pages, in
// revisit order). Confirmed only ON RENDER; reflected-but-never-
// rendered is needs-review; never seen is planted-unrendered.
func EvaluateStored(plant StoredPlant, revisitBodies []string) (status, reason string) {
	seen := false
	for i, body := range revisitBodies {
		if rendered, sink := RendersOnRender(body, plant.Payload); rendered {
			return StoredConfirmedOnRender, fmt.Sprintf("stored XSS: canary payload rendered on revisit page %d (sink %s)", i, sink)
		}
		if strings.Contains(body, plant.Payload) {
			seen = true
		}
	}
	if seen {
		return StoredNeedsReview, "stored XSS: payload reflected on a revisited page but never rendered — needs-review, never a finding"
	}
	return StoredPlantedUnrendered, "stored XSS: payload never appeared on any revisited page — planted-unrendered, not a finding, not a rejection"
}
