// Bypass variant catalog + selection order (Resilience Phase
// B, DESIGN.md §3.2/§3.3).
//
// A Variant is one delivery change to a payload that a WAF
// blocked. The catalog is NOT invented payloads: the encoding
// variants are the runners' own existing encodings (SQLi:
// sqliEncode double-encode / comment-spaces; XSS:
// xssBypassForms case-mix / entities), and the header/method
// variants are delivery changes (a browser User-Agent, a
// GET<->POST swap). The waf package SELECTS the variant; the
// runner APPLIES it (it owns the send path and the encoding
// functions — no duplication here).
//
// Selection order (DESIGN.md §3.3): encoding first (cheapest,
// payload-only), then header, then method. Timing is a delay,
// not a variant (Backoff). Payload-class is the runner's own
// payload iteration (the next payload in its list), not a waf
// variant — when the variants for one value are exhausted, the
// runner moves to its next value, which is the payload-class
// change.
//
// Bounds (DESIGN.md §3.3, approved defaults): max 3 bypass
// attempts per injectable point, max 50 per hunt, backoff
// 1s / 5s / 30s exponential, challenge → 0 retries. The
// bounds live in the Session (session.go); this file only
// names the variants and their order.
package waf

import "time"

// Variant families.
const (
	FamilyEncoding = "encoding"
	FamilyHeader   = "header"
	FamilyMethod   = "method"
	FamilyTiming   = "timing" // retry-same (rate-limit): same delivery, backoff + proxy rotate
)

// Variant is one bypass delivery change.
type Variant struct {
	// ID is the stable variant name, recorded in proofs
	// (encoding= / bypass= tokens) and the audit trail.
	ID string
	// Family is encoding | header | method | timing.
	Family string
	// Name is the human-readable description (audit + TUI).
	Name string
}

// RetrySame is the rate-limit "variant": the same delivery,
// retried after a backoff with a proxy rotation. It is not a
// payload change (an IP problem is not a payload problem).
var RetrySame = Variant{ID: "retry-same", Family: FamilyTiming, Name: "retry the same probe after backoff + proxy rotation"}

// BrowserUA is the header variant: send with a browser-like
// User-Agent instead of the default SHIKARI UA. The
// X-Bug-Bounty header is NEVER touched by any variant — the
// program must always see testing traffic as testing traffic.
var BrowserUA = Variant{ID: "browser-ua", Family: FamilyHeader, Name: "browser-like User-Agent"}

// Method variants: swap the delivery method. Which direction
// applies depends on the point kind (a GET query point goes
// POST, a POST point goes GET); the runner picks the right
// one from the point kind.
var (
	// PostMethod: a GET query point sends its param as a POST
	// form field instead (some WAFs only signature the query).
	PostMethod = Variant{ID: "post-method", Family: FamilyMethod, Name: "GET query point sends as POST form"}
	// GetMethod: a POST point sends its param as a GET query
	// instead (some WAFs only signature the body).
	GetMethod = Variant{ID: "get-method", Family: FamilyMethod, Name: "POST point sends as GET query"}
)

// encodingVariantsFor returns the encoding variants for a
// tool, in try order. These are the runners' own encodings:
// SQLi double-encode then comment-spaces (sqliEncode);
// XSS case-mix then entities (xssBypassForms). An unknown
// tool gets no encoding variants (its runner has none to
// apply) — the header/method variants still apply.
func encodingVariantsFor(tool string) []Variant {
	switch tool {
	case "sqli-deep":
		return []Variant{
			{ID: "double-encode", Family: FamilyEncoding, Name: "double URL-encode the payload value"},
			{ID: "comment-spaces", Family: FamilyEncoding, Name: "replace spaces with /**/"},
		}
	case "xss-deep":
		return []Variant{
			{ID: "case-mix", Family: FamilyEncoding, Name: "mixed-case tag/event names"},
			{ID: "entities", Family: FamilyEncoding, Name: "HTML-entity-encode < and >"},
		}
	}
	return nil
}

// VariantByID returns the catalog Variant for a stable id
// (the proof's encoding= / bypass= token). It is how a
// reconfirm rebuilds the variant the runner recorded. An
// unknown id returns the zero Variant (a plain send) — a
// stale or mistyped token must never invent a delivery.
func VariantByID(id string) Variant {
	switch id {
	case BrowserUA.ID:
		return BrowserUA
	case PostMethod.ID:
		return PostMethod
	case GetMethod.ID:
		return GetMethod
	case RetrySame.ID:
		return RetrySame
	}
	// The encoding variants are tool-specific (their ids
	// live in encodingVariantsFor); match them by name.
	for _, tool := range []string{"sqli-deep", "xss-deep"} {
		for _, v := range encodingVariantsFor(tool) {
			if v.ID == id {
				return v
			}
		}
	}
	return Variant{}
}

// VariantsFor returns the ordered bypass variants for a
// waf-block signal on a tool + point kind. Encoding first,
// then header, then method. The method variant is kind-aware:
// query points get post-method, POST points get get-method,
// header/cookie points get no method variant (their delivery
// is not GET/POST). A non-waf-block signal gets no variants
// (rate-limit retries via RetrySame, challenge gets nothing).
func VariantsFor(signal Signal, tool, kind string) []Variant {
	if signal != SignalWAFBlock {
		return nil
	}
	out := encodingVariantsFor(tool)
	// Header next: a real browser UA. A cookie point cannot
	// carry extra headers (the cookie send API takes no
	// headers), so it gets no header variant — its delivery
	// is fixed.
	if kind != "cookie" {
		out = append(out, BrowserUA)
	}
	switch kind {
	case "query":
		out = append(out, PostMethod)
	case "post-form", "post-json":
		out = append(out, GetMethod)
	}
	return out
}

// Backoff returns the delay before bypass/retry attempt n
// (0-based): 1s, 5s, 30s, capped at 30s. Attempt 0 waits 1s,
// attempt 1 waits 5s, attempt 2+ waits 30s. The runner sleeps
// via the Session's Sleep (injectable in tests — no real
// delays in unit tests).
func Backoff(attempt int) time.Duration {
	switch {
	case attempt <= 0:
		return time.Second
	case attempt == 1:
		return 5 * time.Second
	default:
		return 30 * time.Second
	}
}
