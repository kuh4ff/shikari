// WAF detection (Resilience Phase B, DESIGN.md §3.1).
//
// Detect classifies ONE response. It never blocks, never retries,
// never changes the request — classification only; the decision
// (retry, bypass, stop) lives in the Session (session.go) and in
// the pilot runners (modules/pack sqli_deep.go / xss_deep.go).
//
// Signals (DESIGN.md §3.1):
//   - rate-limit: status 429 (or a Retry-After header). A per-IP
//     rate limit — the response is a proxy-rotation signal, not a
//     payload-change signal.
//   - waf-block: status 403 + a WAF body marker. A signature
//     block — the bypass-variant signal.
//   - challenge: status 403/503 + JS-challenge markers. A JS
//     challenge / CAPTCHA page — bypass is impossible (no
//     headless browser, no CAPTCHA solving); the response is
//     "blocked: js-challenge", 0 retries, never hammer.
//   - ip-reputation: NOT a single-response signal. The Session
//     upgrades rate-limit to ip-reputation when the recent
//     pattern is "everything is 429" (DESIGN.md §3.1: 429 +
//     CF-Ray + server:cloudflare + no 200 anywhere). Detect
//     never returns it; Session.Signal does.
//   - not-blocked: anything else (200 / 3xx / 404 / 400).
//
// Marker provenance (honest note): no response bodies were
// recorded in the stuck-hunt session (events.jsonl carries
// status only — 429 = 3159, 403 = 109, 200 = 12 of 3301
// requests, session 20261129-153033). The markers below are
// the DESIGN §3.1 strings — the standard Cloudflare
// block/challenge page strings the design documents as
// observed on hostinger.com. The VM cannot reach hostinger.com
// to record a live body (egress proxy, HTTP 000), so the
// fixtures in waf_test.go use these documented strings and
// are labelled as such; the status distribution in the tests
// IS the real stuck-hunt distribution.
package waf

import (
	"net/http"
	"strings"

	"shikari/core"
)

// Signal is the WAF classification of one response.
type Signal string

const (
	// SignalNotBlocked: a normal response (200 / 3xx / 404 / 400).
	SignalNotBlocked Signal = "not-blocked"
	// SignalRateLimit: status 429 (or Retry-After present).
	SignalRateLimit Signal = "rate-limit"
	// SignalWAFBlock: status 403 + a WAF body marker.
	SignalWAFBlock Signal = "waf-block"
	// SignalChallenge: status 403/503 + JS-challenge markers.
	SignalChallenge Signal = "challenge"
	// SignalIPReputation: rate-limit upgraded by the Session
	// when the recent pattern is "everything is 429" + CF
	// headers. Detect never returns it.
	SignalIPReputation Signal = "ip-reputation"
)

// challengeMarkers are body strings that mark a JS-challenge /
// CAPTCHA page (DESIGN.md §3.1). A challenge page is served
// with 403 or 503; the markers are the Cloudflare challenge
// token, the challenge platform, and the "checking your
// browser" interstitial.
var challengeMarkers = []string{
	"__cf_chl_jschl_tk__",
	"cf-challenge",
	"challenge-platform",
	"checking your browser",
}

// wafBlockMarkers are body strings that mark a WAF signature
// block (DESIGN.md §3.1). "Attention Required" and "please
// verify you are a human" are Cloudflare's block-page titles;
// "access denied" / "request blocked" are the existing
// IsBlocked strings (core/http.go) — kept so Detect agrees
// with IsBlocked on the 403s IsBlocked already catches.
var wafBlockMarkers = []string{
	"access denied",
	"request blocked",
	"attention required",
	"please verify you are a human",
}

// Detect classifies one response. A nil result is not-blocked
// (a transport error is the caller's problem, not a WAF
// signal — the runner returns nil and moves on).
// Precedence: challenge markers first (a challenge page is
// also a 403 — it must not be misread as a bypassable block),
// then 429, then 403 + WAF markers, then not-blocked.
func Detect(r *core.Result) Signal {
	if r == nil {
		return SignalNotBlocked
	}
	body := strings.ToLower(r.Body)
	if (r.Status == 403 || r.Status == 503) && isChallenge(body) {
		return SignalChallenge
	}
	if r.Status == 429 {
		return SignalRateLimit
	}
	if r.Status == 403 && isWAFBlock(body) {
		return SignalWAFBlock
	}
	return SignalNotBlocked
}

// isChallenge reports whether the (lowercased) body carries a
// JS-challenge marker.
func isChallenge(body string) bool {
	for _, m := range challengeMarkers {
		if strings.Contains(body, m) {
			return true
		}
	}
	return false
}

// isWAFBlock reports whether the (lowercased) body carries a
// WAF signature-block marker.
func isWAFBlock(body string) bool {
	for _, m := range wafBlockMarkers {
		if strings.Contains(body, m) {
			return true
		}
	}
	return false
}

// HasCloudflareHeaders reports whether the response carries
// Cloudflare markers (CF-Ray, or server: cloudflare). The
// Session uses it for the ip-reputation upgrade: a 429 storm
// is only "ip-reputation" when the responses are Cloudflare's.
func HasCloudflareHeaders(h http.Header) bool {
	if h == nil {
		return false
	}
	if h.Get("CF-Ray") != "" {
		return true
	}
	return strings.Contains(strings.ToLower(h.Get("Server")), "cloudflare")
}
