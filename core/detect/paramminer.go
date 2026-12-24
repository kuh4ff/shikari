package detect

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"shikari/core"
)

// paramminer.go — hidden-parameter / hidden-header discovery
// (Param Miner pattern) + the cache-poisoning oracle (DESIGN.md
// §6.3, paramminer.go). v1 sends ONE candidate per request; the
// 65,536-name binary search is NOT v1. Guessing is volumetric
// (tens of requests per endpoint), so the driver runs this arm
// only under --approve, after the operator has seen the endpoint
// list in --dry-run (§6.5).

// HiddenParamWordlist is the built-in v1 wordlist: small, fixed
// in code, recorded in the R4 REPORT. A full guess sends
// thousands of requests and needs the operator's say (§6.6) —
// this list is the v1 bound. Names are grouped by family so a
// lead can be read at a glance.
var HiddenParamWordlist = []string{
	// Debug / behaviour switches.
	"debug", "debug_mode", "test", "dev", "trace", "verbose",
	"show", "preview", "internal", "beta", "stage", "env",
	// Access / override.
	"admin", "bypass", "override", "access", "mode", "role",
	// Data / identity.
	"token", "key", "session", "auth", "user", "account",
	// Flow / navigation.
	"redirect", "return", "next", "url", "callback", "lang",
	"locale", "format", "json", "xml", "output",
	// Paging / listing.
	"page", "limit", "offset", "sort", "order", "filter",
	"search", "q", "id",
	// Money / state.
	"price", "amount", "total", "coupon", "discount", "balance",
	// Files / admin ops.
	"file", "upload", "download", "export", "import", "backup",
	"config", "setup", "maintenance", "source", "version", "api",
}

// HiddenHeaderList is the built-in v1 header-guess list: the
// headers Param Miner checks for unkeyed-input / routing effects.
var HiddenHeaderList = []string{
	"X-Original-URL",
	"X-Rewrite-URL",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Real-IP",
	"X-HTTP-Method-Override",
	"X-Method-Override",
	"X-Custom-IP-Authorization",
	"X-Forwarded-Port",
}

// EvaluateHiddenParam judges one guessed name: a behaviour change
// on the guessed name vs baseline is a LEAD (not a finding —
// confirmed by manual replay). No change is no lead. The
// differing words are named in the reason.
func EvaluateHiddenParam(baseline, mutant *core.Result) (lead bool, reason string) {
	if baseline == nil || mutant == nil {
		return false, "param-miner: missing baseline/mutant leg — no verdict"
	}
	cmp := Compare(baseline, mutant)
	if cmp.Verdict != "differs" {
		return false, "param-miner: guessed name changed nothing"
	}
	words := strings.Join(cmp.DifferingWords, ",")
	if words == "" {
		words = "response differs"
	}
	return true, fmt.Sprintf("param-miner: guessed name changed behaviour (%s)", words)
}

// CacheBuster returns a fresh random cache-buster value
// ("cb=<16 hex chars>"). Every cache-poisoning probe carries one
// — the proof uses the cache-buster so no real visitor ever sees
// the poison (§1.3, §6.3).
func CacheBuster() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "cb=fallback"
	}
	return "cb=" + hex.EncodeToString(b)
}

// WithCacheBuster adds a cache-buster query parameter to rawURL.
// The original query (if any) is preserved.
func WithCacheBuster(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	cb := strings.TrimPrefix(CacheBuster(), "cb=")
	q.Set("cb", cb)
	u.RawQuery = q.Encode()
	return u.String()
}

// IsCacheHit reports whether the response was served from a cache:
// X-Cache containing HIT, CF-Cache-Status HIT, or a positive Age.
func IsCacheHit(h http.Header) bool {
	if h == nil {
		return false
	}
	if strings.Contains(strings.ToUpper(h.Get("X-Cache")), "HIT") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(h.Get("CF-Cache-Status")), "HIT") {
		return true
	}
	if age, err := strconv.Atoi(strings.TrimSpace(h.Get("Age"))); err == nil && age > 0 {
		return true
	}
	return false
}

// EvaluateCachePoison judges the cache-poisoning oracle. The
// poisoned response is the cache-busted request carrying the
// payload; the clean follow-up is the SAME cache-busted URL
// re-requested WITHOUT the payload. Poisoning is proven ONLY
// when all of: the payload reflected in the poisoned response,
// the poisoned response carries cache-HIT headers, and the clean
// follow-up serves the payload from the cache although the
// follow-up request never carried it. Reflection WITHOUT cache
// persistence is NOT poisoning — it is just reflection, and the
// verdict says so. The baseline must not already contain the
// payload (otherwise the "poison" was already there).
func EvaluateCachePoison(baseline, poisonedResp, cleanFollowup *core.Result, payload string) (poisoned bool, reason string) {
	if baseline == nil || poisonedResp == nil || cleanFollowup == nil {
		return false, "cache-oracle: missing baseline/poisoned/clean leg — no verdict"
	}
	if payload == "" {
		return false, "cache-oracle: empty payload — no verdict"
	}
	if strings.Contains(baseline.Body, payload) {
		return false, "cache-oracle: payload already in the baseline — not poisoning"
	}
	if !strings.Contains(poisonedResp.Body, payload) {
		return false, "cache-oracle: payload did not reflect in the poisoned response — nothing to persist"
	}
	if !IsCacheHit(poisonedResp.Headers) {
		return false, "cache-oracle: poisoned response shows no cache HIT (no X-Cache/CF-Cache-Status HIT, no Age) — reflection without cache persistence is NOT poisoning"
	}
	if !strings.Contains(cleanFollowup.Body, payload) {
		return false, "cache-oracle: clean follow-up did not serve the payload — reflection without cache persistence is NOT poisoning"
	}
	return true, "cache-oracle: payload persisted in the cache and reached a clean follow-up request (same cache-buster, no payload sent) — cache poisoning confirmed"
}
