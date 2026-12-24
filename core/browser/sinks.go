package browser

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"shikari/core"
)

// Sink sources and sinks (DESIGN.md §10.3, sinks.go). The
// instrumentation script reports these names verbatim; the
// tracker only accepts names from these two lists — a console
// line naming anything else is dropped, never recorded.
var sinkSources = map[string]bool{
	"location.hash":   true,
	"document.URL":    true,
	"postMessage":     true,
	"localStorage":    true,
	"sessionStorage":  true,
	"location.search": true,
	"document.cookie": true,
}

var domSinks = map[string]bool{
	"innerHTML":          true,
	"outerHTML":          true,
	"document.write":     true,
	"document.writeln":   true,
	"eval":               true,
	"setTimeout":         true,
	"setInterval":        true,
	"insertAdjacentHTML": true,
	"Function":           true,
}

// SourceSinkPair is one recorded source→sink flow with the page
// it happened on (DESIGN.md §10.4, sinks.jsonl). Value is a short
// REDACTED preview of the sunk string (never the full value).
// PageURL never carries a fragment — the tracker drops it before
// storage. The preview is redacted by construction (see
// redactSinkValue): secret-named key=value pairs, cookie values,
// token-shaped hash/query values, and bare token-shaped runs are
// replaced with [REDACTED:<kind>] markers. A source with no sink
// is NOT recorded: pairs only exist when a sink actually fired.
//
// Honest limit (fixround 2026-12-02): the redaction is
// heuristic, not a guarantee over arbitrary strings. A bare
// secret shorter than 20 chars with no digit, carried under an
// innocuous key with no Bearer prefix and no cookie/hash
// context, is NOT caught by the value heuristic — e.g. a page
// sinking the bare 7-char string "hunter2" would store it
// verbatim. What the gate covers is the four demonstrated
// classes (Bearer-prefixed tokens, secret-named key=value
// pairs, cookie strings, hash/query token values) plus bare
// token-shaped runs of 20+ chars containing a digit; the secret
// gate replays a mock crawl with live values of exactly those
// classes and scans every output file for the literals.
type SourceSinkPair struct {
	Source  string `json:"source"`
	Sink    string `json:"sink"`
	PageURL string `json:"page_url"`
	Value   string `json:"value_preview,omitempty"`
	// StaticContent marks a pair whose sunk value is static
	// page content (fix-all 2026-12-03 gap 4): the substring
	// taint check fires when the page's own structured data
	// contains the source value — e.g. a JSON-LD blob whose
	// "@id" is the canonical URL. Such a pair is a lead, never
	// a finding: it must not be promoted without a live taint
	// trace (attacker-controlled input actually reaching the
	// sink). r7 recorded 16 such pairs, all document.URL →
	// innerHTML on a static schema.org blob, 0 verified.
	StaticContent bool   `json:"static_content,omitempty"`
	StaticReason  string `json:"static_reason,omitempty"`
}

// SinkTracker records source→sink pairs with dedup: the same
// (source, sink, page URL) triple is recorded once per run — a
// page that sinks the same value in a loop is one pair, not a
// thousand rows. It is safe for concurrent use (the crawl driver
// feeds it from the sink-event drain goroutine).
type SinkTracker struct {
	mu    sync.Mutex
	seen  map[string]bool
	pairs []SourceSinkPair
}

// NewSinkTracker returns an empty tracker.
func NewSinkTracker() *SinkTracker {
	return &SinkTracker{seen: map[string]bool{}}
}

// Record feeds one driver sink event into the tracker. It returns
// true when the event became a new recorded pair. It returns
// false — recording nothing — when the source or sink name is
// unknown, the page URL is empty, the event is a duplicate, or
// the value preview carries nothing (a source with no sink never
// reaches this function: the instrumentation only reports sink
// calls, and a sink call with no tainted source inside it is
// never emitted by the script).
func (t *SinkTracker) Record(ev SinkEvent) bool {
	if !sinkSources[ev.Source] || !domSinks[ev.Sink] || ev.PageURL == "" {
		return false
	}
	key := ev.Source + "\x00" + ev.Sink + "\x00" + stripSinkPageURL(ev.PageURL)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen[key] {
		return false
	}
	t.seen[key] = true
	pair := SourceSinkPair{
		Source:  ev.Source,
		Sink:    ev.Sink,
		PageURL: stripSinkPageURL(ev.PageURL),
		Value:   redactSinkValue(ev.Source, ev.Value),
	}
	if ok, reason := isStaticSinkValue(ev.Value); ok {
		pair.StaticContent = true
		pair.StaticReason = reason
	}
	t.pairs = append(t.pairs, pair)
	return true
}

// Pairs returns a copy of the recorded pairs, in arrival order.
func (t *SinkTracker) Pairs() []SourceSinkPair {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]SourceSinkPair(nil), t.pairs...)
}

// Count returns the number of distinct recorded pairs.
func (t *SinkTracker) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pairs)
}

// stripSinkPageURL drops the URL fragment (#...) from a sink page
// URL before storage. The fragment is never sent to the server,
// carries no sink evidence (the path identifies the page), and is
// where OAuth-style tokens live (location.hash) — so it is
// DROPPED, not replaced with a marker: the stored URL stays a
// valid fetchable locator, matching intercept.Classify, which
// likewise rebuilds request URLs without the fragment.
func stripSinkPageURL(u string) string {
	if i := strings.Index(u, "#"); i >= 0 {
		return u[:i]
	}
	return u
}

// sinkSecretNameRe is the DESIGN.md §2.4 name rule, applied to
// key names inside a sunk value: any key whose lowercased name
// matches has its value replaced with [REDACTED:<kind>]. Same
// pattern and substring semantics as intercept.secretNameRe,
// minus the R1 card extensions (those cover request params, not
// sink values).
var sinkSecretNameRe = regexp.MustCompile(`token|secret|password|passwd|pwd|auth|session|csrf|api[_-]?key|private`)

// sinkPairRe finds key=value spans inside a sunk value (cookie
// strings, query strings, hash fragments, form bodies). The
// value stops at whitespace, ';' or '&' so separators survive
// the replacement.
var sinkPairRe = regexp.MustCompile(`([A-Za-z0-9._\-]+)=([^\s;&]*)`)

// sinkTokenValRe matches a token-shaped value: 8+ chars from the
// token alphabet (mirrors core.Redact's bearer token charset).
var sinkTokenValRe = regexp.MustCompile(`^[A-Za-z0-9._\-~+/=]{8,}$`)

// sinkBareTokenRe matches a bare token-shaped run: 20+ chars from
// the token alphabet. A run only becomes [REDACTED:token] when it
// also contains a digit — a pure-letter 20+ run is overwhelmingly
// an identifier or word, and redacting every one would gut the
// preview. See the residual class in the SourceSinkPair comment.
var sinkBareTokenRe = regexp.MustCompile(`[A-Za-z0-9._\-~+/=]{20,}`)

// sinkSecretKind maps a matched key name to its [REDACTED:<kind>]
// tag. Same mapping as intercept.secretKind (minus card).
func sinkSecretKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "password") || strings.Contains(lower, "passwd") || strings.Contains(lower, "pwd"):
		return "password"
	case strings.Contains(lower, "csrf"):
		return "csrf"
	case strings.Contains(lower, "session"):
		return "session"
	case strings.Contains(lower, "api") && strings.Contains(lower, "key"):
		return "api-key"
	case strings.Contains(lower, "auth"):
		return "auth"
	case strings.Contains(lower, "secret"):
		return "secret"
	case strings.Contains(lower, "private"):
		return "private"
	default:
		return "token"
	}
}

// redactSinkPairs redacts key=value spans inside a sunk value:
// the §2.4 name rule first; then, for a document.cookie value,
// EVERY pair (DESIGN §2.4: cookie values are never stored — the
// name is the evidence); then, for URL material (hash / search /
// full URL), any token-shaped value regardless of key (OAuth
// tokens travel under short keys like "tok" the name rule does
// not know). Non-secret pairs are left untouched — the preview
// keeps its evidence shape.
func redactSinkPairs(v, source string) string {
	return sinkPairRe.ReplaceAllStringFunc(v, func(m string) string {
		parts := strings.SplitN(m, "=", 2)
		key, val := parts[0], parts[1]
		if sinkSecretNameRe.MatchString(strings.ToLower(key)) {
			return key + "=[REDACTED:" + sinkSecretKind(key) + "]"
		}
		if source == "document.cookie" {
			return key + "=[REDACTED:cookie]"
		}
		if (source == "location.hash" || source == "location.search" || source == "document.URL") && sinkTokenValRe.MatchString(val) {
			return key + "=[REDACTED:token]"
		}
		return m
	})
}

// redactBareTokens replaces bare token-shaped runs (20+ chars
// from the token alphabet, containing a digit) with
// [REDACTED:token]. This is the backstop for a token sunk with
// no key, no Bearer prefix, and no cookie/hash context — e.g. a
// bearer token stored bare in localStorage and sunk into
// innerHTML.
func redactBareTokens(v string) string {
	return sinkBareTokenRe.ReplaceAllStringFunc(v, func(m string) string {
		if strings.ContainsAny(m, "0123456789") {
			return "[REDACTED:token]"
		}
		return m
	})
}

// redactSinkValue truncates the sunk preview to 120 chars and
// redacts it in layers: secret-named key=value pairs, cookie
// values, token-shaped hash/query values (redactSinkPairs),
// then the repo redactor (core.Redact — emails, Bearer tokens,
// api_key=, cookie: lines, phones), then bare token-shaped runs
// (redactBareTokens). The pre-fix version did only the
// truncation + core.Redact, which misses bare tokens and bare
// cookie strings entirely — a page sinking document.cookie or
// an OAuth hash into innerHTML wrote the live secret into
// sinks.jsonl verbatim (verifier Check 10). Layers are
// idempotent: re-redacting an already-redacted preview changes
// nothing.
func redactSinkValue(source, v string) string {
	if len(v) > 120 {
		v = v[:120] + "…(truncated)"
	}
	v = redactSinkPairs(v, source)
	v = core.Redact(v)
	v = redactBareTokens(v)
	return v
}

// isStaticSinkValue reports whether a sunk value is static page
// content rather than live tainted data, with the reason.
// JSON-LD structured data (a {"@context": "https://schema.org",
// ...} blob, or a <script type="application/ld+json"> block) is
// static by definition: the page embeds it, no user input flows
// through it. The detector's substring taint check cannot tell
// that apart from a real flow — the blob contains the canonical
// URL as its "@id", so every innerHTML assignment of the blob
// "contains" document.URL.
func isStaticSinkValue(v string) (bool, string) {
	if strings.Contains(v, `"@context"`) && strings.Contains(v, "schema.org") {
		return true, "JSON-LD schema.org blob (static structured data, not live tainted input)"
	}
	if strings.Contains(v, `type="application/ld+json"`) || strings.Contains(v, `type='application/ld+json'`) {
		return true, "JSON-LD script block (static structured data, not live tainted input)"
	}
	return false, ""
}

// sanitizeSinkPair applies the storage rules to a pair built by
// a caller that bypassed the tracker: fragment dropped, preview
// redacted. Idempotent — running it over an already-sanitized
// pair changes nothing. The writer calls this as its second
// gate (its dedup is already a second gate for callers that
// bypass the tracker).
func sanitizeSinkPair(p SourceSinkPair) SourceSinkPair {
	p.PageURL = stripSinkPageURL(p.PageURL)
	p.Value = redactSinkValue(p.Source, p.Value)
	if !p.StaticContent {
		if ok, reason := isStaticSinkValue(p.Value); ok {
			p.StaticContent = true
			p.StaticReason = reason
		}
	}
	return p
}

// sinkConsolePrefix is the marker the injected script prefixes
// every sink report with on the page console. The driver matches
// exactly this prefix; any other console output is ignored.
const sinkConsolePrefix = "[SHIKARI-SINK] "

// ParseSinkConsole parses one console line from the page. It
// returns (event, true) only for a well-formed sink report: the
// prefix, valid JSON, a known source, a known sink, and a
// non-empty page URL. Everything else is (zero, false) — the
// page's own console output never becomes a pair.
func ParseSinkConsole(line string) (SinkEvent, bool) {
	if !strings.HasPrefix(line, sinkConsolePrefix) {
		return SinkEvent{}, false
	}
	var raw struct {
		Source  string `json:"source"`
		Sink    string `json:"sink"`
		PageURL string `json:"page_url"`
		Value   string `json:"value"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, sinkConsolePrefix)), &raw); err != nil {
		return SinkEvent{}, false
	}
	if !sinkSources[raw.Source] || !domSinks[raw.Sink] || raw.PageURL == "" {
		return SinkEvent{}, false
	}
	return SinkEvent{Source: raw.Source, Sink: raw.Sink, PageURL: raw.PageURL, Value: raw.Value}, true
}

// sinkInstrumentationJS is injected into every document before
// any page script runs (page.AddScriptToEvaluateOnNewDocument).
// It wraps the DOM sinks and, at each sink call, checks whether
// the sunk string contains a value currently held by a tracked
// source (hash, URL, search, storage reads, last postMessage
// data). Only then does it console.log a "[SHIKARI-SINK]"
// report. A source that is read but never reaches a sink emits
// nothing — that is the point: a source with no sink is NOT
// recorded.
//
// Honest limit (v1, recorded in REPORT.md §4): the taint check
// is a substring match against the source values live at sink
// time, not a full taint-tracking engine — a value transformed
// (encoded, concatenated, sliced) before the sink is missed,
// and a coincidental substring is a false positive the triager
// must confirm by hand. The pair is a lead for R4-style
// confirmation, not a proven DOM XSS.
const sinkInstrumentationJS = `(function(){
  var SOURCES = {};
  function noteSource(name, value){
    if (typeof value === 'string' && value.length > 0) { SOURCES[name] = value; }
  }
  function tainted(s){
    if (typeof s !== 'string' || s.length === 0) { return null; }
    for (var name in SOURCES) {
      var v = SOURCES[name];
      if (v && v.length >= 4 && s.indexOf(v) !== -1) { return name; }
    }
    return null;
  }
  function report(sink, value, source){
    try {
      console.log('[SHIKARI-SINK] ' + JSON.stringify({source: source, sink: sink, page_url: location.href, value: String(value).slice(0, 200)}));
    } catch (e) { /* never break the page for a report */ }
  }
  function wrapSink(sink, fn){
    return function(){
      var arg = arguments.length > 0 ? arguments[0] : '';
      var src = tainted(arg);
      if (src) { report(sink, arg, src); }
      return fn.apply(this, arguments);
    };
  }
  try {
    noteSource('location.hash', location.hash);
    noteSource('document.URL', document.URL);
    noteSource('location.search', location.search);
    noteSource('document.cookie', document.cookie);
    try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); noteSource('localStorage', localStorage.getItem(k)); } } catch (e) {}
    try { for (var j = 0; j < sessionStorage.length; j++) { var k2 = sessionStorage.key(j); noteSource('sessionStorage', sessionStorage.getItem(k2)); } } catch (e) {}
    window.addEventListener('message', function(ev){ noteSource('postMessage', (typeof ev.data === 'string') ? ev.data : JSON.stringify(ev.data)); }, false);
    var origGetItem = Storage.prototype.getItem;
    Storage.prototype.getItem = function(k){
      var v = origGetItem.call(this, k);
      noteSource(this === localStorage ? 'localStorage' : 'sessionStorage', v);
      return v;
    };
    var innerDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (innerDesc && innerDesc.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', { set: wrapSink('innerHTML', innerDesc.set), get: innerDesc.get, configurable: true, enumerable: true });
    }
    var outerDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
    if (outerDesc && outerDesc.set) {
      Object.defineProperty(Element.prototype, 'outerHTML', { set: wrapSink('outerHTML', outerDesc.set), get: outerDesc.get, configurable: true, enumerable: true });
    }
    document.write = wrapSink('document.write', document.write.bind(document));
    document.writeln = wrapSink('document.writeln', document.writeln.bind(document));
    Element.prototype.insertAdjacentHTML = wrapSink('insertAdjacentHTML', Element.prototype.insertAdjacentHTML);
    window.eval = wrapSink('eval', window.eval);
    var origTimeout = window.setTimeout;
    window.setTimeout = function(fn, t){
      if (typeof fn === 'string') { var src = tainted(fn); if (src) { report('setTimeout', fn, src); } }
      return origTimeout.apply(this, arguments);
    };
    var origInterval = window.setInterval;
    window.setInterval = function(fn, t){
      if (typeof fn === 'string') { var src = tainted(fn); if (src) { report('setInterval', fn, src); } }
      return origInterval.apply(this, arguments);
    };
  } catch (e) { /* instrumentation must never break the page */ }
})();`

// FormatSinkPair renders one pair for summary.md (no value
// preview: the preview is evidence detail, it lives in
// sinks.jsonl, not in the human summary). A static-content pair
// is marked as a lead only, never a finding.
func FormatSinkPair(p SourceSinkPair) string {
	s := fmt.Sprintf("%s -> %s on %s", p.Source, p.Sink, p.PageURL)
	if p.StaticContent {
		s += " (static content — lead only, not a finding)"
	}
	return s
}
