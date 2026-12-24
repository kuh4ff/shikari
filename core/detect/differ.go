// Package detect is the R4 differential + blind detection engine
// (DESIGN.md §6). It replaces single-signal proof (reflection /
// magic-payload-hash / status code) with baseline-vs-mutant
// diffing, multi-sample timing statistics, response-context
// awareness, stored-payload tracking, hidden-parameter discovery,
// and OAST confirmation — all behind the two-independent-signal
// rule in confirm.go. No finding is promoted on one signal.
//
// differ.go builds on core/diff.go ComputeDiff: it normalises
// both responses first (§6.3.1), calls ComputeDiff for the
// word-level diff, and runs a byte-level diff ONLY when the word
// diff finds nothing (Burp Comparer pattern — byte diff is
// expensive and is the exception, not the default). It never
// reimplements word/byte diffing from scratch (DESIGN §14).
package detect

import (
	"net/http"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
)

// SameSimilarityThreshold is the token-set Jaccard similarity at
// or above which two normalised bodies count as "same" (DESIGN
// §6.8 Q-R4-3, default 0.95). It is a named constant, not a
// literal, so a tuning change is one edit + a design note.
const SameSimilarityThreshold = 0.95

// MaxDifferingWords caps the differing tokens named in a diff
// record. The diff carries a summary (counts + first N tokens),
// never the full bodies (§2.3).
const MaxDifferingWords = 10

// normalisationRule is one entry of the fixed §6.3.1
// normalisation list: what is stripped before any comparison, and
// why. The list is in-code and printed by --dry-run so the
// operator can see what is ignored. Adding a pattern needs a
// design note, not a silent edit — an over-broad normalisation
// hides real diffs.
//
// Known over-normalisation, stated here rather than hidden: a
// 10-digit number that is really an order ID (not an epoch) is
// stripped, and a UUID that is itself the changed datum (e.g. an
// object ID that differs between baseline and mutant) is stripped
// too. Both are the DESIGN §6.3.1 list as written; the differ
// trades those two blind spots for noise immunity on timestamps,
// CSRF tokens, nonces and request IDs, which change on every
// response of any real app.
type normalisationRule struct {
	name        string
	description string
	re          *regexp.Regexp
	replacement string
}

var normalisationRules = []normalisationRule{
	{
		name:        "iso8601-timestamp",
		description: "ISO-8601 timestamps (2026-12-01T19:00:00Z, with optional fraction / offset)",
		re:          regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`),
		replacement: "<timestamp>",
	},
	{
		name:        "epoch-13",
		description: "13-digit epoch milliseconds",
		re:          regexp.MustCompile(`\b\d{13}\b`),
		replacement: "<epoch>",
	},
	{
		name:        "epoch-10",
		description: "10-digit epoch seconds",
		re:          regexp.MustCompile(`\b\d{10}\b`),
		replacement: "<epoch>",
	},
	{
		name:        "uuid",
		description: "UUIDs (any version/variant shape — a UUID that changes per response is noise; a stable UUID normalises identically on both sides)",
		re:          regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`),
		replacement: "<uuid>",
	},
	{
		name:        "csrf-token-nonce-json",
		description: "csrf / _token / nonce values in JSON bodies (\"csrf_token\": \"...\")",
		re:          regexp.MustCompile(`("(?:csrf|_token|nonce|request[-_]?id|session[-_]?id)"\s*:\s*")[^"]*(")`),
		replacement: `${1}<redacted>${2}`,
	},
	{
		name:        "csrf-token-nonce-form",
		description: "csrf / _token / nonce / request-id / session-id values in query strings and form bodies (name=value)",
		re:          regexp.MustCompile(`((?:csrf|_token|nonce|request[-_]?id|session[-_]?id)=)[^&\s"]*`),
		replacement: `${1}<redacted>`,
	},
	{
		name:        "csrf-token-nonce-html",
		description: "csrf / _token / nonce values in HTML hidden inputs (name=\"...\" value=\"...\")",
		re:          regexp.MustCompile(`(name="(?:csrf|_token|nonce)"[^>]*value=")[^"]*(")`),
		replacement: `${1}<redacted>${2}`,
	},
}

// NormalisationList returns the fixed §6.3.1 list as printable
// lines (name + description), for --dry-run output.
func NormalisationList() []string {
	out := make([]string, 0, len(normalisationRules)+2)
	for _, r := range normalisationRules {
		out = append(out, r.name+": "+r.description)
	}
	out = append(out, "set-cookie: Set-Cookie header values are replaced (names kept, values never compared)")
	out = append(out, "date-header: Date / X-Request-Id / Request-Id headers are dropped before comparison")
	return out
}

// NormalizeBody applies the §6.3.1 list to one response body.
func NormalizeBody(body string) string {
	for _, r := range normalisationRules {
		body = r.re.ReplaceAllString(body, r.replacement)
	}
	return body
}

// NormalizeHeaders applies the §6.3.1 header rules: Set-Cookie
// values replaced (header names kept), Date / X-Request-Id /
// Request-Id headers dropped. Returns a copy; the input is
// untouched.
func NormalizeHeaders(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vs := range h {
		lk := strings.ToLower(k)
		switch lk {
		case "date", "x-request-id", "request-id":
			continue
		case "set-cookie":
			replaced := make([]string, len(vs))
			for i := range vs {
				replaced[i] = "<cookie>"
			}
			out[k] = replaced
		default:
			cp := make([]string, len(vs))
			copy(cp, vs)
			out[k] = cp
		}
	}
	return out
}

// NormalizeResult returns a copy of r with the §6.3.1 list
// applied to the body and headers. BodyLength follows the
// normalised body (LengthA/LengthB in the diff are post-
// normalisation lengths, §2.3).
func NormalizeResult(r *core.Result) *core.Result {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Body = NormalizeBody(r.Body)
	cp.Headers = NormalizeHeaders(r.Headers)
	cp.BodyLength = len(cp.Body)
	return &cp
}

// tokenSet splits a normalised body into a set of lowercase
// alphanumeric tokens for the Jaccard similarity.
func tokenSet(body string) map[string]bool {
	set := map[string]bool{}
	for _, tok := range strings.FieldsFunc(body, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		set[strings.ToLower(tok)] = true
	}
	return set
}

// JaccardSimilarity is the token-set Jaccard index of two
// normalised bodies: |A∩B| / |A∪B|. Two empty bodies score 1.0;
// one empty body scores 0.0.
func JaccardSimilarity(a, b string) float64 {
	sa, sb := tokenSet(a), tokenSet(b)
	if len(sa) == 0 && len(sb) == 0 {
		return 1.0
	}
	if len(sa) == 0 || len(sb) == 0 {
		return 0.0
	}
	inter := 0
	for tok := range sa {
		if sb[tok] {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	return float64(inter) / float64(union)
}

// ByteDiff is the byte-level fallback: it is computed ONLY when
// the word diff found nothing but the normalised bodies still
// differ (e.g. the same lines in a different order —
// ComputeDiff is line-set based and cannot see order). Offset is
// the first differing byte; LengthA/LengthB are the normalised
// body lengths.
type ByteDiff struct {
	Offset  int
	LengthA int
	LengthB int
}

// DiffResult is one baseline-vs-mutant comparison.
type DiffResult struct {
	Verdict        string // "same" | "differs"
	Similarity     float64
	WordDiff       core.Diff
	DifferingWords []string // first <= MaxDifferingWords differing tokens, redacted, truncated
	ByteDiff       *ByteDiff
	HeaderDiff     []string // header names whose normalised values differ (names only)
	StatusChanged  bool
}

// differingWords names the tokens that differ between the added
// and removed lines of a ComputeDiff: tokens present on one side
// only, sorted, capped at MaxDifferingWords. A token longer than
// 64 chars is truncated (never a full token/secret in the diff).
func differingWords(d core.Diff) []string {
	added, removed := map[string]bool{}, map[string]bool{}
	for _, ln := range d.AddedLines {
		for tok := range tokenSet(ln) {
			added[tok] = true
		}
	}
	for _, ln := range d.RemovedLines {
		for tok := range tokenSet(ln) {
			removed[tok] = true
		}
	}
	var out []string
	for tok := range added {
		if !removed[tok] {
			out = append(out, tok)
		}
	}
	for tok := range removed {
		if !added[tok] {
			out = append(out, tok)
		}
	}
	sort.Strings(out)
	if len(out) > MaxDifferingWords {
		out = out[:MaxDifferingWords]
	}
	for i, tok := range out {
		out[i] = core.Redact(truncateToken(tok))
	}
	return out
}

func truncateToken(tok string) string {
	if len(tok) > 64 {
		return tok[:64] + "…(truncated)"
	}
	return tok
}

// firstByteDiff finds the first differing byte offset of two
// strings that are known to differ.
func firstByteDiff(a, b string) *ByteDiff {
	d := &ByteDiff{LengthA: len(a), LengthB: len(b)}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			d.Offset = i
			return d
		}
	}
	d.Offset = n
	return d
}

// Compare normalises both responses (§6.3.1), diffs them word-
// first via core.ComputeDiff, and runs the byte-level diff ONLY
// when the word diff found nothing but the normalised bodies
// still differ. Verdict "same" requires all of: no status change,
// no added/removed lines, no byte diff, and similarity at or
// above SameSimilarityThreshold. Anything else is "differs" —
// including a single differing data word, which is named in
// DifferingWords. Bodies are never copied into the result.
func Compare(a, b *core.Result) DiffResult {
	na, nb := NormalizeResult(a), NormalizeResult(b)
	wordDiff := core.ComputeDiff(na, nb)
	res := DiffResult{
		Similarity:    JaccardSimilarity(na.Body, nb.Body),
		WordDiff:      wordDiff,
		StatusChanged: wordDiff.StatusChanged,
	}
	res.DifferingWords = differingWords(wordDiff)
	// Header diff: names only, on normalised headers.
	seen := map[string]bool{}
	for k, va := range na.Headers {
		seen[k] = true
		vb, ok := nb.Headers[k]
		if !ok || strings.Join(va, "\x00") != strings.Join(vb, "\x00") {
			res.HeaderDiff = append(res.HeaderDiff, k)
		}
	}
	for k := range nb.Headers {
		if !seen[k] {
			res.HeaderDiff = append(res.HeaderDiff, k)
		}
	}
	sort.Strings(res.HeaderDiff)
	// Byte diff only when words found nothing.
	if len(wordDiff.AddedLines) == 0 && len(wordDiff.RemovedLines) == 0 && na.Body != nb.Body {
		res.ByteDiff = firstByteDiff(na.Body, nb.Body)
	}
	res.Verdict = "same"
	if wordDiff.StatusChanged ||
		len(wordDiff.AddedLines) > 0 || len(wordDiff.RemovedLines) > 0 ||
		res.ByteDiff != nil ||
		res.Similarity < SameSimilarityThreshold {
		res.Verdict = "differs"
	}
	return res
}
