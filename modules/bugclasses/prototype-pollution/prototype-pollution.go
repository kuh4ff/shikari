// Package protopollution implements BC33: static JS analysis for
// prototype-pollution sinks. Static surface only — exploitability
// (a polluted property reaching a security decision) is never
// claimed and no pollution payload is sent.
package protopollution

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC33", Slug: "prototype-pollution", Name: "Prototype Pollution",
		CWE: "CWE-1321", Ceiling: "Medium", Mode: "probe",
		Summary: "Static JS analysis: __proto__ / deep-merge sinks fed by URL/JSON input."}
}

// trunc caps a sink snippet and redacts long token-shaped runs
// a JS line may carry (evidence, not a secret carrier).
func trunc(s string, n int) string { return spec.TruncProof(s, n) }

// Untrusted-input markers, word-shaped: the old bare "params" /
// "query" / "fetch(" substrings fired on queryDefaults and any
// fetch anywhere on the line.
var untrustedRe = regexp.MustCompile(`JSON\.parse|location\.(search|hash|href)|URLSearchParams|searchParams|req\.body|request\.body|\bquery\b|\bparams\b`)

// Write-shaped __proto__ / constructor.prototype sinks. A bare
// __proto__ reference is usually a defensive blocklist
// (key === "__proto__") — the old hunter flagged the defence.
var (
	protoWriteRe = regexp.MustCompile(`(\[\s*["']__proto__["']\s*\]|\.__proto__)\s*=[^=]`)
	ctorProtoRe  = regexp.MustCompile(`(\[\s*["']constructor["']\s*\]\s*\[\s*["']prototype["']\s*\]|\.constructor\.prototype)\s*=[^=]`)
	mergeRe      = regexp.MustCompile(`Object\.assign|deepMerge|_\.merge|\.extend\(|\bmerge\(|_\.set\(|\bsetWith\(`)
)

func isFrameworkLine(s string) bool {
	for _, m := range []string{"TURBOPACK", "turbopack", "__NEXT_", "__webpack", "webpackJsonp"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// findPollutionSinks scans statement windows, not only lines:
// minified bundles are one line (old: one sink per line, later
// sinks masked) and formatted code splits merge( / JSON.parse
// across lines (old: missed). Windows are 400 chars around each
// sink token, deduped by kind+snippet.
func findPollutionSinks(chunk string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(kind, snippet string) {
		snippet = trunc(strings.Join(strings.Fields(snippet), " "), 160)
		key := kind + "|" + snippet
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, kind+": "+snippet)
	}
	window := func(idx int) string {
		lo := idx - 200
		if lo < 0 {
			lo = 0
		}
		hi := idx + 200
		if hi > len(chunk) {
			hi = len(chunk)
		}
		return chunk[lo:hi]
	}
	for _, m := range protoWriteRe.FindAllStringIndex(chunk, -1) {
		if isFrameworkLine(window(m[0])) {
			continue
		}
		add("__proto__ write", window(m[0]))
	}
	for _, m := range ctorProtoRe.FindAllStringIndex(chunk, -1) {
		if isFrameworkLine(window(m[0])) {
			continue
		}
		add("constructor.prototype write", window(m[0]))
	}
	for _, m := range mergeRe.FindAllStringIndex(chunk, -1) {
		w := window(m[0])
		if isFrameworkLine(w) || !untrustedRe.MatchString(w) {
			continue
		}
		add("merge/assign fed by untrusted input", w)
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	var out []core.Candidate
	n, total := 0, 0
	seen := map[string]bool{}
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, sink := range findPollutionSinks(chunks[chunkURL]) {
			if seen[sink] {
				continue
			}
			seen[sink] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			u := spec.StripQueryFrag(chunkURL)
			out = append(out, spec.Cand(spec.IDFor("BC33", n), "bc_prototype-pollution",
				"Prototype pollution sink (static)", u, "Low", "Low",
				"A03:2021-Injection", "CWE-1321",
				"sink: "+sink+"; chunk: "+u+"; static surface only — pollution and impact unproven, no payload sent"))
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc33", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("bc33: no __proto__/constructor.prototype write or untrusted-fed merge sink in %d JS chunk(s)", len(chunks)))
	}
	return out, skips
}

// Reconfirm requires the SAME sink kind, not any sink in the chunk.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.GetFull(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	kind := ""
	if i := strings.Index(cd.Proof, "sink: "); i >= 0 {
		rest := cd.Proof[i+len("sink: "):]
		if j := strings.Index(rest, ":"); j >= 0 {
			kind = rest[:j]
		}
	}
	for _, s := range findPollutionSinks(res.Body) {
		if kind == "" || strings.HasPrefix(s, kind+":") {
			return true, "reproduced: " + s
		}
	}
	return false, "no " + kind + " sink in chunk on re-read"
}
