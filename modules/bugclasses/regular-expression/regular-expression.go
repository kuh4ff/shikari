// Package regex implements BC34: regular expression denial of
// service (CWE-1333). IDENTIFY ONLY, severity Info. NO timing
// flood and no long-input probe is ever sent.
//
// Batch13 (P163): division guard (a / b + c / d matched as a
// regex literal), alternation and {n,} nested shapes added
// ((a|aa)+, (a+){2,} were missed), escaped user RegExp
// suppressed (new RegExp(escapeRegExp(q)) fired), tainted-var
// RegExp, global dedup + sorted chunks + cap/no-surface named
// (same pattern in 5 chunks filled the cap), pattern capped in
// proof. A pattern alone is not proven ReDoS - Info only.
package regex

import (
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC34", Slug: "regular-expression", Name: "Regular Expression",
		CWE: "CWE-1333", Ceiling: "Low", Mode: "identify",
		Summary: "Identify only: user-controlled RegExp / nested-quantifier patterns in JS; no timing probe.",
	}
}

var regexLiteralRe = regexp.MustCompile(`/((?:[^/\n\\]|\\.){1,120})/[gimsuy]*`)

// nestedQuantifierRe: quantified group whose body carries a
// quantifier or alternation: (a+)+, (.*)*, (\w+)+, (a|aa)+,
// (a+){2,}.
var nestedQuantifierRe = regexp.MustCompile(`\([^()]*[+*|][^()]*\)(?:[+*]|\{\d+,\d*\})`)

var userRegExpRe = regexp.MustCompile(`new RegExp\(([^)]*(?:location\.search|location\.href|URLSearchParams|searchParams|params|query|userInput)[^)]*)\)`)
var anyRegExpRe = regexp.MustCompile(`new RegExp\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)`)
var assignRe = regexp.MustCompile(`(?m)(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)`)
var escapeRe = regexp.MustCompile(`(?i)escapeRegExp|RegExp\.escape|escapeRegex|sanitize`)

type riskyRegex struct {
	kind    string
	pattern string
}

// isDivision: a / preceded by an identifier, digit, ), or ] is
// division, not a regex literal start.
func isDivision(body string, slashIdx int) bool {
	for i := slashIdx - 1; i >= 0; i-- {
		ch := body[i]
		if ch == ' ' || ch == '\t' {
			continue
		}
		return ch == ')' || ch == ']' || ch == '_' || ch == '$' ||
			ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
	}
	return false
}

func findRiskyRegex(body string) []riskyRegex {
	var out []riskyRegex
	seen := map[string]bool{}
	add := func(kind, pat string) {
		pat = spec.TruncProof(pat, 80)
		k := kind + "|" + pat
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, riskyRegex{kind: kind, pattern: pat})
	}
	for _, loc := range regexLiteralRe.FindAllStringIndex(body, -1) {
		if isDivision(body, loc[0]) {
			continue
		}
		lit := body[loc[0]:loc[1]]
		if m := nestedQuantifierRe.FindString(lit); m != "" {
			add("nested-quantifier", m)
		}
	}
	for _, m := range userRegExpRe.FindAllStringSubmatch(body, -1) {
		if escapeRe.MatchString(m[1]) {
			continue
		}
		add("user-controlled-regexp", m[0])
	}
	// Tainted variable: const q = params.get(...); new RegExp(q)
	tainted := map[string]bool{}
	for _, m := range assignRe.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[2], "URLSearchParams") || strings.Contains(m[2], "location.search") ||
			strings.Contains(m[2], "searchParams") || strings.Contains(m[2], ".get(") {
			tainted[m[1]] = true
		}
	}
	for _, m := range anyRegExpRe.FindAllStringSubmatch(body, -1) {
		if tainted[m[1]] {
			add("user-controlled-regexp", m[0])
		}
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunks(c, inv, scope, 5)
	if len(chunks) == 0 {
		return nil, append(skips, "regular-expression: no-surface (no in-scope JS chunk fetched; not a clean verdict)")
	}
	var out []core.Candidate
	n := 0
	total := 0
	seenGlobal := map[string]bool{}
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, r := range findRiskyRegex(chunks[chunkURL]) {
			key := r.kind + "|" + r.pattern
			if seenGlobal[key] {
				continue
			}
			seenGlobal[key] = true
			total++
			if len(out) >= 5 {
				continue
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC34", n), "bc_regular-expression",
				"Risky regex pattern ("+r.kind+": "+r.pattern+") (identify only)", chunkURL,
				"Info", "Low", "OWASP:2025 A04", "CWE-1333",
				"identification only - static pattern "+r.pattern+" in "+chunkURL+"; pattern alone is not proven ReDoS; no timing probe sent"))
		}
	}
	if total > len(out) {
		skips = append(skips, "regular-expression: "+spec.Itoa(total)+" distinct patterns, "+spec.Itoa(len(out))+" minted (cap 5)")
	}
	if len(out) == 0 {
		skips = append(skips, "no nested-quantifier or user-controlled RegExp patterns in scanned JS chunks")
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
