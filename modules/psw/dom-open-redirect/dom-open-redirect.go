// Package domredirect implements PSW09: DOM-based open
// redirection. Static analysis only - no navigation is performed.
//
// Batch13 (P161): taint flow (was same-line only: the real shape
// var u = params.get('next'); location.href = u was missed, while
// a minified line with an unrelated get('next') fired), word-
// boundary sink (relocation = / obj.location matched), validation
// suppression (startsWith('/')/allowlist/same-origin check on the
// statement was ignored), window.open sink + wider param names
// (returnUrl/redirect_uri/callback/goto), dedup + sorted chunks
// + cap/no-surface named, proof token-redacted.
package domredirect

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
		ID: "PSW09", Slug: "dom-open-redirect", Name: "DOM Open Redirection",
		CWE: "CWE-601", Ceiling: "Medium", Mode: "identify",
		Summary: "JS assigns location from URL input without validation; identification only \u2014 no navigation performed.",
	}
}

var (
	// Sink: location assignment / assign / replace / window.open.
	// \b + optional window. prefix; obj.location and relocation
	// do not match because the char before location must not be
	// a word char or dot (checked in code).
	locationAssignRe = regexp.MustCompile(`(?i)(?:window\.)?location(?:\.href)?\s*\+?=|(?:window\.)?location\.(assign|replace)\s*\(|window\.open\s*\(`)
	urlInputRe       = regexp.MustCompile(`(?i)location\.(search|hash)|URLSearchParams|searchParams\.get\s*\(|document\.referrer|\.get\s*\(\s*["'](next|return|returnurl|return_url|url|redirect|redirect_uri|target|continue|callback|goto|dest|destination)["']\s*\)`)
	assignRe         = regexp.MustCompile(`(?m)(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)`)
	validationRe     = regexp.MustCompile(`(?i)startsWith\s*\(\s*["']/|allowlist|allowedHosts|sameOrigin|isSafeUrl|validateRedirect|new\s+URL\([^)]*\)\.origin`)
)

func taintedVars(chunk string) map[string]bool {
	out := map[string]bool{}
	for _, m := range assignRe.FindAllStringSubmatch(chunk, -1) {
		if urlInputRe.MatchString(m[2]) {
			out[m[1]] = true
		}
	}
	return out
}

// detectDOMRedirect returns deduped sink statements.
func detectDOMRedirect(chunk string) []string {
	tainted := taintedVars(chunk)
	var out []string
	seen := map[string]bool{}
	// Statements: split on ; and newline (minified bundles are
	// one line; line-only analysis fired on unrelated code).
	stmts := strings.FieldsFunc(chunk, func(r rune) bool { return r == ';' || r == '\n' })
	for _, stmt := range stmts {
		loc := locationAssignRe.FindStringIndex(stmt)
		if loc == nil {
			continue
		}
		// Reject obj.location / relocation: char before the match
		// (skipping a window. prefix inside the match) must not be
		// a word char or dot.
		if loc[0] > 0 {
			prev := stmt[loc[0]-1]
			if prev == '.' || prev == '_' || prev == '$' ||
				prev >= 'a' && prev <= 'z' || prev >= 'A' && prev <= 'Z' || prev >= '0' && prev <= '9' {
				continue
			}
		}
		rhs := stmt[loc[1]:]
		if validationRe.MatchString(stmt) {
			continue
		}
		hit := urlInputRe.MatchString(rhs)
		if !hit {
			for v := range tainted {
				if regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\b`).MatchString(rhs) {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		desc := spec.TruncProof(stmt, 160)
		if seen[desc] {
			continue
		}
		seen[desc] = true
		out = append(out, desc)
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunks(c, inv, scope, 5)
	if len(chunks) == 0 {
		return nil, append(skips, "dom-open-redirect: no-surface (no in-scope JS chunk fetched; not a clean verdict)")
	}
	var out []core.Candidate
	n := 0
	total := 0
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, hit := range detectDOMRedirect(chunks[chunkURL]) {
			total++
			if len(out) >= 10 {
				continue
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("PSW09", n), "psw_dom-open-redirect",
				"DOM open redirection: location assigned from URL input (static, unproven)", chunkURL,
				"Info", "Low", "A01:2021-Broken Access Control", "CWE-601",
				"static: "+hit+"; identification only - no navigation performed, NOT redirect-oauth chain-eligible"))
		}
	}
	if total > len(out) {
		skips = append(skips, "dom-open-redirect: "+spec.Itoa(total)+" sinks found, "+spec.Itoa(len(out))+" minted (cap 10)")
	}
	if len(out) == 0 {
		skips = append(skips, "dom-open-redirect: no location assignment from URL input in JS chunks")
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
