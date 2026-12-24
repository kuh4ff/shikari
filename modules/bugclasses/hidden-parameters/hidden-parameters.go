// Package hiddenparams implements BC22: param names referenced
// in JS chunks that are not in the inventory. Info surface only —
// each name is a candidate probe point for a human, and sensitive
// names (otp/token/code) must never be probed by automation.
package hiddenparams

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC22", Slug: "hidden-parameters", Name: "Hidden Parameters",
		CWE: "CWE-200", Ceiling: "Info", Mode: "probe",
		Summary: "JS analysis: param names in JS chunks not present in inventory params/forms; each is a candidate probe point."}
}

// Receiver must be param-shaped: the old pattern accepted any
// .get("x") (Map/FormData/cache reads) except header/cookie
// receivers. Param names may carry hyphens (redirect-uri).
var getRe = regexp.MustCompile(`(?:([A-Za-z_$][A-Za-z0-9_$.]*)\.)?get\(\s*["']([A-Za-z_][A-Za-z0-9_-]*)["']\s*\)`)
var paramsRe = regexp.MustCompile(`(?i)\b(?:searchParams|queryParams|params)\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)`)

// Remaining-B: the canonical shape new URLSearchParams(location.search)
// .get("x") has a ")" receiver, so getRe rejected it (twin BC22 seed
// drift). Also a variable assigned from URLSearchParams is a param
// receiver whatever its name.
var urlSearchParamsGetRe = regexp.MustCompile(`URLSearchParams\s*\([^()]*\)\s*\.\s*get\(\s*["']([A-Za-z_][A-Za-z0-9_-]*)["']\s*\)`)
var urlSearchParamsVarRe = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+URLSearchParams\s*\(`)

func paramReceiver(recv string) bool {
	if recv == "" {
		return false // unknown receiver: Map/FormData noise
	}
	last := strings.ToLower(recv)
	if i := strings.LastIndex(last, "."); i >= 0 {
		last = last[i+1:]
	}
	switch last {
	case "searchparams", "queryparams", "params", "query", "urlsearchparams", "qs":
		return true
	}
	return strings.HasSuffix(last, "params")
}

func extractChunkParams(chunk string) []string {
	seen := map[string]bool{}
	for _, m := range urlSearchParamsGetRe.FindAllStringSubmatch(chunk, -1) {
		seen[m[1]] = true
	}
	uspVars := map[string]bool{}
	for _, m := range urlSearchParamsVarRe.FindAllStringSubmatch(chunk, -1) {
		uspVars[strings.ToLower(m[1])] = true
	}
	for _, m := range getRe.FindAllStringSubmatch(chunk, -1) {
		recv := strings.ToLower(m[1])
		if i := strings.LastIndex(recv, "."); i >= 0 {
			recv = recv[i+1:]
		}
		if !paramReceiver(m[1]) && !uspVars[recv] {
			continue
		}
		seen[m[2]] = true
	}
	for _, m := range paramsRe.FindAllStringSubmatch(chunk, -1) {
		if m[1] != "get" && m[1] != "has" && m[1] != "set" && m[1] != "delete" && m[1] != "append" && m[1] != "toString" {
			seen[m[1]] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func findHiddenParams(chunk string, known map[string]bool) []string {
	var out []string
	for _, p := range extractChunkParams(chunk) {
		if len(p) < 2 {
			continue // minified single-char names
		}
		if known[strings.ToLower(p)] {
			continue
		}
		out = append(out, p)
	}
	return out
}

// knownParams: case-insensitive, and includes JSON fields and
// query keys already present in inventory URLs (old: Params +
// form inputs only, case-sensitive — inventoried params were
// re-reported as hidden).
func knownParams(inv discovery.Inventory) map[string]bool {
	known := map[string]bool{}
	add := func(p string) { known[strings.ToLower(strings.TrimSpace(p))] = true }
	for _, ep := range inv.Endpoints {
		for _, p := range ep.Params {
			add(p)
		}
		for _, jf := range ep.JSONFields {
			add(jf)
		}
		for _, f := range ep.Forms {
			for _, in := range f.Inputs {
				add(in)
			}
		}
		if u, err := url.Parse(ep.URL); err == nil {
			for k := range u.Query() {
				add(k)
			}
		}
	}
	return known
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	known := knownParams(inv)
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	var out []core.Candidate
	n, total := 0, 0
	seen := map[string]bool{}
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, param := range findHiddenParams(chunks[chunkURL], known) {
			lk := strings.ToLower(param)
			if seen[lk] {
				continue // same param in many chunks = one note
			}
			seen[lk] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			u := spec.StripQueryFrag(chunkURL)
			note := "param: " + param + "; chunk: " + u + "; not in inventory params/forms/JSON fields"
			if spec.IsSensitiveAuthParam(param) {
				note += "; SENSITIVE name — automation must never probe it (one-time-code/lockout risk), human review only"
			}
			out = append(out, spec.Cand(spec.IDFor("BC22", n), "bc_hidden-parameters",
				"Hidden parameter: "+param, u, "Info", "Low",
				"A01:2021-Broken Access Control", "CWE-200", note))
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc22", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("bc22: no param in %d JS chunk(s) outside the inventory", len(chunks)))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	param := ""
	if idx := strings.Index(cd.Proof, "param: "); idx >= 0 {
		rest := cd.Proof[idx+len("param: "):]
		if semi := strings.Index(rest, ";"); semi >= 0 {
			param = strings.TrimSpace(rest[:semi])
		} else {
			param = strings.TrimSpace(rest)
		}
	}
	if param == "" {
		return false, "cannot rebuild probe: no param in candidate proof"
	}
	res, err := c.GetFull(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	for _, p := range extractChunkParams(res.Body) {
		if p == param {
			return true, "reproduced: param still present in chunk: " + param
		}
	}
	return false, "param no longer present in chunk on re-read"
}
