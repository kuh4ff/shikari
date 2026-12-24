// Package pathtraversal implements the BC08 client-side path
// traversal hunter: static JS analysis of route/user params flowing
// into fetch()/XHR URLs by concatenation without encoding.
//
// Batch13 (P154): a static sink is NOT proven traversal, so
// candidates are Info (was Low, the only static hunter minting
// above Info); source detection is taint-based (was: any ${} or
// the substrings params/search/route anywhere on the line, and
// bare open( matched window.open/modal opens); the concat must be
// in the fetch call's first argument (was: anywhere on the line,
// incl. body options, and one encodeURIComponent anywhere on a
// minified line suppressed every sink); deterministic sorted
// chunks, dedup, cap truncation and no-JS-surface named (was map
// order + silent cap + "no flow" when there was no JS at all).
package pathtraversal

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
		ID: "BC08", Slug: "client-side-path-traversal", Name: "Client-Side Path Traversal",
		CWE: "CWE-73", Ceiling: "Low", Mode: "probe",
		Summary: "Static JS analysis: route param flows into fetch()/XHR URL via concatenation without encoding.",
	}
}

// fetchCallRe finds URL-fetching calls. Bare open( is excluded:
// window.open and modal .open() are not XHR; xhr.open("GET", ...)
// is matched by its method-string shape.
var fetchCallRe = regexp.MustCompile(`(?i)\b(fetch|axios\.(get|post|put|delete|patch|request)|\$\.(get|post|ajax)|new\s+Request)\s*\(|\.open\s*\(\s*["'](GET|POST|PUT|DELETE|PATCH|HEAD)["']\s*,`)

// sourceRe matches user/route-controlled value sources as code
// shapes, not bare substrings (searchBox, routeName are not sources).
var sourceRe = regexp.MustCompile(`(?i)location\.(search|hash|pathname|href)|URLSearchParams|searchParams\.get\s*\(|match\.params|useParams\s*\(|params\.[A-Za-z_$]|route\.(params|query|slug|id)|query\.[A-Za-z_$]|\.get\s*\(\s*["'][A-Za-z0-9_\-]+["']\s*\)`)

func isFrameworkLine(s string) bool {
	for _, m := range []string{"TURBOPACK", "turbopack", "__NEXT_", "__webpack", "webpackJsonp"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// taintedVars collects variables assigned from a source expression:
// const q = new URLSearchParams(location.search).get("f");
// const { id } = useParams();
var assignRe = regexp.MustCompile(`(?m)(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)`)
var destructureRe = regexp.MustCompile(`(?m)(?:var|let|const)\s*\{\s*([^}]+)\}\s*=\s*([^;\n]+)`)

func taintedVars(chunk string) map[string]bool {
	out := map[string]bool{}
	for _, m := range assignRe.FindAllStringSubmatch(chunk, -1) {
		if sourceRe.MatchString(m[2]) {
			out[m[1]] = true
		}
	}
	for _, m := range destructureRe.FindAllStringSubmatch(chunk, -1) {
		if !sourceRe.MatchString(m[2]) {
			continue
		}
		for _, name := range strings.Split(m[1], ",") {
			name = strings.TrimSpace(strings.Split(name, ":")[0])
			name = strings.TrimSpace(strings.Split(name, "=")[0])
			if name != "" {
				out[name] = true
			}
		}
	}
	return out
}

// firstArg extracts the first argument of the call whose '(' is at
// openIdx (balanced, quote-aware, capped).
func firstArg(s string, openIdx int) string {
	depth := 0
	var quote byte
	for i := openIdx; i < len(s) && i < openIdx+600; i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			quote = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		case ',':
			if depth == 1 {
				return s[openIdx+1 : i]
			}
		}
	}
	end := openIdx + 600
	if end > len(s) {
		end = len(s)
	}
	return s[openIdx+1 : end]
}

// argHasSource reports whether the URL argument concatenates /
// interpolates a source or a tainted variable.
func argHasSource(arg string, tainted map[string]bool) bool {
	if sourceRe.MatchString(arg) {
		return true
	}
	for v := range tainted {
		if regexp.MustCompile(`(\+\s*|\$\{\s*)` + regexp.QuoteMeta(v) + `\b`).MatchString(arg) {
			return true
		}
	}
	return false
}

// findPathTraversalSinks returns deduped sink descriptions.
func findPathTraversalSinks(chunk string) []string {
	tainted := taintedVars(chunk)
	var out []string
	seen := map[string]bool{}
	for _, loc := range fetchCallRe.FindAllStringIndex(chunk, -1) {
		// Statement context for the framework check: the call's line.
		lineStart := strings.LastIndex(chunk[:loc[0]], "\n") + 1
		lineEnd := strings.Index(chunk[loc[0]:], "\n")
		line := chunk[lineStart:]
		if lineEnd >= 0 {
			line = chunk[lineStart : loc[0]+lineEnd]
		}
		if isFrameworkLine(line) {
			continue
		}
		openIdx := strings.Index(chunk[loc[0]:loc[1]], "(")
		if openIdx < 0 {
			continue
		}
		arg := firstArg(chunk, loc[0]+openIdx)
		// For xhr.open("GET", url) the URL is the second argument;
		// firstArg returned the method string, so re-extract after it.
		if strings.Contains(strings.ToLower(chunk[loc[0]:loc[1]]), ".open") {
			rest := chunk[loc[0]+openIdx+1:]
			if comma := strings.Index(rest, ","); comma >= 0 {
				arg = firstArg(chunk, loc[0]+openIdx+1+comma)
				// firstArg expects '('; emulate by scanning manually:
				arg = secondArg(chunk, loc[0]+openIdx)
			}
		}
		if strings.Contains(arg, "encodeURIComponent") || strings.Contains(arg, "encodeURI(") {
			continue
		}
		hasConcat := strings.Contains(arg, "+") || strings.Contains(arg, "${")
		if !hasConcat || !argHasSource(arg, tainted) {
			continue
		}
		desc := "fetch/XHR URL built by concatenation without encoding: " + spec.TruncProof(strings.TrimSpace(chunk[loc[0]:loc[0]+openIdx])+"("+arg+")", 160)
		if seen[desc] {
			continue
		}
		seen[desc] = true
		out = append(out, desc)
	}
	return out
}

// secondArg returns the second argument text of the call at openIdx.
func secondArg(s string, openIdx int) string {
	depth := 0
	var quote byte
	comma := -1
	for i := openIdx; i < len(s) && i < openIdx+800; i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			quote = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				if comma < 0 {
					return ""
				}
				return s[comma+1 : i]
			}
		case ',':
			if depth == 1 {
				if comma < 0 {
					comma = i
				} else {
					return s[comma+1 : i]
				}
			}
		}
	}
	return ""
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunks(c, inv, scope, 5)
	if len(chunks) == 0 {
		return nil, append(skips, "client-side-path-traversal: no-surface (no in-scope JS chunk fetched; not a clean verdict)")
	}
	var out []core.Candidate
	n := 0
	total := 0
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, sink := range findPathTraversalSinks(chunks[chunkURL]) {
			total++
			if len(out) >= 10 {
				continue
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC08", n), "bc_client-side-path-traversal",
				"Client-side path traversal sink (static, unproven)", chunkURL, "Info", "Low",
				"A01:2021-Broken Access Control", "CWE-73",
				"sink: "+sink+"; chunk: "+chunkURL+"; static evidence only - traversal not proven, manual browser check with ../ in the route param on own session"))
		}
	}
	if total > len(out) {
		skips = append(skips, "client-side-path-traversal: "+spec.Itoa(total)+" sinks found, "+spec.Itoa(len(out))+" minted (cap 10)")
	}
	if len(out) == 0 {
		skips = append(skips, "client-side-path-traversal: no unencoded param-to-URL flow in JS chunks")
	}
	return out, skips
}

// Reconfirm re-reads the chunk and checks the SAME sink (recorded
// in proof) is still present, not merely any sink.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.GetFull(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	sinks := findPathTraversalSinks(res.Body)
	want := ""
	if i := strings.Index(cd.Proof, "sink: "); i >= 0 {
		rest := cd.Proof[i+len("sink: "):]
		if j := strings.Index(rest, "; chunk:"); j >= 0 {
			want = rest[:j]
		}
	}
	for _, s := range sinks {
		if want == "" || s == want {
			return true, "reproduced: " + s
		}
	}
	return false, "recorded path-traversal sink not in chunk on re-read"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
