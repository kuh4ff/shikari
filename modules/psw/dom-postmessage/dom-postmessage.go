// Package postmessage implements PSW08: DOM-based web message
// manipulation without an origin check (PortSwigger: DOM-based
// vulnerabilities / Web messages). Static analysis only: no
// message is ever sent and no handler is ever invoked.
//
// Remaining-B: the handler is RESOLVED (inline body brace-matched,
// or named-function lookup in the chunk) and the check is an
// event.origin COMPARISON inside handler scope - the old 600-char
// window substring search let "originalPrice" suppress a real
// unchecked listener and flagged checked handlers by reference.
// Checks are graded none / weak (includes/endsWith/regex) /
// strict allowlist equality; candidates tier by sink in handler
// (eval/innerHTML/location/fetch-action vs log/ignore);
// onmessage registrations included; dedup by handler hash.
package postmessage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW08.
type Hunter struct{}

// Meta returns the PSW08 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW08", Slug: "dom-postmessage", Name: "DOM Web Message Without Origin Check",
		CWE: "CWE-346", Ceiling: "Medium", Mode: "identify",
		Summary: "JS message listener whose resolved handler never compares event.origin; identification only - no message is sent.",
	}
}

var (
	listenerRe   = regexp.MustCompile("addEventListener\\(\\s*[\"'`]message[\"'`]\\s*,\\s*")
	onmessageRe  = regexp.MustCompile(`\.onmessage\s*=\s*`)
	originCmpRe  = regexp.MustCompile(`\.origin\s*(===|!==|==|!=)|\borigin\s*(===|!==|==|!=)\s*["']|["'][^"']*["']\s*(===|!==|==|!=)\s*\w*\.?origin\b`)
	originWeakRe = regexp.MustCompile(`\.origin\s*\.\s*(includes|endsWith|startsWith|match|indexOf)\s*\(`)
	sinkRe       = regexp.MustCompile(`\b(eval|innerHTML|outerHTML|document\.write|location\s*=|location\.href\s*=|insertAdjacentHTML|srcdoc|fetch\s*\(|\.html\s*\()`)
	identRe      = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
)

// braceBody returns the {...} body starting at or after idx.
// Batch16: string/comment aware - a "}" inside a string literal
// used to truncate the handler and hide its origin check (or its
// sink), grading a checked handler unchecked.
func braceBody(s string, idx int) string {
	start := strings.Index(s[idx:], "{")
	if start < 0 {
		return ""
	}
	start += idx
	depth := 0
	var quote byte
	for i := start; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return s[start:]
}

// resolveHandler returns handler body text for a registration at
// the end of the matched prefix (inline function/arrow or name).
// Batch16: arrow EXPRESSION bodies (e => el.innerHTML = e.data)
// have no braces - the old code brace-matched into the NEXT
// unrelated block and graded that. Member handlers (obj.onMsg)
// resolve by their final name.
func resolveHandler(chunk string, at int) string {
	rest := chunk[at:]
	trimmed := strings.TrimLeft(rest, " \t\n")
	if i := strings.Index(trimmed, "=>"); i >= 0 && i < 80 {
		after := strings.TrimLeft(trimmed[i+2:], " \t\n")
		if !strings.HasPrefix(after, "{") {
			// Expression body: up to the registration's closing
			// paren/semicolon at depth 0 (bounded scan).
			end := len(after)
			depth := 0
			for j := 0; j < len(after) && j < 600; j++ {
				switch after[j] {
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					if depth == 0 {
						end = j
						j = len(after)
					} else {
						depth--
					}
				case ';':
					if depth == 0 {
						end = j
						j = len(after)
					}
				}
			}
			return after[:end]
		}
	}
	if strings.HasPrefix(trimmed, "function") || strings.HasPrefix(trimmed, "(") ||
		strings.HasPrefix(trimmed, "async") {
		return braceBody(chunk, at)
	}
	if m := identRe.FindString(trimmed); m != "" {
		name := m
		// obj.onMsg / this.onMsg: resolve the final member name.
		if strings.HasPrefix(trimmed[len(m):], ".") {
			if m2 := identRe.FindString(trimmed[len(m)+1:]); m2 != "" {
				name = m2
			}
		}
		for _, pat := range []string{"function " + name, name + " =", name + "=", "const " + name, "let " + name, "var " + name, name + "(", name + ":"} {
			if i := strings.Index(chunk, pat); i >= 0 {
				if body := braceBody(chunk, i); body != "" {
					return body
				}
			}
		}
		return "" // unresolved: cannot judge, never flag blind
	}
	return braceBody(chunk, at)
}

type pmHit struct {
	snippet, grade, sink, hash string
	sinkFed                    bool
}

var (
	allowlistRe = regexp.MustCompile(`\.(includes|has|indexOf)\s*\(\s*\w*\.?origin\b`)
	helperRe    = regexp.MustCompile(`(?i)\b(isTrusted|trustedOrigin|validOrigin|checkOrigin|verifyOrigin|allowedOrigin)\w*\s*\(`)
	sourceRe    = regexp.MustCompile(`\.source\s*(===|!==|==|!=)`)
	dataRe      = regexp.MustCompile(`\.data\b|\bdata\s*[,})]`)
	secretishRe = regexp.MustCompile(`(?i)(token|secret|key|password|auth)(["'\s:=]+)[A-Za-z0-9._~+/=-]{8,}`)
)

func redactSnippet(sn string) string {
	return secretishRe.ReplaceAllString(sn, "$1$2<redacted>")
}

func detectPostMessageHits(chunk string) []pmHit {
	var out []pmHit
	seen := map[string]bool{}
	type reg struct{ start, end int }
	var regs []reg
	for _, loc := range listenerRe.FindAllStringIndex(chunk, -1) {
		regs = append(regs, reg{loc[0], loc[1]})
	}
	for _, loc := range onmessageRe.FindAllStringIndex(chunk, -1) {
		// Batch16: ws.onmessage / worker.onmessage / socket.onmessage
		// are NOT window message handlers (no origin exists there) -
		// flagging them was a false positive. Only window/self/bare.
		before := chunk[:loc[0]]
		recv := ""
		for i := len(before) - 1; i >= 0; i-- {
			c := before[i]
			if c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				recv = string(c) + recv
			} else {
				break
			}
		}
		if recv != "" && recv != "window" && recv != "self" && recv != "globalThis" {
			continue
		}
		regs = append(regs, reg{loc[0], loc[1]})
	}
	for _, loc := range regs {
		body := resolveHandler(chunk, loc.end)
		if body == "" {
			continue
		}
		sum := sha256.Sum256([]byte(body))
		h := hex.EncodeToString(sum[:8])
		if seen[h] {
			continue
		}
		seen[h] = true
		if originCmpRe.MatchString(body) || allowlistRe.MatchString(body) || helperRe.MatchString(body) {
			continue // strict comparison / allowlist / trusted-origin helper
		}
		grade := "none"
		if m := originWeakRe.FindString(body); m != "" {
			grade = "weak (includes/endsWith origin check - bypassable shapes exist)"
			if strings.Contains(m, "endsWith") && strings.Contains(body, `endsWith(".`) {
				grade = "weak-dot-anchored (endsWith with leading dot - narrower bypass)"
			}
		}
		if sourceRe.MatchString(body) && grade == "none" {
			grade = "source-only (event.source compared, origin not checked)"
		}
		sink := "no dangerous sink in handler"
		sinkFed := false
		if m := sinkRe.FindStringIndex(body); m != nil {
			sink = "sink in handler: " + strings.TrimSpace(body[m[0]:m[1]])
			// Sink fed by message data? Look at the sink statement.
			stmt := body[m[0]:]
			if i := strings.Index(stmt, ";"); i >= 0 {
				stmt = stmt[:i]
			}
			sinkFed = dataRe.MatchString(stmt)
			if sinkFed {
				sink += " fed by message data"
			} else {
				sink += " (not visibly fed by message data)"
			}
		}
		out = append(out, pmHit{snippet: redactSnippet(trunc(strings.TrimSpace(chunk[loc.start:min(len(chunk), loc.start+160)]), 160)), grade: grade, sink: sink, hash: h, sinkFed: sinkFed})
	}
	return out
}

// detectPostMessage returns snippets of unchecked listeners.
func detectPostMessage(chunk string) []string {
	var out []string
	for _, h := range detectPostMessageHits(chunk) {
		out = append(out, h.snippet)
	}
	return out
}

func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Run scans JS chunks for unchecked message listeners.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	n, total := 0, 0
	seenGlobal := map[string]bool{}
	for _, url := range spec.SortedChunkURLs(chunks) {
		for _, hit := range detectPostMessageHits(chunks[url]) {
			if seenGlobal[hit.hash] {
				continue
			}
			seenGlobal[hit.hash] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			sev := "Info"
			if hit.sinkFed && hit.grade == "none" {
				sev = "Low"
			}
			out = append(out, spec.Cand(spec.IDFor("PSW08", n), "psw_dom-postmessage",
				"Message listener without strict origin check ("+hit.grade+")", spec.StripQueryFrag(url),
				sev, "Low", "A01:2021-Broken Access Control", "CWE-346",
				"static: "+hit.snippet+"; resolved handler has origin-check grade="+hit.grade+"; "+hit.sink+"; identification only - no message sent"))
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("psw08", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("dom-postmessage: no unchecked message listener in %d JS chunk(s)", len(chunks)))
	}
	return out, skips
}

// Reconfirm for an identify hunter never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only - no re-probe"
}
