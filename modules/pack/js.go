package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"shikari/core"
	"shikari/core/selfheal"
	"shikari/discovery"
)

// JSChunk is one fetched JS bundle.
type JSChunk struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	Body   string `json:"-"`
}

var sinkRes = []*regexp.Regexp{
	regexp.MustCompile(`\.innerHTML\s*=`),
	regexp.MustCompile(`document\.write\s*\(`),
	regexp.MustCompile(`\.postMessage\s*\(`),
	regexp.MustCompile(`\beval\s*\(`),
	regexp.MustCompile(`\.outerHTML\s*=`),
}

// TaintVerdict is what the h16 source→sink analysis concluded for one
// sink occurrence. Only "candidate" may become a hunt candidate; the
// other two are recorded in the trace and never emitted (plan/20).
type TaintVerdict string

const (
	// TaintCandidate: a tainted (or unproven-variable) value reaches the sink.
	TaintCandidate TaintVerdict = "candidate"
	// TaintAllowlisted: the occurrence is a known framework internal
	// (React/Next runtime, scheduler, axios setImmediate, Firebase bus).
	TaintAllowlisted TaintVerdict = "allowlisted"
	// TaintNoTaint: the sink value is constant/null/random — no user data.
	TaintNoTaint TaintVerdict = "no-taint"
)

// TaintResult is one sink occurrence with its source→sink verdict.
type TaintResult struct {
	ChunkURL  string       `json:"chunk_url"`
	Sink      string       `json:"sink"`
	Offset    int          `json:"offset"`
	Source    string       `json:"source,omitempty"`
	TaintPath string       `json:"taint_path"`
	Verdict   TaintVerdict `json:"verdict"`
	Reason    string       `json:"reason"`
}

// Untrusted sources: where attacker-controlled data can enter the DOM.
// A sink is only a candidate if one of these reaches it (directly, via
// an assignment, or as an unproven variable — see classifySink).
var sourceRes = []struct {
	name string
	re   *regexp.Regexp
}{
	{"location.hash", regexp.MustCompile(`location\.hash`)},
	{"location.search", regexp.MustCompile(`location\.search`)},
	{"document.URL", regexp.MustCompile(`document\.URL`)},
	{"document.documentURI", regexp.MustCompile(`document\.documentURI`)},
	{"URLSearchParams", regexp.MustCompile(`new\s+URLSearchParams\s*\(`)},
	{"useSearchParams", regexp.MustCompile(`useSearchParams\s*\(`)},
	{"document.cookie", regexp.MustCompile(`document\.cookie`)},
	{"postMessage event data", regexp.MustCompile(`(?:event|e|evt)\.data\b`)},
	{"window.name", regexp.MustCompile(`window\.name`)},
	{"storage.getItem", regexp.MustCompile(`(?:localStorage|sessionStorage)\.getItem\s*\(`)},
}

type sinkPat struct {
	name string
	re   *regexp.Regexp
}

var sinkPats = []sinkPat{
	{"innerHTML", regexp.MustCompile(`\.innerHTML\s*=\s*`)},
	{"outerHTML", regexp.MustCompile(`\.outerHTML\s*=\s*`)},
	{"document.write", regexp.MustCompile(`document\.write\s*\(\s*`)},
	{"eval", regexp.MustCompile(`\beval\s*\(\s*`)},
	{"postMessage", regexp.MustCompile(`\.postMessage\s*\(\s*`)},
	// Bare postMessage(...) with no receiver — the preceding char must
	// not be a dot (else the .postMessage pattern already matched it).
	{"postMessage", regexp.MustCompile(`(?:^|[^\w$.])postMessage\s*\(\s*`)},
	// dangerouslySetInnerHTML={{__html: <value>}} — the value is the sink.
	{"dangerouslySetInnerHTML", regexp.MustCompile(`dangerouslySetInnerHTML\s*:\s*\{?\s*__html\s*:\s*`)},
	// Xss lane: sinks the trace was blind to - a tainted value
	// reaching any of these executes/parses as HTML exactly
	// like innerHTML.
	{"insertAdjacentHTML", regexp.MustCompile(`\.insertAdjacentHTML\s*\(\s*[^,]+,\s*`)},
	{"document.writeln", regexp.MustCompile(`document\.writeln\s*\(\s*`)},
	{"srcdoc", regexp.MustCompile(`\.srcdoc\s*=\s*`)},
	{"jquery-html", regexp.MustCompile(`\.(?:html|append|prepend|before|after|replaceWith)\s*\(\s*`)},
}

var identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
var strLitRe = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`(?:[^`\\\\]|\\\\.)*`")

func findSource(text string) string {
	for _, s := range sourceRes {
		if s.re.MatchString(text) {
			return s.name
		}
	}
	return ""
}

// rhsOf returns the value expression after a sink match. It scans with
// depth tracking (parens/brackets/braces + string literals), so a
// minified RHS stops at its real end: ';' or ',' at depth 0, or the
// closing paren of the enclosing call. A flat 160-char slice would
// swallow the next statement and misattribute variables (plan/22).
func rhsOf(body string, end int) string {
	depth := 0
	var inStr byte
	for i := end; i < len(body) && i-end < 400; i++ {
		c := body[i]
		if inStr != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inStr = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return strings.TrimSpace(body[end:i])
			}
			depth--
		case ';', ',':
			if depth == 0 {
				return strings.TrimSpace(body[end:i])
			}
		case '\n':
			if depth == 0 {
				return strings.TrimSpace(body[end:i])
			}
		}
	}
	return strings.TrimSpace(body[end:min(end+160, len(body))])
}

// isConstant reports whether an RHS cannot carry user data: a string
// literal without ${...} interpolation, null/number/bool, or an object
// literal whose only values are literals.
func isConstant(rhs string) bool {
	r := strings.TrimSpace(rhs)
	if r == "" {
		return true
	}
	if r == "null" || r == "void 0" || r == "true" || r == "false" {
		return true
	}
	if len(r) > 0 && (r[0] >= '0' && r[0] <= '9' || r[0] == '-') {
		return true
	}
	if strings.HasPrefix(r, `"`) || strings.HasPrefix(r, `'`) {
		return !strings.Contains(r, "${")
	}
	if strings.HasPrefix(r, "`") {
		return !strings.Contains(r, "${")
	}
	if strings.HasPrefix(r, "{") {
		// Object literal: strip string literals AND object keys
		// (`type:`); anything left that looks like an identifier
		// means a variable value (e.g. `{__html: userBio}`).
		rest := strLitRe.ReplaceAllString(r, `""`)
		rest = regexp.MustCompile(`[A-Za-z_$][\w$]*\s*:`).ReplaceAllString(rest, "")
		rest = strings.ReplaceAll(rest, "${", "")
		return !identRe.MatchString(rest)
	}
	return false
}

// assignmentValue finds `<ident> = <value>` (or const/let/var) in the
// chunk body and returns the value text, or "" if not found. A property
// assignment (`obj.ident = ...`) is NOT a variable assignment — the
// char before the name must not be a dot (minified code reuses short
// names, so a chunk-wide lookup must not misattribute, plan/22).
func assignmentValue(body, ident string) string {
	re := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(ident) + `\s*=\s*`)
	loc := re.FindStringIndex(body)
	if loc == nil {
		return ""
	}
	return rhsOf(body, loc[1])
}

// allowlistReason returns a reason if this sink occurrence is a known
// framework internal (plan/20 §2), or "" otherwise. The window is the
// ±250 chars around the occurrence; the check is per-occurrence, never
// a blanket chunk allow-list (app code can share a chunk with React).
// `call` is the ~300 chars after the sink match (for postMessage port
// transfers); `body` is the whole chunk (for __html-prop reads).
func allowlistReason(sink, rhs, window, body, call string) string {
	switch {
	case strings.Contains(rhs, ".rootHtml"):
		return "Next.js error boundary: re-renders the page's own HTML (document.documentElement read, not user input)"
	case strings.Contains(rhs, ".__html") && strings.Contains(body, "__next_s"):
		return "Next.js <Script> loader: value is a developer-declared script prop (__html read, JSON-escaped)"
	case sink == "postMessage" && portTransferRe.MatchString(call):
		return "MessageChannel internal bus: call transfers a MessagePort, not a cross-window message"
	case strings.Contains(window, "__next_s") && strings.Contains(window, "JSON.stringify"):
		return "Next.js <Script> loader: developer props serialised with JSON.stringify"
	case strings.Contains(window, "__next_s"):
		return "Next.js <Script> loader: value is a developer-declared script prop, JSON-escaped"
	case strings.Contains(window, "dangerouslySetInnerHTML") && strings.Contains(window, "__html") && sink == "innerHTML":
		return "React dangerouslySetInnerHTML handler implementation, not a use — fires only if app code passes the prop"
	case strings.Contains(window, "axios@") && strings.Contains(window, "Math.random"):
		return "axios setImmediate self-message: random token, listener verifies the token before dequeuing"
	case strings.Contains(window, "setImmediate") && strings.Contains(rhs, "Math.random"):
		return "setImmediate polyfill self-message with a random token"
	case strings.Contains(window, "[Firebase]") || strings.Contains(window, "ports[0]"):
		return "Firebase internal event bus: no sink consumes the message data (origin check is an info-level hardening note only)"
	case strings.Contains(window, "Firebase") && sink == "postMessage":
		return "Firebase internal event bus: same-origin internal IDs, no sink consumes the data"
	}
	return ""
}

var portTransferRe = regexp.MustCompile(`(?i),\s*\[[^\]]*port`)

// classifySink decides one sink occurrence. Order matters: constants
// first, framework internals second, proven sources third, and only
// then an unproven variable (candidate, Low confidence — the live DOM
// trace is the backstop, per plan/20 §5).
func classifySink(sink, rhs, window, body, call, chunkURL string, offset int) TaintResult {
	res := TaintResult{ChunkURL: chunkURL, Sink: sink, Offset: offset}
	if isConstant(rhs) {
		res.Verdict = TaintNoTaint
		res.TaintPath = "constant → " + sink
		res.Reason = "RHS is a constant/null literal — no user data can reach the sink"
		return res
	}
	if reason := allowlistReason(sink, rhs, window, body, call); reason != "" {
		res.Verdict = TaintAllowlisted
		res.TaintPath = "framework internal → " + sink
		res.Reason = reason
		return res
	}
	// Remaining-B H16: sanitizer/encoder wrapper around the sink
	// value is no-taint with reason (unknown wrappers stay
	// unproven below, never proven).
	if reason := sanitizerReason(rhs); reason != "" {
		res.Verdict = TaintNoTaint
		res.TaintPath = "sanitized → " + sink
		res.Reason = reason
		return res
	}
	if src := findSource(rhs); src != "" {
		res.Verdict = TaintCandidate
		res.Source = src
		res.TaintPath = src + " → " + sink
		res.Reason = "untrusted source flows directly into the sink"
		return res
	}
	// Variable RHS: is it assigned from a source, or from something safe?
	for _, id := range identRe.FindAllString(rhs, -1) {
		switch id {
		case "true", "false", "null", "undefined", "void", "typeof", "Math", "JSON", "String", "Number":
			continue
		}
		if src := findSource(assignmentValue(body, id)); src != "" {
			res.Verdict = TaintCandidate
			res.Source = src
			res.TaintPath = src + " → " + id + " → " + sink
			res.Reason = "variable " + id + " is assigned from an untrusted source"
			return res
		}
		if av := assignmentValue(body, id); av != "" && (isConstant(av) || strings.Contains(av, "Math.random")) {
			res.Verdict = TaintNoTaint
			res.TaintPath = "constant/random → " + id + " → " + sink
			res.Reason = "variable " + id + " is assigned from a constant/random value"
			return res
		}
	}
	// A bare variable reaches the sink and its provenance cannot be
	// proven statically. Candidate (Low) — never a finding until a live
	// DOM trace proves the source. This is review spec (a) in plan/20.
	res.Verdict = TaintCandidate
	res.Source = "unproven variable"
	res.TaintPath = rhs + " → " + sink + " (source unproven — needs live DOM trace)"
	res.Reason = "variable value reaches the sink; no source proven in this chunk"
	return res
}

// TaintTrace runs source→sink analysis over one JS chunk body and
// returns one result per sink occurrence (candidates, allow-listed and
// no-taint alike). Limitation, stated honestly: taint is tracked
// intra-chunk only. A source in chunk A feeding a sink in chunk B is
// not proven statically — that case needs the live DOM trace
// (plan/20 §5 manual steps).
func TaintTrace(body, chunkURL string) []TaintResult {
	var out []TaintResult
	for _, sp := range sinkPats {
		for _, loc := range sp.re.FindAllStringIndex(body, -1) {
			start, end := loc[0], loc[1]
			// Skip a `function postMessage(...)` definition — that is
			// a declaration, not a call into the sink.
			if before := strings.TrimSpace(body[max(0, start-9):start]); strings.HasSuffix(before, "function") {
				continue
			}
			lo := max(0, start-250)
			hi := min(len(body), end+250)
			window := body[lo:hi]
			call := body[end:min(end+300, len(body))]
			out = append(out, classifySink(sp.name, rhsOf(body, end), window, body, call, chunkURL, start))
		}
	}
	if out == nil {
		out = []TaintResult{}
	}
	return out
}

// TaintCandidates returns only the candidate verdicts from a trace.
func TaintCandidates(results []TaintResult) []TaintResult {
	var out []TaintResult
	for _, r := range results {
		if r.Verdict == TaintCandidate {
			out = append(out, r)
		}
	}
	return out
}

var cryptoRes = map[string]*regexp.Regexp{
	"crypto.subtle": regexp.MustCompile(`crypto\.subtle`),
	"RSA":           regexp.MustCompile(`\bRSA\b`),
	"ECDSA":         regexp.MustCompile(`\bECDSA\b`),
	"Ed25519":       regexp.MustCompile(`\bEd25519\b`),
	"AES-GCM":       regexp.MustCompile(`AES-GCM`),
	"ML-KEM":        regexp.MustCompile(`ML-KEM|Kyber`),
	"ML-DSA":        regexp.MustCompile(`ML-DSA|Dilithium`),
}

// FetchJSChunks GETs up to max JS inventory endpoints (rate-limited).
// Uses GetFull (4 MiB): the normal 64 KiB client cap would cut large
// bundles mid-file and hide sinks past the cut (plan/22).
// An endpoint counts as JS when its path ends in .js — or when its
// Source is "browse-js" (fix-all 2026-12-03, gap 1): browse-captured
// bundles are proven scripts (the browser fetched them), even when
// the URL carries no .js suffix (hostinger /cake/ bundles are
// application/javascript live). Anything else is never fetched here.
// next20261222 shared JS chunk cache: pack-live, h16, xss-deep
// and discover each re-fetched the same chunks. One fetch per
// URL per process; corpus extraction reads the same bodies.
var jsChunkSharedCache = struct {
	sync.Mutex
	m map[string]JSChunk
}{m: map[string]JSChunk{}}

func FetchJSChunks(c *core.Client, inv discovery.Inventory, max int) []JSChunk {
	var out []JSChunk
	seenURL := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= max || (!strings.HasSuffix(ep.Path, ".js") && ep.Source != "browse-js") {
			continue
		}
		if seenURL[ep.URL] {
			continue
		}
		seenURL[ep.URL] = true
		jsChunkSharedCache.Lock()
		cached, hit := jsChunkSharedCache.m[ep.URL]
		jsChunkSharedCache.Unlock()
		if hit {
			out = append(out, cached)
			continue
		}
		res, err := c.GetFull(ep.URL)
		if err != nil || res.Status != 200 {
			continue
		}
		sum := sha256.Sum256([]byte(res.Body))
		h := hex.EncodeToString(sum[:])
		ch := JSChunk{URL: ep.URL, SHA256: h, Size: res.BodyLength, Body: res.Body}
		jsChunkSharedCache.Lock()
		jsChunkSharedCache.m[ep.URL] = ch
		jsChunkSharedCache.Unlock()
		out = append(out, ch)
	}
	return out
}

// JSChunkUniverse counts in-scope JS rows for corpus headline.
func JSChunkUniverse(inv discovery.Inventory) int {
	seen := map[string]bool{}
	n := 0
	for _, ep := range inv.Endpoints {
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		if strings.HasSuffix(ep.Path, ".js") || ep.Source == "browse-js" {
			seen[ep.URL] = true
			n++
		}
	}
	return n
}

// SinkScan returns the DOM sink patterns present in a JS body.
func SinkScan(body string) []string {
	var found []string
	for _, re := range sinkRes {
		if re.MatchString(body) {
			found = append(found, re.String())
		}
	}
	return found
}

// CryptoScan returns the crypto algorithms mentioned in a JS body.
func CryptoScan(body string) []string {
	var found []string
	for name, re := range cryptoRes {
		if re.MatchString(body) {
			found = append(found, name)
		}
	}
	return found
}

// WriteCryptoInventory writes crypto-inventory.json (H22/H40/H46/H53):
// which algorithms the bundles mention. PQC readiness is a report,
// not a verdict: only RSA/ECDSA present → "no PQC algorithms observed".
func WriteCryptoInventory(dir string, chunks []JSChunk) {
	algos := map[string]int{}
	for _, ch := range chunks {
		for _, a := range CryptoScan(ch.Body) {
			algos[a]++
		}
	}
	pqc := false
	for _, a := range []string{"ML-KEM", "ML-DSA"} {
		if algos[a] > 0 {
			pqc = true
		}
	}
	inv := map[string]any{
		"algorithms":          algos,
		"pqc_algorithms_seen": pqc,
		"note":                "Inventory only. PQC readiness = report, not a finding.",
		"chunks_scanned":      len(chunks),
		"classical_only":      !pqc,
	}
	data, _ := json.MarshalIndent(inv, "", "  ")
	_ = os.WriteFile(dir+"/crypto-inventory.json", data, 0o644)
}

// WriteSBOM writes a CycloneDX SBOM (H18) from the fetched JS chunks.
//
// It MERGES with an existing sbom.json in dir instead of
// overwriting it (plan/46 §8): the twin seeds sbom.json with
// library versions (lodash 4.17.20) and a private-scope name
// (@internal/shared) that BC07/BC14 read, and pack-live runs
// BEFORE bugclasses — a blind overwrite destroyed the seed, so
// BC07 never confirmed in CLI auto runs. Existing components are
// kept verbatim (deduped by name+version); live chunk components
// are appended. When no sbom.json exists, or the existing one is
// unreadable/malformed, the live-only SBOM is written as before —
// the merge never fails a hunt.
func WriteSBOM(dir string, chunks []JSChunk) {
	type comp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Hashes  []any  `json:"hashes,omitempty"`
	}
	seen := map[string]bool{}
	comps := []comp{}
	existingBytes, _ := os.ReadFile(dir + "/sbom.json")
	if len(existingBytes) > 0 {
		var existing struct {
			Components []comp `json:"components"`
		}
		if json.Unmarshal(existingBytes, &existing) == nil {
			for _, c := range existing.Components {
				if c.Type == "" {
					c.Type = "library"
				}
				key := c.Name + "\x00" + c.Version
				if seen[key] {
					continue
				}
				seen[key] = true
				comps = append(comps, c)
			}
		}
	}
	liveComps := []comp{}
	for _, ch := range chunks {
		c := comp{
			Type: "library", Name: ch.URL, Version: "unknown",
			Hashes: []any{map[string]string{"alg": "SHA-256", "content": ch.SHA256}},
		}
		key := c.Name + "\x00" + c.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		liveComps = append(liveComps, c)
	}
	// Self-heal (plan/63 §4.4, #8): pre-write detector — if the
	// live-only bytes would lose seeded components, the merge
	// below (not an overwrite) is what saves them; say so instead
	// of writing silently. The merge itself already lives here
	// (plan/46 §8); selfheal adds the detector + the message.
	if len(existingBytes) > 0 {
		if liveBytes, err := json.Marshal(map[string]any{"components": liveComps}); err == nil &&
			selfheal.SBOMClobberWouldLose(existingBytes, liveBytes) {
			fmt.Printf("selfheal [sbom-clobber]: live SBOM would lose seeded components (%s) — merging instead of overwriting\n",
				strings.Join(selfheal.SBOMComponentNames(existingBytes), ", "))
		}
	}
	comps = append(comps, liveComps...)
	sbom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"components":  comps,
	}
	data, _ := json.MarshalIndent(sbom, "", "  ")
	_ = os.WriteFile(dir+"/sbom.json", data, 0o644)
}

// StageJSChunks (Lane Q, 22 Dec 2026): retire/titus/xnlinkfinder
// scan staged .js files in the run dir, but nothing ever staged
// them - 0.148 teeno blocked:no-surface "no staged JS files"
// jabki inventory me 183 JS endpoints the. Stage the shared-cache
// corpus (FetchJSChunks, cache hit = no re-fetch) into
// <outDir>/js-staged/<sha256>.js with a URL manifest. Bodies are
// the target's own public JS; cap 64 files / 2 MiB each taaki
// bundle phule nahi. Returns staged count.
func StageJSChunks(c *core.Client, inv discovery.Inventory, outDir string) int {
	chunks := FetchJSChunks(c, inv, 256)
	dir := filepath.Join(outDir, "js-staged")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0
	}
	n := 0
	var manifest strings.Builder
	for _, ch := range chunks {
		if n >= 64 || ch.Body == "" {
			continue
		}
		body := ch.Body
		if len(body) > 2<<20 {
			body = body[:2<<20]
		}
		name := ch.SHA256
		if name == "" {
			sum := sha256.Sum256([]byte(body))
			name = hex.EncodeToString(sum[:])
		}
		if err := os.WriteFile(filepath.Join(dir, name+".js"), []byte(body), 0o644); err != nil {
			continue
		}
		manifest.WriteString(name + ".js\t" + ch.URL + "\n")
		n++
	}
	_ = os.WriteFile(filepath.Join(dir, "manifest.tsv"), []byte(manifest.String()), 0o644)
	return n
}
