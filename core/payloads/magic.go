// Package payloads — MAGIC PAYLOADS (plan/59).
//
// Dynamic, per-class payload GENERATORS. The vendored static lists
// (plan/24) stay as SEED material only: a static list such as
// `or 1=1` does not beat a filter, so these generators build
// context-mutated variants at runtime — reflect context, parameter
// type, single / double / TRIPLE encodings (URL, unicode,
// HTML-entity, hex, base64 where applicable), filter-bypass forms
// (case variation, whitespace / comment tricks, safe forms only).
//
// Safety, NON-NEGOTIABLE (same rules as plan/24, restated):
//  1. SAFE-ONLY. Every generated payload must pass lineAllowed (the
//     plan/24 content denylist) AND magicSafe (the extra denylist in
//     this file). Anything that fails either is dropped at
//     generation time, never sent.
//  2. APPROVAL-GATED. Generate / GenerateAll / Sample return an
//     error unless approved==true. The only caller that may pass
//     true is the hunt path behind BOTH --payloads and
//     --approve payloads (main.go payloadMode). There is no other
//     way to obtain generated payloads from this package.
//  3. SCOPE GUARD ABSOLUTE. Generators never name a target host.
//     SSRF-safe payloads point ONLY at example.com / example.org
//     (RFC-reserved, public, never internal); nothing here names
//     localhost, 127/8, 10/8, 172.16/12, 192.168/16, ::1,
//     169.254.169.254 or metadata.google.internal.
//  4. NO command-injection payload lists. The cmdi-ident class is
//     DETECTION MARKERS ONLY: a separator character followed by the
//     inert marker token — never a command name (no id, whoami,
//     ls, cat, ping, sleep, ...). See magic_ident.go.
//  5. NO destructive payloads. No DROP / DELETE / TRUNCATE /
//     INSERT / UPDATE, no file writes, no wrappers (php://,
//     file://, data://, ...), no null bytes, no DoS shapes
//     (billion laughs, ...), no OOB exfiltration.
//  6. NO auto-exploitation, NO chaining. A generated payload is one
//     probe; a hit is a candidate only and must flow through the
//     existing validate (L8) path.
//  7. IDENTIFICATION-ONLY classes (cmdi, csrf, clickjacking,
//     xs-leak, csv/latex, deserialization, jwt, race, upload,
//     business-logic, cors) produce markers / shape descriptors
//     whose detection signal is a response diff, an error, or a
//     header — never an executed effect.
//  8. Payload TEXT never enters logs, reports, or files. Only
//     class, count, context, encodings and SHA-256 leave this
//     package (MagicPayload.Ref, like Payload.Ref in payloads.go).
//
// Generators compose payloads from inert fragments at runtime; the
// source below contains no complete executable payload literal and
// no destructive payload literal. Detection is by reflection /
// error signature / response diff, using the inert marker
// SHIKARI7X7 (Marker) — never by executing anything.
package payloads

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Marker is the inert detection token embedded in generated
// payloads. A detector looks for this token (reflected, evaluated
// as 7*7=49, or echoed in an error) — never for an executed effect.
const Marker = "SHIKARI7X7"

// MagicCap bounds one class's generated set. Generation is
// combinatorial; the cap keeps a hunt's probe budget sane.
const MagicCap = 512

// MagicPayload is one generated probe. Text lives in memory only.
type MagicPayload struct {
	Class     string   // magic class slug, e.g. "sqli"
	Text      string   // the generated payload (memory only)
	Context   string   // reflect context it was built for
	Encodings []string // encodings applied, e.g. ["url","case"]
	Seed      string   // always "magic" (generated, not vendored)
	Detection string   // detector that reads the signal
}

// Ref returns the reproducible, safe-to-record reference.
func (p MagicPayload) Ref() string {
	sum := sha256.Sum256([]byte(p.Text))
	return p.Class + " sha256:" + hex.EncodeToString(sum[:])
}

// ClassInfo describes one magic class for the plan/59 table.
type ClassInfo struct {
	ID        string // slug used by Generate
	Name      string
	Hunter    string // owning hunter / module, or "—" if none yet
	Encodings []string
	Seed      string // "magic" (+ vendored seed file where one exists)
	Detection string
	Mode      string // "probe" or "identify-only"
}

// namedFn is a labelled string transformer (context wrapper or
// encoder). The label is recorded in MagicPayload.Encodings.
type namedFn struct {
	name string
	fn   func(string) string
}

// ---- encoders (single / double / triple forms) ----

func encRaw(s string) string { return s }

func encURL(s string) string { return url.QueryEscape(s) }

func encDoubleURL(s string) string { return url.QueryEscape(url.QueryEscape(s)) }

func encTripleURL(s string) string {
	return url.QueryEscape(url.QueryEscape(url.QueryEscape(s)))
}

func encHTMLEntity(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&#38;")
		case '<':
			b.WriteString("&#60;")
		case '>':
			b.WriteString("&#62;")
		case '"':
			b.WriteString("&#34;")
		case '\'':
			b.WriteString("&#39;")
		case '/':
			b.WriteString("&#47;")
		case '=':
			b.WriteString("&#61;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func encUnicode(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func encHexPct(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encBase64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func encCaseSwap(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r - 'A' + 'a')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func encCommentSpace(s string) string { return strings.ReplaceAll(s, " ", "/**/") }

func encTabSpace(s string) string { return strings.ReplaceAll(s, " ", "\t") }

func encPlusSpace(s string) string { return strings.ReplaceAll(s, " ", "+") }

// standardEncoders is the default encoder set: raw + single, double
// and triple URL, HTML-entity, unicode, hex, base64, case variation
// and whitespace / comment tricks.
var standardEncoders = []namedFn{
	{"raw", encRaw},
	{"url", encURL},
	{"double-url", encDoubleURL},
	{"triple-url", encTripleURL},
	{"html-entity", encHTMLEntity},
	{"unicode", encUnicode},
	{"hex", encHexPct},
	{"base64", encBase64},
	{"case", encCaseSwap},
	{"comment-space", encCommentSpace},
	{"tab-space", encTabSpace},
	{"plus-space", encPlusSpace},
}

// urlEncoders is the encoder set for classes where only URL forms
// are meaningful (SSRF-safe, open redirect, traversal, CRLF, HPP).
var urlEncoders = []namedFn{
	{"raw", encRaw},
	{"url", encURL},
	{"double-url", encDoubleURL},
	{"triple-url", encTripleURL},
	{"hex", encHexPct},
	{"unicode", encUnicode},
	{"case", encCaseSwap},
}

// ---- context wrappers ----

func wrapRaw(s string) string { return s }

func wrapSingleQuote(s string) string { return "'" + s }

func wrapDoubleQuote(s string) string { return `"` + s }

func wrapParen(s string) string { return "(" + s + ")" }

func wrapSingleQuoteClose(s string) string { return "'" + s + " -- " }

func wrapDoubleQuoteClose(s string) string { return `"` + s + " -- " }

// ---- safety: the magic extra denylist ----
//
// lineAllowed (payloads.go) already drops destructive lines. This
// second list is generation-time defence-in-depth for things the
// generators must never emit even by composition: system-file
// names, internal hosts, wrapper schemes, command names after a
// separator, null bytes, DoS shapes, template object access.

var magicDenySubstrings = []string{
	"/etc/passwd", "/etc/shadow", "passwd", "shadow",
	"localhost", "127.0.0.1", "169.254.169.254", "metadata.google.internal",
	"::1", "0.0.0.0", "://10.", "://192.168.", "://172.16.", "://172.17.",
	"php://", "file://", "expect://", "data://", "zip://", "phar://",
	"drop table", "drop database", "delete from", "truncate table",
	"insert into", "into outfile", "into dumpfile", "load_file(",
	"xp_cmdshell", "create table", "shutdown",
	"__class__", "__subclasses__", "__mro__", "__globals__", "__builtins__",
	"__dict__", "os.popen", "popen(", "subprocess", "__import__",
	"$( ", "$(", "rm -rf", "wget ", "curl ", "meterpreter", "billion",
	"%00", "\\x00", "/bin/sh", "/bin/bash", "cmd.exe", "powershell",
	"c:\\windows", "\\windows\\", "/etc/", "sleep(", "benchmark(",
	"waitfor", "pg_sleep", "write18", "\\input", "\\include", "document(",
}

var magicDenyRes = []*regexp.Regexp{
	// A command name after a shell separator: never a marker token.
	regexp.MustCompile(`(?i)(^|[;|&` + "`" + `])\s*(id|whoami|ls|cat|pwd|uname|env|printenv|ping|sleep|nc|bash|sh)\b`),
	regexp.MustCompile(`(?i)\bupdate\s+\w+\s+set\b`),
	regexp.MustCompile(`(?i)\b(exec|system|passthru|shell_exec)\s*\(`),
	regexp.MustCompile(`(?i)\bgrant\s+\w+\s+on\b`),
}

// magicSafe reports whether a generated payload may exist at all.
func magicSafe(text string) bool {
	if strings.Contains(text, "\x00") {
		return false
	}
	lower := strings.ToLower(text)
	for _, bad := range magicDenySubstrings {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for _, re := range magicDenyRes {
		if re.MatchString(text) {
			return false
		}
	}
	return lineAllowed(text)
}

// ---- generation engine ----

// expand composes bases x wrappers x encoders into deduped, safe,
// capped payloads for one class. Order is deterministic: bases in
// order, wrappers in order, encoders in order; first occurrence
// wins, so the deterministic sample a prober takes is stable.
func expand(class, context, detection string, bases []string, wrappers, encoders []namedFn) []MagicPayload {
	if len(wrappers) == 0 {
		wrappers = []namedFn{{"raw", wrapRaw}}
	}
	if len(encoders) == 0 {
		encoders = standardEncoders
	}
	seen := map[string]bool{}
	var out []MagicPayload
	for _, base := range bases {
		for _, w := range wrappers {
			wrapped := w.fn(base)
			for _, e := range encoders {
				text := e.fn(wrapped)
				if text == "" || len(text) > MaxLineLen {
					continue
				}
				if seen[text] {
					continue
				}
				if !magicSafe(text) {
					continue
				}
				seen[text] = true
				encs := []string{}
				if w.name != "raw" {
					encs = append(encs, "ctx:"+w.name)
				}
				if e.name != "raw" {
					encs = append(encs, e.name)
				}
				if len(encs) == 0 {
					encs = []string{"raw"}
				}
				out = append(out, MagicPayload{
					Class: class, Text: text, Context: context,
					Encodings: encs, Seed: "magic", Detection: detection,
				})
				if len(out) >= MagicCap {
					return out
				}
			}
		}
	}
	return out
}

// indexedMarkers returns n distinct marker tokens for classes whose
// payloads are token variants (race, business-logic, xs-leak).
func indexedMarkers(n int) []string {
	out := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s-%03d", Marker, i))
	}
	return out
}

// numPairs returns varied arithmetic pairs so generated math is
// never the single static `1=1` form: each pair (a,b) yields
// a*b, a+b, a-b expressions with distinct products.
func numPairs() [][2]int {
	return [][2]int{
		{7, 7}, {3, 9}, {11, 5}, {8, 6}, {13, 4}, {2, 17},
		{9, 9}, {6, 12}, {14, 3}, {5, 15}, {21, 2}, {4, 19},
	}
}

// ---- registry ----

// magicGenerators maps every magic class slug to its generator.
// Each generator MUST yield 100+ payloads (enforced by tests).
var magicGenerators = map[string]func() []MagicPayload{
	"sqli":                  genSQLi,
	"nosqli":                genNoSQLi,
	"xss-reflected":         genXSSReflected,
	"xss-stored":            genXSSStored,
	"xss-dom":               genXSSDOM,
	"ssti":                  genSSTI,
	"xxe":                   genXXE,
	"ssrf-safe":             genSSRFSafe,
	"ldap":                  genLDAP,
	"xpath":                 genXPath,
	"cmdi-ident":            genCmdInjectionIdent,
	"traversal":             genTraversal,
	"file-inclusion":        genFileInclusion,
	"open-redirect":         genOpenRedirect,
	"crlf":                  genCRLF,
	"csrf-ident":            genCSRFIdent,
	"jwt":                   genJWT,
	"prototype-pollution":   genPrototypePollution,
	"graphql":               genGraphQL,
	"websocket":             genWebSocket,
	"cache-deception":       genCacheDeception,
	"race":                  genRace,
	"upload":                genUpload,
	"business-logic":        genBusinessLogic,
	"cors":                  genCORS,
	"clickjacking-ident":    genClickjackingIdent,
	"hpp":                   genHPP,
	"ssi":                   genSSI,
	"xslt":                  genXSLT,
	"xs-leak-ident":         genXSLeakIdent,
	"csv-latex-ident":       genCSVLaTeXIdent,
	"deserialization-ident": genDeserializationIdent,
}

// MagicClasses returns the per-class table (plan/59 §1) in slug order.
func MagicClasses() []ClassInfo {
	infos := []ClassInfo{
		{"sqli", "SQL Injection (error-based)", "A05", []string{"url", "double-url", "triple-url", "hex", "unicode", "case", "comment-space"}, "magic; seed: Generic_ErrorBased/UnionSelect/Fuzz", "error-signature vs baseline", "probe"},
		{"nosqli", "NoSQL Injection (error-based)", "BC31", []string{"url", "double-url", "unicode", "case"}, "magic; seed: MongoDB/NoSQL", "error-signature vs baseline", "probe"},
		{"xss-reflected", "XSS Reflected (reflection only)", "H16", []string{"url", "double-url", "html-entity", "unicode", "hex", "case"}, "magic; seed: XSS Injection/Intruders", "verbatim reflection of marker", "probe"},
		{"xss-stored", "XSS Stored (reflection only)", "H16", []string{"url", "double-url", "html-entity", "unicode", "hex", "case"}, "magic; seed: XSS Injection/Intruders", "verbatim reflection of marker", "probe"},
		{"xss-dom", "XSS DOM (source/sink markers)", "H16", []string{"url", "double-url", "unicode", "hex"}, "magic; seed: XSS Injection/Intruders", "marker in DOM sink", "probe"},
		{"ssti", "Server Side Template Injection (math only)", "A05", []string{"url", "double-url", "unicode", "case"}, "magic; seed: ssti.fuzz", "math evaluation 7*7=49", "probe"},
		{"xxe", "XXE (internal entities only)", "BC45", []string{"url", "html-entity", "unicode"}, "magic; seed: XXE_Fuzzing", "internal-entity expansion diff", "probe"},
		{"ssrf-safe", "SSRF (safe hosts only)", "H07", []string{"url", "double-url", "triple-url", "hex", "unicode", "case"}, "magic; no vendored seed (SSRF category excluded)", "redirect / error diff to example.com only", "probe"},
		{"ldap", "LDAP Injection (error-based)", "BC28", []string{"url", "double-url", "hex", "case"}, "magic; seed: LDAP_FUZZ", "error-signature vs baseline", "probe"},
		{"xpath", "XPath Injection (error-based)", "BC42", []string{"url", "double-url", "hex", "unicode", "case"}, "magic; no vendored seed", "error-signature vs baseline", "probe"},
		{"cmdi-ident", "Command Injection (IDENTIFICATION ONLY)", "BC09", []string{"url", "double-url", "hex"}, "magic; no vendored seed (Command Injection excluded)", "separator + inert marker; NO command names ever", "identify-only"},
		{"traversal", "Path Traversal (marker file only)", "BC15", []string{"url", "double-url", "triple-url", "hex", "unicode"}, "magic; seed: Directory Traversal (name only)", "diff / error vs baseline; no system file", "probe"},
		{"file-inclusion", "File Inclusion (marker file only)", "BC18", []string{"url", "double-url", "triple-url", "hex", "unicode"}, "magic; seed: File Inclusion (name only)", "diff / error vs baseline; no system file, no wrappers", "probe"},
		{"open-redirect", "Open Redirect", "H15", []string{"url", "double-url", "triple-url", "hex", "unicode", "case"}, "magic; seed: Open Redirect/Intruder", "3xx to off-scope public host", "probe"},
		{"crlf", "CRLF Injection (safe header only)", "H14", []string{"url", "double-url", "hex"}, "magic; seed: CRLF Injection/Files", "injected X-Shikari-Marker header vs baseline", "probe"},
		{"csrf-ident", "CSRF (IDENTIFICATION ONLY)", "BC10", []string{"raw"}, "magic; no vendored seed", "token presence / absence in form HTML", "identify-only"},
		{"jwt", "JWT (IDENTIFICATION ONLY)", "—", []string{"url", "base64", "case"}, "magic; no vendored seed", "alg-none / kid confusion accepted or rejected", "identify-only"},
		{"prototype-pollution", "Prototype Pollution", "BC33", []string{"url", "double-url", "unicode", "hex", "case"}, "magic; no vendored seed", "inert marker value on prototype read", "probe"},
		{"graphql", "GraphQL Injection", "H06", []string{"url", "unicode", "case"}, "magic; no vendored seed", "error diff / __typename shape", "probe"},
		{"websocket", "WebSocket (handshake / message shape)", "pack WS", []string{"url", "unicode"}, "magic; no vendored seed", "handshake / message-shape diff", "probe"},
		{"cache-deception", "Cache Deception", "H13", []string{"url", "case"}, "magic; seed: Web Cache Deception/Intruders", "public-transition via unkeyed header", "probe"},
		{"race", "Race Condition (IDENTIFICATION ONLY)", "H08", []string{"raw"}, "magic; no vendored seed", "duplicate-token response diff", "identify-only"},
		{"upload", "Upload (IDENTIFICATION ONLY, safe extensions)", "BC40", []string{"url", "case"}, "magic; no vendored seed (Upload category excluded)", "safe-extension acceptance diff; no executable file", "identify-only"},
		{"business-logic", "Business Logic (IDENTIFICATION ONLY)", "H05", []string{"raw", "url"}, "magic; no vendored seed", "boundary-value response diff; no transaction", "identify-only"},
		{"cors", "CORS Misconfiguration (IDENTIFICATION ONLY)", "BC04", []string{"raw"}, "magic; no vendored seed", "ACAO reflection of test Origin", "identify-only"},
		{"clickjacking-ident", "Clickjacking (IDENTIFICATION ONLY)", "H16", []string{"raw"}, "magic; no vendored seed", "X-Frame-Options / CSP frame-ancestors absence", "identify-only"},
		{"hpp", "HTTP Parameter Pollution", "BC20", []string{"url", "double-url", "hex"}, "magic; no vendored seed", "duplicate-param precedence diff", "probe"},
		{"ssi", "Server Side Include (inert echo only)", "BC37", []string{"url", "html-entity", "unicode"}, "magic; seed: ssi_esi.txt", "inert #echo reflection only", "probe"},
		{"xslt", "XSLT Injection (inert value-of only)", "BC44", []string{"url", "html-entity", "unicode"}, "magic; no vendored seed (XSLT files excluded)", "inert value-of reflection only", "probe"},
		{"xs-leak-ident", "XS-Leak (IDENTIFICATION ONLY)", "BC43", []string{"url"}, "magic; no vendored seed", "frame-count / error-oracle diff", "identify-only"},
		{"csv-latex-ident", "CSV / LaTeX Injection (IDENTIFICATION ONLY)", "BC06/BC29", []string{"url", "unicode"}, "magic; no vendored seed", "export / render diff of inert marker cell", "identify-only"},
		{"deserialization-ident", "Deserialization (IDENTIFICATION ONLY)", "BC23", []string{"url", "base64", "hex"}, "magic; no vendored seed (Deserialization excluded)", "format-shape error diff; no gadget class", "identify-only"},
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].ID < infos[j].ID })
	return infos
}

// Generate returns the generated payloads for one magic class.
// approved MUST be true: the caller is the hunt path behind BOTH
// --payloads and --approve payloads. With approved==false this
// returns an error and no payloads — the gate is load-bearing.
func Generate(class string, approved bool) ([]MagicPayload, error) {
	if !approved {
		return nil, fmt.Errorf("payloads: magic class %s requires approval (--payloads --approve payloads); no payloads generated", class)
	}
	gen, ok := magicGenerators[class]
	if !ok {
		return nil, fmt.Errorf("payloads: no magic generator for class %s", class)
	}
	got := gen()
	if len(got) < 100 {
		return nil, fmt.Errorf("payloads: magic class %s generated only %d payloads (need 100+)", class, len(got))
	}
	return got, nil
}

// GenerateAll returns every magic class. Same gate as Generate.
func GenerateAll(approved bool) (map[string][]MagicPayload, error) {
	if !approved {
		return nil, fmt.Errorf("payloads: magic payloads require approval (--payloads --approve payloads); no payloads generated")
	}
	out := make(map[string][]MagicPayload, len(magicGenerators))
	for class, gen := range magicGenerators {
		got := gen()
		if len(got) < 100 {
			return nil, fmt.Errorf("payloads: magic class %s generated only %d payloads (need 100+)", class, len(got))
		}
		out[class] = got
	}
	return out, nil
}

// Sample returns the first n generated payloads for one class
// (deterministic order), for the prober's per-point sampling.
// Same approval gate as Generate.
// Sample returns n generated payloads for one class, spread evenly
// across the full generated list (deterministic order), for the
// prober's per-point sampling. The generators emit base variants
// first and mutations/encodings/bypasses later, so taking the first
// n would send only the simplest payloads; a stratified spread
// reaches the deep variants (plan/85). Same approval gate as
// Generate.
func Sample(class string, approved bool, n int) ([]MagicPayload, error) {
	got, err := Generate(class, approved)
	if err != nil {
		return nil, err
	}
	if n <= 0 || n >= len(got) {
		return got, nil
	}
	out := make([]MagicPayload, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, got[i*len(got)/n])
	}
	return out, nil
}

// ContainsMarker reports whether body carries the inert marker.
func ContainsMarker(body string) bool { return strings.Contains(body, Marker) }

// ReflectionCount counts generated payloads reflected verbatim in
// body. On a clean route the body never contains a payload, so the
// count is 0; on a reflecting route it is >0 (positive control).
func ReflectionCount(payloads []MagicPayload, body string) int {
	n := 0
	for _, p := range payloads {
		if strings.Contains(body, p.Text) {
			n++
		}
	}
	return n
}
