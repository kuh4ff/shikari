// Package targets parses SHIKARI auto-mode target lists (plan/36).
//
// The list IS the scope in auto mode: `shikari auto --targets` runs
// the whole pipeline for every entry, in order, and never probes a
// host that is not in the list. Three formats are accepted:
//
//   - .txt: one host/URL per line, `#` comments, blank lines skipped.
//     An inline " # comment" after the target is allowed.
//   - .json: a top-level array of strings, or of objects
//     {"target", "modules"?, "notes"?, "out_of_scope"?}, or a
//     {"targets": [...]} wrapper around either.
//   - .md: markdown list items ("- target", "* target", "1. target")
//     plus bare host lines. Headings, code fences and prose lines are
//     ignored; a bad list item is an error, a bad bare line is prose.
//
// One bad line never kills the whole run: it is recorded as a
// ParseError (with its line number) and the valid entries still run.
package targets

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Entry is one parsed target.
type Entry struct {
	Raw        string   `json:"raw"`                    // as written in the file
	Host       string   `json:"host"`                   // hostname, no port, lowercased
	Port       int      `json:"port"`                   // 0 = default https
	Modules    []string `json:"modules,omitempty"`      // per-target hunt modules (JSON only)
	OutOfScope []string `json:"out_of_scope,omitempty"` // extra out-of-scope hosts (JSON only)
	Notes      string   `json:"notes,omitempty"`
}

// Addr is host, or host:port when a port was given.
func (e Entry) Addr() string {
	if e.Port != 0 {
		return e.Host + ":" + strconv.Itoa(e.Port)
	}
	return e.Host
}

// Slug is the per-target output directory name: the host, with the
// port appended after a dash when one was given.
func (e Entry) Slug() string {
	if e.Port != 0 {
		return e.Host + "-" + strconv.Itoa(e.Port)
	}
	return e.Host
}

// IsTwin reports whether the entry is the localhost Digital Twin
// (plan/33): 127.0.0.1 or localhost, any port.
func (e Entry) IsTwin() bool {
	return e.Host == "127.0.0.1" || e.Host == "localhost"
}

// TwinPort is the port the twin serves on for this entry: the given
// port, or the twin default (12777) when none was given.
func (e Entry) TwinPort() int {
	if e.Port != 0 {
		return e.Port
	}
	return 12777
}

// KnownModules is the single canonical module list for auto mode:
// the --modules flag and JSON "modules" entries are validated
// against it. It mirrors the switch in cmdHunt (main.go) — if a
// module is added there, add it here too.
var KnownModules = []string{
	"a01", "a05", "h02", "h06", "h05", "burp-otp", "h08",
	"h16_clientside", "pack-live", "pack-inventory", "ai-pack",
	"share-link", "bugclasses", "psw",
	"sql-injection-blind", "path-traversal-encoding",
	"business-logic-client-price", "information-disclosure",
	"access-control-referer", "api-testing-docs",
	"csrf-samesite-cookie", "dom-postmessage", "dom-open-redirect",
	"ssti-variants", "web-cache-poisoning", "jwt-header-injection",
	"graphql-csrf", "auth-username-enumeration", "oauth-redirect-uri",
	"api-key-leaks", "account-takeover", "brute-force-rate-limit",
	"cors-misconfiguration", "css-injection", "csv-injection",
	"cve-exploits", "client-side-path-traversal", "command-injection",
	"csrf", "dns-rebinding", "dom-clobbering", "denial-of-service",
	"dependency-confusion", "directory-traversal",
	"encoding-transformations", "external-variable-modification",
	"file-inclusion", "google-web-toolkit", "http-parameter-pollution",
	"headless-browser", "hidden-parameters", "insecure-deserialization",
	"insecure-management-interface", "insecure-randomness",
	"insecure-source-code-management", "java-rmi", "ldap-injection",
	"latex-injection", "mass-assignment", "nosql-injection", "orm-leak",
	"prototype-pollution", "regular-expression",
	"reverse-proxy-misconfigurations", "saml-injection",
	"server-side-include-injection", "tabnabbing", "type-juggling",
	"upload-insecure-files", "virtual-hosts", "xpath-injection",
	"xs-leak", "xslt-injection", "xxe-injection", "zip-slip",
}

// DefaultModules is the module set hunt/auto run when the user
// does not pass --modules and the entry names none. Lane C
// (ALLRUN): the default schedules EVERY top-level module,
// gated ones included (h05/burp-otp --har, h06 --approve
// graphql, h08 --approve race) -- scheduling is not approval,
// each gated module named-skips on its own gate instead of
// reading not-scheduled. Explicit --modules still overrides.
// Must stay equal to allRunModules() in allrun_laneC.go (test-pinned).
var DefaultModules = []string{
	"a01", "a05", "h02", "h05", "burp-otp", "h06", "h08",
	"h16_clientside", "pack-live", "pack-inventory", "ai-pack",
	"share-link", "bugclasses", "psw",
}

var knownModuleSet = func() map[string]bool {
	m := map[string]bool{}
	for _, mod := range KnownModules {
		m[mod] = true
	}
	return m
}()

// ValidateModules reports the first unknown module, or "".
func ValidateModules(mods []string) string {
	for _, m := range mods {
		if !knownModuleSet[strings.TrimSpace(m)] {
			return strings.TrimSpace(m)
		}
	}
	return ""
}

// ParseError is one skipped line/element: the run continues with the
// valid entries. Line is a 1-based line number for .txt/.md, and a
// 1-based element index for .json.
type ParseError struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// Result is the outcome of parsing one targets file.
type Result struct {
	Entries    []Entry      `json:"entries"`
	Errors     []ParseError `json:"errors"`
	Duplicates int          `json:"duplicates"` // repeated host:port lines, first kept
}

// ParseFile parses a targets file by its extension (.txt, .json,
// .md). An unknown extension is an error.
func ParseFile(path string) (*Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseBytes(path, data)
}

// ParseBytes dispatches on the file name's extension.
func ParseBytes(name string, data []byte) (*Result, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt":
		return ParseText(data), nil
	case ".json":
		return ParseJSON(data)
	case ".md", ".markdown":
		return ParseMarkdown(data), nil
	default:
		return nil, fmt.Errorf("unknown targets file type %q (use .txt, .json or .md)", filepath.Ext(name))
	}
}

// Normalize turns one raw token into a host and a port. It strips an
// http(s):// scheme, any path/query/fragment, and a trailing dot.
// Ports 80/443 normalize to 0 (default https). Anything else that
// is not a plausible hostname is an error — never a silent guess.
func Normalize(raw string) (host string, port int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		if scheme != "http" && scheme != "https" {
			return "", 0, fmt.Errorf("unsupported scheme %q (use http:// or https://, or a bare host)", scheme)
		}
		s = s[i+3:]
	}
	if strings.Contains(s, "@") {
		return "", 0, fmt.Errorf("userinfo (user@host) is not allowed in a target")
	}
	// Cut path, query and fragment.
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	// Port: the suffix after the LAST colon must be numeric. A
	// non-numeric suffix means an IPv6 literal or a typo — both are
	// rejected with a clear message, never guessed.
	if i := strings.LastIndex(s, ":"); i >= 0 {
		pstr := s[i+1:]
		if pstr == "" {
			return "", 0, fmt.Errorf("trailing colon with no port in %q", raw)
		}
		p, perr := strconv.Atoi(pstr)
		if perr != nil || strings.Contains(s[:i], ":") {
			return "", 0, fmt.Errorf("bad port in %q (IPv6 literals are not supported — use a hostname)", raw)
		}
		if p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("port %d out of range (1..65535) in %q", p, raw)
		}
		if p == 80 || p == 443 {
			p = 0 // default https
		}
		port = p
		s = s[:i]
	}
	host = strings.ToLower(s)
	if !validHost(host) {
		return "", 0, fmt.Errorf("not a valid hostname: %q", raw)
	}
	return host, port, nil
}

var (
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	ipv4Re  = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$`)
)

// validHost accepts localhost, IPv4, and dotted hostnames with
// valid labels. Underscores, spaces and empty labels are rejected.
func validHost(host string) bool {
	if host == "" || host == "localhost" {
		return host == "localhost"
	}
	if m := ipv4Re.FindStringSubmatch(host); m != nil {
		for _, part := range m[1:] {
			n, _ := strconv.Atoi(part)
			if n > 255 {
				return false
			}
		}
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !labelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// add appends an entry, deduping on host:port (first wins).
func (r *Result) add(e Entry) {
	for _, prev := range r.Entries {
		if prev.Host == e.Host && prev.Port == e.Port {
			r.Duplicates++
			return
		}
	}
	r.Entries = append(r.Entries, e)
}

// ParseText parses .txt: one host/URL per line. Blank lines and
// `#` comments are skipped; an inline " # comment" is allowed.
// Every other line must be exactly one target token.
func ParseText(data []byte) *Result {
	r := &Result{}
	for i, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if j := strings.Index(trim, " #"); j >= 0 {
			trim = strings.TrimSpace(trim[:j])
		}
		if strings.ContainsAny(trim, " \t") {
			r.Errors = append(r.Errors, ParseError{Line: i + 1,
				Message: fmt.Sprintf("expected one target per line, got %q", trim)})
			continue
		}
		host, port, err := Normalize(trim)
		if err != nil {
			r.Errors = append(r.Errors, ParseError{Line: i + 1, Message: err.Error()})
			continue
		}
		r.add(Entry{Raw: trim, Host: host, Port: port})
	}
	return r
}

// ParseJSON parses .json: a top-level array of strings, or of
// objects {"target","modules"?,"notes"?,"out_of_scope"?}, or a
// {"targets": [...]} wrapper around either. Malformed JSON fails
// the whole file; a bad element is recorded and skipped.
func ParseJSON(data []byte) (*Result, error) {
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	// {"targets": [...]} wrapper.
	var wrapped struct {
		Targets []json.RawMessage `json:"targets"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Targets != nil {
		return parseJSONElements(wrapped.Targets)
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return nil, fmt.Errorf("JSON targets must be an array of strings/objects, or {\"targets\": [...]}")
	}
	return parseJSONElements(elems)
}

func parseJSONElements(elems []json.RawMessage) (*Result, error) {
	r := &Result{}
	for i, el := range elems {
		var s string
		if err := json.Unmarshal(el, &s); err == nil {
			host, port, err := Normalize(s)
			if err != nil {
				r.Errors = append(r.Errors, ParseError{Line: i + 1, Message: fmt.Sprintf("element %d: %s", i+1, err)})
				continue
			}
			r.add(Entry{Raw: s, Host: host, Port: port})
			continue
		}
		var obj struct {
			Target     string   `json:"target"`
			Modules    []string `json:"modules"`
			Notes      string   `json:"notes"`
			OutOfScope []string `json:"out_of_scope"`
		}
		if err := json.Unmarshal(el, &obj); err != nil {
			r.Errors = append(r.Errors, ParseError{Line: i + 1,
				Message: fmt.Sprintf("element %d: must be a string or an object with a \"target\" field", i+1)})
			continue
		}
		if obj.Target == "" {
			r.Errors = append(r.Errors, ParseError{Line: i + 1,
				Message: fmt.Sprintf("element %d: object is missing \"target\"", i+1)})
			continue
		}
		if bad := ValidateModules(obj.Modules); bad != "" {
			r.Errors = append(r.Errors, ParseError{Line: i + 1,
				Message: fmt.Sprintf("element %d: unknown module %q (known: %s)", i+1, bad, strings.Join(KnownModules, ","))})
			continue
		}
		host, port, err := Normalize(obj.Target)
		if err != nil {
			r.Errors = append(r.Errors, ParseError{Line: i + 1, Message: fmt.Sprintf("element %d: %s", i+1, err)})
			continue
		}
		r.add(Entry{Raw: obj.Target, Host: host, Port: port,
			Modules: obj.Modules, OutOfScope: obj.OutOfScope, Notes: obj.Notes})
	}
	return r, nil
}

var (
	mdBulletRe = regexp.MustCompile(`^[-*+]\s+(.*)$`)
	mdNumRe    = regexp.MustCompile(`^[0-9]+[.)]\s+(.*)$`)
)

// ParseMarkdown parses .md: list items ("- target", "* target",
// "1. target") plus bare host lines. Headings, code fences and
// prose are ignored. A bad list item is an error (the item is
// explicit intent); a bad bare line is prose and is skipped.
func ParseMarkdown(data []byte) *Result {
	r := &Result{}
	inFence := false
	for i, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || trim == "" || strings.HasPrefix(trim, "#") ||
			strings.HasPrefix(trim, "<!--") {
			continue
		}
		if m := mdBulletRe.FindStringSubmatch(trim); m != nil {
			r.parseMDItem(m[1], i+1)
			continue
		}
		if m := mdNumRe.FindStringSubmatch(trim); m != nil {
			r.parseMDItem(m[1], i+1)
			continue
		}
		// Bare line: accept only if the WHOLE line is a target;
		// anything else is prose and is skipped silently.
		if host, port, err := Normalize(trim); err == nil {
			r.add(Entry{Raw: trim, Host: host, Port: port})
		}
	}
	return r
}

// parseMDItem parses one list item's text: the first token is the
// target, the rest (if any) is a note.
func (r *Result) parseMDItem(text string, line int) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	tok := text
	notes := ""
	if j := strings.IndexAny(text, " \t"); j >= 0 {
		tok = text[:j]
		notes = strings.TrimSpace(strings.TrimLeft(text[j:], " \t—-"))
	}
	host, port, err := Normalize(tok)
	if err != nil {
		r.Errors = append(r.Errors, ParseError{Line: line, Message: err.Error()})
		return
	}
	r.add(Entry{Raw: tok, Host: host, Port: port, Notes: notes})
}
