// Package payloads loads safe-filtered payload lists from the single
// vendored source (see plan/24-PAYLOAD-INTEGRATION.md). It never
// executes anything: payload files are read from disk at runtime as
// data lines, and only counts plus file:line references leave this
// package. Payload contents are never embedded in Go source, JSON,
// markdown, or logs.
//
// Safety, in order:
//  1. Only registry-mapped files are loadable at all (Mapped /
//     InjectionMapped below). Everything else in the vendored tree is
//     unreachable by construction.
//  2. Name rules: only files under Intruder/, Intruders/ or Files/,
//     only .txt / .fuzz / extensionless, and no file whose name
//     matches a destructive indicator.
//  3. Content denylist: every loaded line is scanned; destructive
//     lines (data destruction, file writes, OS command execution,
//     internal-host references, template-engine object access) are
//     dropped. A file whose lines are all dropped contributes 0.
package payloads

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultVendorRoot is the vendored payload source, relative to the
// repo root (the tool runs from the repo root, like config/ and plan/).
// This literal is the single recorded H55 exception (see
// modules/h60_truth): references to this path are allowed; any other
// external payload-list reference is still flagged.
const DefaultVendorRoot = "third_party/payloads-all-the-things"

// MaxLineLen caps a single payload line. Longer lines are dropped:
// a safe probe is short, and a giant line is not a probe.
const MaxLineLen = 4096

// HunterMap is one registry row: a hunter and the payload files it
// may load. It mirrors payloads/registry.yaml (the human-readable
// source of truth); this table is what the loader enforces.
type HunterMap struct {
	Hunter   string
	Category string
	Dir      string // category-relative dir, e.g. "XSS Injection/Intruders"
	Files    []string
}

// Mapped hunters (4 of 60). Every other hunter stays passive: no
// mapping exists for it, so the loader returns nothing for it.
var Mapped = []HunterMap{
	{Hunter: "H13", Category: "Web Cache Deception", Dir: "Web Cache Deception/Intruders",
		Files: []string{"param_miner_lowercase_headers.txt"}},
	{Hunter: "H14", Category: "CRLF Injection", Dir: "CRLF Injection/Files",
		Files: []string{"crlfinjection.txt"}},
	{Hunter: "H15", Category: "Open Redirect", Dir: "Open Redirect/Intruder",
		Files: []string{"Open-Redirect-payloads.txt", "open_redirect_wordlist.txt", "openredirects.txt"}},
	{Hunter: "H16", Category: "XSS Injection", Dir: "XSS Injection/Intruders",
		Files: []string{
			"0xcela_event_handlers.txt", "BRUTELOGIC-XSS-JS.txt", "BRUTELOGIC-XSS-STRINGS.txt",
			"IntrudersXSS.txt", "JHADDIX_XSS.txt", "MarioXSSVectors.txt", "RSNAKE_XSS.txt",
			"XSSDetection.txt", "XSS_Polyglots.txt", "jsonp_endpoint.txt",
			"port_swigger_xss_cheatsheet_event_handlers.txt", "xss_alert.txt",
			"xss_alert_identifiable.txt", "xss_payloads_quick.txt", "xss_swf_fuzz.txt",
		}},
}

// InjectionMap is one A05 injection class (no H-number) and the
// payload files its detector may load. See modules/a05_injection.
type InjectionMap struct {
	Class    string // "sqli", "ssti", "ldap", "nosql", "ssi"
	Category string
	Dir      string
	Files    []string
}

// InjectionMapped classes. SQLi is error-based detection only: the
// time-based / blind files and the enumeration files are NOT mapped
// (delays are out of scope; enumeration reads schema data). SSTI is
// simple-math evaluation only; the detector ignores every other line.
// LDAP is error-based detection only (filter metacharacters; the
// detector ignores everything but LDAP error signatures). NoSQL is
// error-based detection only — the prober's nosqlUsable filter drops
// server-side-JS lines ($where, mapReduce, function(, sleep() and
// db.*) before anything is sent. SSI is inert-echo detection only —
// the prober's ssiUsable filter keeps only <!--#echo lines; #exec
// (command execution), #include (file read), #config, #printenv,
// #fsize and #flastmod lines are never sent.
var InjectionMapped = []InjectionMap{
	{Class: "sqli", Category: "SQL Injection", Dir: "SQL Injection/Intruder",
		Files: []string{"Generic_ErrorBased.txt", "Generic_UnionSelect.txt", "Generic_Fuzz.txt"}},
	{Class: "ssti", Category: "Server Side Template Injection", Dir: "Server Side Template Injection/Intruder",
		Files: []string{"ssti.fuzz"}},
	{Class: "ldap", Category: "LDAP Injection", Dir: "LDAP Injection/Intruder",
		Files: []string{"LDAP_FUZZ.txt", "LDAP_FUZZ_SMALL.txt"}},
	{Class: "nosql", Category: "NoSQL Injection", Dir: "NoSQL Injection/Intruder",
		Files: []string{"MongoDB.txt", "NoSQL.txt"}},
	{Class: "ssi", Category: "Server Side Include Injection", Dir: "Server Side Include Injection/Files",
		Files: []string{"ssi_esi.txt"}},
}

// ExcludedCategories is a defence-in-depth denylist: even if a caller
// asks for one of these, the loader refuses. The mapped tables above
// never name them, so this is a second lock on the same door.
var ExcludedCategories = []string{
	"API Key Leaks", "CVE Exploits", "Command Injection", "Denial of Service",
	"Insecure Deserialization", "Methodology and Resources",
	"Server Side Request Forgery", "Upload Insecure Files",
	"_LEARNING_AND_SOCIALS", "_template_vuln",
}

// destructiveName marks file names that are never loaded, matched
// case-insensitively against the lowercased base name.
var destructiveName = []string{
	"readlocalfiles", "etc-passwd", "etc_passwd", "billion", "denial", "dos",
	"oob", "rce", "exploit", "wrapper", "upload", "lfi2rce", "phpinfo", "meterpreter",
}

// allowedSubdirs are the only directories a payload file may live in.
var allowedSubdirs = map[string]bool{"Intruder": true, "Intruders": true, "Files": true}

// contentDeny is the line-level denylist. Each entry is a case-insensitive
// substring or regex. A line matching ANY entry is dropped.
//
// Deliberately NOT in this list: bare ";" and backticks. Both are
// ordinary characters inside XSS/JS payloads; banning them would gut
// the detection lists. Command execution is blocked by the specific
// patterns below (substitution, shell builtins, known executables),
// not by punctuation.
var contentDenySubstrings = []string{
	// Data destruction / writes (SQL).
	"drop table", "drop database", "drop column", "delete from", "truncate table",
	"into outfile", "into dumpfile", "load_file(", "xp_cmdshell", "insert into",
	"create table", "shutdown",
	// Wrapper / protocol-handler schemes (local-file and code inclusion).
	"php://", "file://", "expect://", "data://", "zip://", "phar://",
	// Internal / metadata hosts (never a probe target).
	"169.254.169.254", "metadata.google.internal", "localhost", "127.0.0.1",
	"::1", "0.0.0.0", "://10.", "://192.168.",
	// Template-engine object access (config dump / RCE primitives).
	"__class__", "__subclasses__", "__mro__", "__globals__", "__builtins__",
	"__dict__", "os.popen", "popen(", "subprocess", "__import__",
}

var contentDenyRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bupdate\s+\w+\s+set\b`), // SQL write
	regexp.MustCompile(`(?i)\bgrant\s+\w+\s+on\b`),   // SQL privilege write
	regexp.MustCompile(`(?i)\$\(`),                   // shell command substitution
	regexp.MustCompile(`(?i)\b(exec|system|passthru|shell_exec)\s*\(`),
	regexp.MustCompile(`(?i)\b(rm\s+-rf|wget\s|curl\s+https?://|nc\s+-[el]|bash\s+-i|/bin/(ba)?sh)\b`),
	regexp.MustCompile(`(?i)://172\.(1[6-9]|2[0-9]|3[01])\.`), // 172.16/12
	regexp.MustCompile(`(?i)\bor\s+1\s*=\s*1\b`),              // bare tautology "or 1=1" (plan/82 fix #1)
}

// Payload is one loaded line. Text lives in memory only and must never
// be written to disk, logs, or reports; File/Line/SHA256 are the
// reproducible reference that may be recorded.
type Payload struct {
	File   string // vendor-relative path, e.g. "XSS Injection/Intruders/xss_alert.txt"
	Line   int    // 1-based line number in the file
	SHA256 string // hex sha256 of the line
	Text   string // the payload line (memory only)
}

// Stats counts what the loader did. No payload contents.
type Stats struct {
	Hunter              string
	FilesRequested      int
	FilesLoaded         int
	FilesExcluded       int // by name/extension/category rules
	FilesMissing        int // listed in the mapping but not on disk
	LinesLoaded         int
	LinesDroppedContent int
	LinesSkippedEmpty   int
	FullyExcludedFiles  int // files whose lines were all dropped
}

// VendorAvailable reports whether the vendored tree exists at root.
func VendorAvailable(vendorRoot string) bool {
	st, err := os.Stat(vendorRoot)
	return err == nil && st.IsDir()
}

// Load returns the safe-filtered payloads for one mapped hunter.
func Load(hunter, vendorRoot string) ([]Payload, Stats, error) {
	for _, m := range Mapped {
		if m.Hunter == hunter {
			return loadFiles(hunter, m.Category, m.Dir, m.Files, vendorRoot)
		}
	}
	return nil, Stats{Hunter: hunter}, fmt.Errorf("payloads: hunter %s has no mapping (stays passive)", hunter)
}

// VendoredTotal returns the number of safe-filtered vendored payloads
// actually loadable from vendorRoot: every mapped hunter plus every
// mapped injection class, after the content denylist and dedup.
// Files that cannot be read contribute 0 (the loader records them as
// missing); a missing tree returns 0. This is the vendored half of
// the total payload count (plan/82 fix #11); the magic half comes
// from GenerateAll.
func VendoredTotal(vendorRoot string) int {
	if !VendorAvailable(vendorRoot) {
		return 0
	}
	total := 0
	for _, m := range Mapped {
		if got, _, err := Load(m.Hunter, vendorRoot); err == nil {
			total += len(got)
		}
	}
	for _, m := range InjectionMapped {
		if got, _, err := LoadClass(m.Class, vendorRoot); err == nil {
			total += len(got)
		}
	}
	return total
}

// LoadClass returns the safe-filtered payloads for one A05 injection class.
func LoadClass(class, vendorRoot string) ([]Payload, Stats, error) {
	for _, m := range InjectionMapped {
		if m.Class == class {
			return loadFiles(class, m.Category, m.Dir, m.Files, vendorRoot)
		}
	}
	return nil, Stats{Hunter: class}, fmt.Errorf("payloads: class %s has no mapping", class)
}

// LoadByRef loads one payload by vendor-relative file path and
// 1-based line number (used by L8 re-confirmation). The file must pass
// the same name and content rules as a mapped load; the line must
// survive the content denylist. Returns the payload or an error.
func LoadByRef(vendorRoot, relFile string, line int) (Payload, error) {
	relFile = filepath.ToSlash(relFile)
	if !nameAllowed(relFile) {
		return Payload{}, fmt.Errorf("payloads: ref %s is not loadable (name rules)", relFile)
	}
	data, err := os.ReadFile(filepath.Join(vendorRoot, filepath.FromSlash(relFile)))
	if err != nil {
		return Payload{}, err
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		return Payload{}, fmt.Errorf("payloads: ref %s line %d out of range", relFile, line)
	}
	text := strings.TrimRight(lines[line-1], "\r")
	if !lineAllowed(text) {
		return Payload{}, fmt.Errorf("payloads: ref %s line %d dropped by content denylist", relFile, line)
	}
	sum := sha256.Sum256([]byte(text))
	return Payload{File: relFile, Line: line, SHA256: hex.EncodeToString(sum[:]), Text: text}, nil
}

// Ref returns the reproducible reference for a payload, safe to record.
func (p Payload) Ref() string {
	return p.File + ":" + itoa(p.Line) + " sha256:" + p.SHA256
}

func loadFiles(id, category, dir string, files []string, vendorRoot string) ([]Payload, Stats, error) {
	st := Stats{Hunter: id, FilesRequested: len(files)}
	if isExcludedCategory(category) {
		st.FilesExcluded = len(files)
		return nil, st, fmt.Errorf("payloads: category %q is excluded, never loaded", category)
	}
	seen := map[string]bool{}
	var out []Payload
	for _, name := range files {
		rel := dir + "/" + name
		if !nameAllowed(rel) {
			st.FilesExcluded++
			continue
		}
		data, err := os.ReadFile(filepath.Join(vendorRoot, filepath.FromSlash(rel)))
		if err != nil {
			st.FilesMissing++
			continue
		}
		loaded := 0
		for i, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimRight(raw, "\r")
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				st.LinesSkippedEmpty++
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				st.LinesSkippedEmpty++
				continue
			}
			if len(line) > MaxLineLen {
				st.LinesDroppedContent++
				continue
			}
			if !lineAllowed(line) {
				st.LinesDroppedContent++
				continue
			}
			sum := sha256.Sum256([]byte(line))
			key := hex.EncodeToString(sum[:])
			if seen[key] {
				continue // dedup across files: first occurrence wins
			}
			seen[key] = true
			out = append(out, Payload{File: rel, Line: i + 1, SHA256: key, Text: line})
			loaded++
		}
		if loaded == 0 {
			st.FullyExcludedFiles++
		} else {
			st.FilesLoaded++
		}
		st.LinesLoaded += loaded
	}
	return out, st, nil
}

// nameAllowed enforces the name rules: subdir, extension, destructive
// indicators. It takes a vendor-relative path with forward slashes.
func nameAllowed(rel string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) < 3 {
		return false
	}
	sub := parts[len(parts)-2]
	if !allowedSubdirs[sub] {
		return false
	}
	base := strings.ToLower(parts[len(parts)-1])
	ext := filepath.Ext(base)
	if ext != "" && ext != ".txt" && ext != ".fuzz" {
		return false
	}
	for _, bad := range destructiveName {
		if strings.Contains(base, bad) {
			return false
		}
	}
	return true
}

// lineAllowed enforces the content denylist on one line.
func lineAllowed(line string) bool {
	lower := strings.ToLower(line)
	for _, bad := range contentDenySubstrings {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for _, re := range contentDenyRes {
		if re.MatchString(line) {
			return false
		}
	}
	return true
}

func isExcludedCategory(category string) bool {
	for _, c := range ExcludedCategories {
		if c == category {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
