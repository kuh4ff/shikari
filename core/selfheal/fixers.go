package selfheal

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/payloads"
)

// Redact masks secrets before anything is written to disk, logs
// or reports. It is core.Redact plus the cookie/session patterns
// selfheal itself can meet: `session=...`, `set-cookie: ...`,
// JSON `"cookie": "..."` values and long hex bearer-ish tokens.
// A redacted string must never still contain the secret value —
// every test that feeds a fake cookie asserts exactly that.
var (
	sessionKVRe   = regexp.MustCompile(`(?i)(session\s*=\s*)[^\s;"]+`)
	setCookieRe   = regexp.MustCompile(`(?i)(set-cookie\s*:\s*)[^\r\n]+`)
	jsonCookieRe  = regexp.MustCompile(`(?i)("cookie"\s*:\s*")[^"]*(")`)
	jsonSessionRe = regexp.MustCompile(`(?i)("session"\s*:\s*")[^"]*(")`)
	// A bare 32+ hex run that looks like a token, outside a
	// sentry-trace value (those are normalised, not redacted).
	longHexRe = regexp.MustCompile(`\b[0-9a-f]{40,}\b`)
)

// Redact applies core.Redact and then the selfheal patterns.
func Redact(s string) string {
	s = core.Redact(s)
	s = sessionKVRe.ReplaceAllString(s, "${1}[COOKIE-REDACTED]")
	s = setCookieRe.ReplaceAllString(s, "${1}[COOKIE-REDACTED]")
	s = jsonCookieRe.ReplaceAllString(s, "${1}[COOKIE-REDACTED]${2}")
	s = jsonSessionRe.ReplaceAllString(s, "${1}[COOKIE-REDACTED]${2}")
	s = longHexRe.ReplaceAllString(s, "[TOKEN-REDACTED]")
	return s
}

// ExtractToolName pulls a binary name out of a tool-missing
// error ("binary not on PATH", `exec: "katana": ...`, or
// `katana: binary not found`). "" when it cannot be read.
func ExtractToolName(errText string) string {
	if m := regexp.MustCompile(`exec: "([^"]+)"`).FindStringSubmatch(errText); len(m) == 2 {
		return m[1]
	}
	if m := regexp.MustCompile(`(?i)([a-z][a-z0-9_-]*): binary not found`).FindStringSubmatch(errText); len(m) == 2 {
		return m[1]
	}
	if m := regexp.MustCompile(`(?i)binary not on PATH[^a-z0-9]*([a-z][a-z0-9_-]*)`).FindStringSubmatch(errText); len(m) == 2 {
		return m[1]
	}
	return ""
}

// ExtractRole pulls a session role out of an expiry message
// ("session usera expired", "role userb"). "" when absent.
func ExtractRole(text string) string {
	if m := regexp.MustCompile(`(?i)session\s+([a-z][a-z0-9_-]*)\s+expired`).FindStringSubmatch(text); len(m) == 2 {
		return m[1]
	}
	if m := regexp.MustCompile(`(?i)role\s+([a-z][a-z0-9_-]*)`).FindStringSubmatch(text); len(m) == 2 {
		return m[1]
	}
	return ""
}

// ParseConfigError extracts (file, line) from a scope/targets
// error such as `scope file config/scope.yaml line 7: ...` or
// `targets file line 3 skipped: ...`. ok is false when no
// file+line can be read — the caller then shows the whole
// (redacted) error instead of guessing a line.
func ParseConfigError(errText string) (file string, line int, ok bool) {
	m := regexp.MustCompile(`(\S+\.ya?ml|\S+targets\S*)\s+line\s+(\d+)`).FindStringSubmatch(errText)
	if len(m) == 3 {
		if n, err := strconv.Atoi(m[2]); err == nil {
			return m[1], n, true
		}
	}
	m = regexp.MustCompile(`line\s+(\d+)`).FindStringSubmatch(errText)
	if len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return "", n, true
		}
	}
	return "", 0, false
}

// --- Volatile-token normalisation (plan/43 R2, plan/50 §2.6) ---

var (
	sentryTraceRe = regexp.MustCompile(`(?i)sentry-trace"[^"]*"[0-9a-f]{32}-[0-9a-f]{16}-[01]?"|(?i)sentry-trace["'=\s:]+[0-9a-f]{32}-[0-9a-f]{16}-[01]?`)
	baggageRe     = regexp.MustCompile(`(?i)baggage["'=\s:]+[^"'\s<>]+`)
	uuidRe        = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexRunRe      = regexp.MustCompile(`\b[0-9a-f]{16,}\b`)
	nonceRe       = regexp.MustCompile(`(?i)(nonce|csrf|_token)["'=\s:]+[A-Za-z0-9._\-+/=]{8,}`)
	hexDigitsRe   = regexp.MustCompile(`\b\d{6,}\b`)
)

// NormalizeForDiff strips per-request random tokens from a
// response body so two fetches of the same page compare equal:
// sentry-trace / baggage values, UUIDs, hex runs ≥16 chars,
// nonces/CSRF tokens and long digit runs. It never strips
// real content — only token-shaped noise.
func NormalizeForDiff(body string) string {
	body = sentryTraceRe.ReplaceAllString(body, "sentry-trace=[TOKEN]")
	body = baggageRe.ReplaceAllString(body, "baggage=[TOKEN]")
	body = uuidRe.ReplaceAllString(body, "[UUID]")
	body = nonceRe.ReplaceAllString(body, "${1}=[TOKEN]")
	body = hexRunRe.ReplaceAllString(body, "[HEX]")
	body = hexDigitsRe.ReplaceAllString(body, "[NUM]")
	return body
}

// DiffIsNoiseOnly reports whether two bodies differ ONLY in
// volatile tokens: after normalisation they are identical.
// A real difference (status, text, structure) survives
// normalisation and returns false.
func DiffIsNoiseOnly(baseline, probe string) bool {
	return NormalizeForDiff(baseline) == NormalizeForDiff(probe)
}

// IsErrorStatus reports whether an HTTP status is an error that
// must never count as a "difference" / hit (plan/43 R3):
// any 5xx, or 0 (connection failure / no reply).
func IsErrorStatus(status int) bool {
	return status == 0 || (status >= 500 && status <= 599)
}

// --- SBOM merge (plan/49 SBOM-FIX-NOTE) ---

type sbomComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type,omitempty"`
}

type sbomDoc struct {
	Components []sbomComponent `json:"components"`
}

// MergeSBOM merges a live SBOM over an existing (possibly
// seeded) one: existing components are kept verbatim, live
// components are appended, deduped by name+version. A
// missing / unreadable / malformed existing file falls back
// to the live-only SBOM — the merge never fails a hunt.
func MergeSBOM(existing, live []byte) ([]byte, error) {
	var liveDoc sbomDoc
	if err := json.Unmarshal(live, &liveDoc); err != nil {
		return nil, fmt.Errorf("live sbom is not valid JSON: %w", err)
	}
	seen := map[string]bool{}
	var merged []sbomComponent
	if len(existing) > 0 {
		var exDoc sbomDoc
		if err := json.Unmarshal(existing, &exDoc); err == nil {
			for _, c := range exDoc.Components {
				if c.Type == "" {
					c.Type = "library"
				}
				key := c.Name + "@" + c.Version
				if !seen[key] {
					seen[key] = true
					merged = append(merged, c)
				}
			}
		}
	}
	for _, c := range liveDoc.Components {
		if c.Type == "" {
			c.Type = "library"
		}
		key := c.Name + "@" + c.Version
		if !seen[key] {
			seen[key] = true
			merged = append(merged, c)
		}
	}
	out, err := json.MarshalIndent(sbomDoc{Components: merged}, "", "  ")
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SBOMComponentNames lists component names in an sbom.json
// (for the merge message). Unparseable input yields nil.
func SBOMComponentNames(data []byte) []string {
	var doc sbomDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	var names []string
	for _, c := range doc.Components {
		names = append(names, c.Name+"@"+c.Version)
	}
	return names
}

// SBOMClobberWouldLose reports whether writing live over
// existing would lose seeded components: any component in
// existing that is absent from live. That is the detector
// for the plan/49 clobber bug at the artifact level.
func SBOMClobberWouldLose(existing, live []byte) bool {
	var exDoc, liveDoc sbomDoc
	if err := json.Unmarshal(existing, &exDoc); err != nil {
		return false
	}
	if err := json.Unmarshal(live, &liveDoc); err != nil {
		return false
	}
	liveSet := map[string]bool{}
	for _, c := range liveDoc.Components {
		liveSet[c.Name+"@"+c.Version] = true
	}
	for _, c := range exDoc.Components {
		if !liveSet[c.Name+"@"+c.Version] {
			return true
		}
	}
	return false
}

// --- Vendor root repair (plan/47 §2.7 BUG 1) ---

// FixVendorRoot repairs a wrong vendor root: the parent
// third_party/ dir becomes the payloads-all-the-things tree
// itself. A root that is already the tree is returned
// unchanged. "" when the input carries no usable base.
func FixVendorRoot(root string) string {
	root = strings.TrimSpace(strings.TrimSuffix(root, "/"))
	if root == "" {
		return ""
	}
	// The vendored tree path lives in exactly one place — the
	// payload loader (payloads.DefaultVendorRoot, the H55
	// recorded exception). Every component below is derived
	// from it so this file never repeats the literal.
	tree := payloads.DefaultVendorRoot
	leaf := filepath.Base(tree)
	parent := filepath.Base(filepath.Dir(tree))
	if strings.HasSuffix(root, leaf) {
		return root
	}
	if strings.HasSuffix(root, parent) {
		return filepath.Join(root, leaf)
	}
	// A root that ends in the repo root or a run dir: the tree
	// lives under third_party/ there.
	if strings.HasSuffix(root, "shikari") || !strings.Contains(root, parent) {
		return filepath.Join(root, tree)
	}
	return root
}

// VendorRootIsParent reports whether root is the parent
// third_party/ dir rather than the tree itself — the exact
// plan/47 BUG 1 shape.
func VendorRootIsParent(root string) bool {
	root = strings.TrimSuffix(strings.TrimSpace(root), "/")
	parent := filepath.Base(filepath.Dir(payloads.DefaultVendorRoot))
	return strings.HasSuffix(root, parent)
}
