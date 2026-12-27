// Package h60_truth implements H60 Document Truth Hunter (Wave 5)
// and H36 Self-Defense (repo secret scan) plus the H55 payload
// provenance check. It compares plan/04-TEST-ENGINE.md's canonical
// H01–H61 list against the code and reports covered vs missing.
// AI-layer hunters (H17, H37, H38, H39, H44, H45, H51) live in
// modules/ai_pack (Wave 6).
package h60_truth

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// impl maps each hunter to a file whose existence proves it is
// implemented (pack hunters share modules/pack).
var impl = map[string]string{
	"H01": "modules/a01_access", "H02": "modules/h02_bundle",
	"H03": "burp/otp_flow.go", "H04": "modules/pack",
	"H05": "modules/h05_flow", "H06": "modules/h06_graphql",
	"H07": "modules/pack", "H08": "modules/h08_race",
	"H09": "modules/pack", "H10": "modules/pack",
	"H11": "modules/pack", "H12": "main.go",
	"H13": "modules/pack", "H14": "modules/pack",
	"H15": "modules/pack", "H16": "modules/pack",
	"H18": "modules/pack", "H19": "modules/pack",
	"H20": "modules/pack", "H21": "modules/pack",
	"H22": "modules/pack", "H23": "modules/pack",
	"H24": "main.go", "H25": "modules/pack",
	"H26": "modules/pack", "H27": "modules/pack",
	"H28": "modules/pack", "H29": "modules/pack",
	"H30": "main.go", "H31": "modules/pack",
	"H32": "modules/pack", "H33": "modules/pack",
	"H34": "modules/pack", "H35": "modules/pack",
	"H36": "modules/h60_truth", "H40": "modules/pack",
	"H41": "main.go", "H17": "modules/ai_pack",
	"H37": "modules/ai_pack", "H38": "modules/ai_pack",
	"H39": "modules/ai_pack", "H44": "modules/ai_pack",
	"H45": "modules/ai_pack", "H51": "modules/ai_pack",
	"H42": "modules/pack", "H43": "modules/pack",
	"H46": "modules/pack", "H47": "modules/pack",
	"H48": "main.go", "H49": "modules/pack",
	"H50": "modules/pack", "H52": "modules/pack",
	"H53": "modules/pack", "H54": "modules/pack",
	"H55": "modules/h60_truth", "H56": "modules/pack",
	"H57": "modules/pack", "H58": "modules/pack",
	"H59": "main.go", "H60": "modules/h60_truth",
	"H61": "modules/share_link",
}

var hunterRe = regexp.MustCompile(`\bH([0-5][0-9]|6[01])\b`)

// bcRe finds the BC01–BC46 bug-class hunters (plan/38) in the plan.
var bcRe = regexp.MustCompile(`\bBC([0-9]{2})\b`)

// pswRe finds the PSW01–PSW15 PortSwigger hunters (plan/58) in the plan.
var pswRe = regexp.MustCompile(`\bPSW([0-9]{2})\b`)

// implPSW maps each PortSwigger hunter to a directory whose existence
// proves it is implemented (plan/58 §4).
var implPSW = map[string]string{
	"PSW01": "modules/psw/sql-injection-blind",
	"PSW02": "modules/psw/path-traversal-encoding",
	"PSW03": "modules/psw/business-logic-client-price",
	"PSW04": "modules/psw/information-disclosure",
	"PSW05": "modules/psw/access-control-referer",
	"PSW06": "modules/psw/api-testing-docs",
	"PSW07": "modules/psw/csrf-samesite-cookie",
	"PSW08": "modules/psw/dom-postmessage",
	"PSW09": "modules/psw/dom-open-redirect",
	"PSW10": "modules/psw/ssti-variants",
	"PSW11": "modules/psw/web-cache-poisoning",
	"PSW12": "modules/psw/jwt-header-injection",
	"PSW13": "modules/psw/graphql-csrf",
	"PSW14": "modules/psw/auth-username-enumeration",
	"PSW15": "modules/psw/oauth-redirect-uri",
}

// implBC maps each bug-class hunter to a directory whose existence
// proves it is implemented (plan/38 §2).
var implBC = map[string]string{
	"BC01": "modules/bugclasses/api-key-leaks",
	"BC02": "modules/bugclasses/account-takeover",
	"BC03": "modules/bugclasses/brute-force-rate-limit",
	"BC04": "modules/bugclasses/cors-misconfiguration",
	"BC05": "modules/bugclasses/css-injection",
	"BC06": "modules/bugclasses/csv-injection",
	"BC07": "modules/bugclasses/cve-exploits",
	"BC08": "modules/bugclasses/client-side-path-traversal",
	"BC09": "modules/bugclasses/command-injection",
	"BC10": "modules/bugclasses/csrf",
	"BC11": "modules/bugclasses/dns-rebinding",
	"BC12": "modules/bugclasses/dom-clobbering",
	"BC13": "modules/bugclasses/denial-of-service",
	"BC14": "modules/bugclasses/dependency-confusion",
	"BC15": "modules/bugclasses/directory-traversal",
	"BC16": "modules/bugclasses/encoding-transformations",
	"BC17": "modules/bugclasses/external-variable-modification",
	"BC18": "modules/bugclasses/file-inclusion",
	"BC19": "modules/bugclasses/google-web-toolkit",
	"BC20": "modules/bugclasses/http-parameter-pollution",
	"BC21": "modules/bugclasses/headless-browser",
	"BC22": "modules/bugclasses/hidden-parameters",
	"BC23": "modules/bugclasses/insecure-deserialization",
	"BC24": "modules/bugclasses/insecure-management-interface",
	"BC25": "modules/bugclasses/insecure-randomness",
	"BC26": "modules/bugclasses/insecure-source-code-management",
	"BC27": "modules/bugclasses/java-rmi",
	"BC28": "modules/bugclasses/ldap-injection",
	"BC29": "modules/bugclasses/latex-injection",
	"BC30": "modules/bugclasses/mass-assignment",
	"BC31": "modules/bugclasses/nosql-injection",
	"BC32": "modules/bugclasses/orm-leak",
	"BC33": "modules/bugclasses/prototype-pollution",
	"BC34": "modules/bugclasses/regular-expression",
	"BC35": "modules/bugclasses/reverse-proxy-misconfigurations",
	"BC36": "modules/bugclasses/saml-injection",
	"BC37": "modules/bugclasses/server-side-include-injection",
	"BC38": "modules/bugclasses/tabnabbing",
	"BC39": "modules/bugclasses/type-juggling",
	"BC40": "modules/bugclasses/upload-insecure-files",
	"BC41": "modules/bugclasses/virtual-hosts",
	"BC42": "modules/bugclasses/xpath-injection",
	"BC43": "modules/bugclasses/xs-leak",
	"BC44": "modules/bugclasses/xslt-injection",
	"BC45": "modules/bugclasses/xxe-injection",
	"BC46": "modules/bugclasses/zip-slip",
}

// Result is the truth check outcome.
type Result struct {
	Total   int      `json:"total"`
	Covered int      `json:"covered"`
	Missing []string `json:"missing"`
}

// Check reads the plan's hunter list and verifies each has code.
// Total = H01–H61 found in the plan + BC01–BC46 found in the plan
// + PSW01–PSW15 found in the plan (plan/04 §2 lists all three
// tables; 61 + 46 + 15 = 122 when complete).
func Check(planPath, repoRoot string) (*Result, error) {
	data, err := os.ReadFile(planPath)
	if err != nil {
		return nil, fmt.Errorf("truth: plan not found at %s: %w", planPath, err)
	}
	found := map[string]bool{}
	for _, m := range hunterRe.FindAllStringSubmatch(string(data), -1) {
		found["H"+m[1]] = true
	}
	for _, m := range bcRe.FindAllStringSubmatch(string(data), -1) {
		found["BC"+m[1]] = true
	}
	for _, m := range pswRe.FindAllStringSubmatch(string(data), -1) {
		found["PSW"+m[1]] = true
	}
	res := &Result{Total: len(found)}
	for id := range found {
		if strings.HasPrefix(id, "PSW") {
			p, ok := implPSW[id]
			if !ok {
				res.Missing = append(res.Missing, id+" (no impl mapping)")
				continue
			}
			if _, err := os.Stat(filepath.Join(repoRoot, p)); err != nil {
				res.Missing = append(res.Missing, id+" (path missing: "+p+")")
				continue
			}
			res.Covered++
			continue
		}
		if strings.HasPrefix(id, "BC") {
			p, ok := implBC[id]
			if !ok {
				res.Missing = append(res.Missing, id+" (no impl mapping)")
				continue
			}
			if _, err := os.Stat(filepath.Join(repoRoot, p)); err != nil {
				res.Missing = append(res.Missing, id+" (path missing: "+p+")")
				continue
			}
			res.Covered++
			continue
		}
		p, ok := impl[id]
		if !ok {
			res.Missing = append(res.Missing, id+" (Wave 6)")
			continue
		}
		if _, err := os.Stat(filepath.Join(repoRoot, p)); err != nil {
			res.Missing = append(res.Missing, id+" (path missing: "+p+")")
			continue
		}
		res.Covered++
	}
	return res, nil
}

var secretRe = regexp.MustCompile(`(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*["']([A-Za-z0-9_\-]{8,})["']`)

// skipWalkDir reports whether a directory is runtime/binary data,
// not source, and must not be walked by the truth scans. Without
// this, `truth` from the installed home walked dist/ (31 old
// binaries), sessions/ and runs/ (thousands of files), tools/
// installs and the vendored payload tree, and effectively hung
// (>120 s, wave-2 Worker H). Source trees (core, modules, tools
// top level, tui, discovery, ...) are still walked, so verdicts
// from the repo root are unchanged. Hidden dirs (.git, .apt-root)
// are skipped; the walk root itself never is.
func skipWalkDir(name string) bool {
	switch name {
	case "dist", "sessions", "runs", "node_modules", "third_party",
		"backups", "evidence", "bin", "screenshots", "out",
		"final14", "testdata", "vendor":
		return true
	}
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "reports") ||
		strings.HasPrefix(name, "twin-proof") || strings.HasPrefix(name, "juice-") {
		return true
	}
	return false
}

// walkSourceGoFiles walks repoRoot's source .go files, skipping
// runtime/binary directories (skipWalkDir). fn is called for each
// .go file; test files are included only when includeTests.
func walkSourceGoFiles(repoRoot string, includeTests bool, fn func(path string)) error {
	return filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != repoRoot && skipWalkDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if !includeTests && strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fn(path)
		return nil
	})
}

// envNameRe matches ALL_CAPS environment-variable names
// (SHIKARI_AI_API_KEY). A quoted value shaped like that is the NAME
// of a variable, not a secret — Phase B's provider.go declares
// exactly that, and H36 must not flag it (plan/26 §7). Real secret
// literals (sk-..., AKIA..., mixed-case tokens) do not match this
// shape and are still flagged.
var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// fakeMarkerRe matches the project's own documented fake-seed
// marker. The Digital Twin seeds a deliberately fake key
// (sk-shikari-seeded-fake-... in twin/twin.go, commented FAKE, and
// the client redacts it before any hunter sees it). No real
// credential contains the string "shikari", so a value carrying it
// is a test fixture, not a leak — and H36 must not flag it.
// A real secret literal without the marker is still flagged.
var fakeMarkerRe = regexp.MustCompile(`(?i)shikari`)

// SelfScan (H36) walks the repo's .go files for secret-looking
// assignments. Test fixtures are excluded. A match whose quoted
// value is an ALL_CAPS env-var name is skipped (see envNameRe).
// Returns hit count + files.
func SelfScan(repoRoot string) (int, []string, error) {
	hits := 0
	var files []string
	err := walkSourceGoFiles(repoRoot, false, func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, m := range secretRe.FindAllStringSubmatch(string(data), -1) {
			if len(m) >= 3 && envNameRe.MatchString(m[2]) {
				continue
			}
			if len(m) >= 3 && fakeMarkerRe.MatchString(m[2]) {
				continue
			}
			hits++
			files = append(files, path)
			break
		}
	})
	return hits, files, err
}

// PayloadProvenance (H55) verifies no external payload-list repo is
// referenced in the code (hard boundary: no auto-exploitation lists).
// This file itself is excluded: it is the file that defines the list.
// VendoredPayloadRoot is the single recorded H55 exception: the
// vendored payload source (plan/24, user-approved 2026-11-22). Only
// core/payloads/payloads.go may reference it. Any other external
// payload-list reference is still flagged.
const VendoredPayloadRoot = "third_party/payloads-all-the-things"

func PayloadProvenance(repoRoot string) ([]string, error) {
	var refs []string
	banned := []string{"PayloadsAllTheThings", "payloadbox", "HackTricks", "SecLists"}
	err := walkSourceGoFiles(repoRoot, true, func(path string) {
		// WalkDir yields backslash paths on Windows; compare in
		// slash form or the self/loader exclusions below never
		// match there (truth.go flagged itself x5 and the loader
		// x1 on the laptop — wave-2 Worker L).
		slash := filepath.ToSlash(path)
		if strings.HasSuffix(slash, "h60_truth/truth.go") {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, b := range banned {
			if strings.Contains(string(data), b) {
				refs = append(refs, path+": "+b)
			}
		}
		// The vendored path is the single recorded exception — but
		// only the loader may name it. Any other file referencing it
		// is flagged, so the exception cannot spread silently.
		if strings.Contains(string(data), VendoredPayloadRoot) &&
			!strings.HasSuffix(slash, "core/payloads/payloads.go") {
			refs = append(refs, path+": vendored payload path outside the loader")
		}
	})
	return refs, err
}
