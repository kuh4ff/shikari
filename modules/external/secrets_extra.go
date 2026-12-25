// JS secret scanners + gitleaks, Batch 3 (wire-all Phase 2,
// 2026-11-28): jsluice, jsleak, jsubfinder, gitleaks. Hunt-phase
// runners called from runExternalTools, after trufflehog — the
// same candidate shape (Low / Medium, CWE-798, sha256-only proof)
// and the same three safety rules as trufflehog.go, which are
// load-bearing here too:
//  1. --no-verification ALWAYS (jsluice/jsleak/jsubfinder/
//     gitleaks have no verify step in any argv below — a found
//     secret is UNVERIFIED by construction: Low severity,
//     Medium confidence, "rotate the credential and re-scan").
//  2. The secret VALUE is never stored. Every parser hashes the
//     value (sha256) at parse time and drops it; a candidate
//     carries rule + file + hash only. A re-run reproduces the
//     value for the triager; our artifacts never hold it.
//  3. Every URL a tool fetches is pre-filtered with HostAllowed.
//     jsluice and jsleak/jsleak's fetch and jsubfinder's fetch
//     run on the tools' OWN HTTP clients, not the scope-guarded
//     Go client — so the input lists are built from in-scope
//     inventory rows only (collectTrufflehogJS), and no tool
//     ever receives a URL list built from another tool's output.
//
// Per-tool shape (see REPORT.md for the full drift notes):
//   - jsluice: staged JS files (never remote URLs as args —
//     the tool would fetch them itself). `urls` mode extracts
//     endpoints (JSONL, resolved against the file's source
//     origin in Go); `secrets` mode extracts secrets (JSONL
//     kind/data/severity — data/context HOLD THE RAW VALUES,
//     hashed at parse time). CGO build (tree-sitter): built
//     CGO_ENABLED=1 with the portable 64-bit Winlibs GCC at
//     D:\tools\mingw64-winlibs153\mingw64\bin (the installer
//     wires that compiler in for `tools install` -- see
//     compilerProbe in tools/install.go; $SHIKARI_MINGW64_BIN
//     overrides) and placed in dist\tools + src\bin, like
//     jsleak/afrog. If Resolve still misses it, graceful
//     skip with the install hint. Do NOT fake it.
//   - jsleak: stdin = JS URLs (the tool fetches them itself),
//     `-pattern <file>` REQUIRED (there is NO -l flag —
//     pipelines.json's "-l {input_file}" is wrong; the v2
//     README's flags are -json/-pattern/-timeout/-verbose).
//     Output is "[+] Url:/Pattern:/Match:" triples; Match
//     holds the raw value (hashed). The patterns file is
//     resolved from $SHIKARI_JSLEAK_PATTERNS, then
//     ~/.config/jsleak/patterns.txt, then ./jsleak-patterns.txt;
//     with none present the run skips with a reason instead of
//     inventing patterns.
//   - jsubfinder: input file = JS URLs (the tool fetches them
//     itself; -K/--nossl defaults true — the tool skips TLS
//     verification by default, documented not changed).
//     `search -f <in> -o <out> -s <secrets> -S`; -o holds
//     subdomains (recorded in jsubfinder.json — they seed the
//     NEXT discover; no exported AddURL merge exists yet, same
//     as dirsearch), -s holds "<Rule> <secret> found in content
//     of <url>" lines (the secret is hashed, never stored).
//     Secrets need ~/.jsf_signatures.yaml; without it the run
//     still finds subdomains/endpoints and says so.
//   - gitleaks: HARD GATE — only when an in-scope exposed .git
//     is found (GET <root>/.git/HEAD returns 200 with a "ref:"
//     body). NEVER on live-site HTML. A bounded set of .git text
//     files (HEAD, config, packed-refs, logs/HEAD, description,
//     info/exclude) is staged and scanned with `detect --no-git
//     --source <dir> --report-format json --report-path <file>`
//     (gitleaks exits 1 when leaks are found — tolerated).
//     Full git HISTORY needs a clone; that is a manual
//     follow-up, not something this runner pretends to do.
//
// secretz is NOT wired in this file — see REPORT.md §"secretz:
// unwired with proof": the lc/secretz binary is a Travis CI
// org scanner (secretz -t Organization), not a JS secret
// scanner; pipelines.json's "-f {input_file}" invocation does
// not exist. Wiring it would be faking a tool.
//
// OPEN FOLLOW-UP (not fixed here): pack.FetchJSChunks
// (modules/pack/js.go:339) fetches inventory.js endpoints via
// c.GetFull with NO scope pre-check — the same shape as the
// BC22 fix. These runners pre-check scope themselves
// (collectTrufflehogJS + HostAllowed); the pack fix needs a
// scope parameter threaded through FetchJSChunks' callers and
// is out of this batch.
package external

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// Timeouts per secret scan. Each tool scans at most 20 staged
// files (or fetches at most 20 URLs); 120s bounds one tool.
const secretScanTimeout = 120 * time.Second

// maxGitleaksRoots caps the in-scope roots probed for an exposed
// .git per hunt (one HEAD GET each — cheap, but bounded).
const maxGitleaksRoots = 5

// gitTextFiles is the bounded set of .git text files staged for
// the gitleaks scan when an exposed .git is found. Binary files
// (index, pack files, objects) are deliberately NOT fetched: a
// full-history scan needs a clone (manual follow-up).
var gitTextFiles = []string{
	"HEAD",
	"config",
	"packed-refs",
	"logs/HEAD",
	"description",
	"info/exclude",
	"COMMIT_EDITMSG",
}

// secretHit is one detector hit with the secret already reduced
// to its hash. Raw is NEVER stored in this struct — each parser
// hashes the value and drops it (see the package comment).
type secretHit struct {
	Rule    string // detector / rule / kind name
	File    string // temp path (staged) or source URL (tool-reported)
	RawHash string // sha256 hex of the raw secret value
}

// hashSecretValue returns the sha256 hex of a secret value. The
// value itself must never be stored, logged, or put in a proof.
func hashSecretValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// secretProof builds the uniform proof string for a secret
// candidate: "tool:<tool> rule:<rule> sha256:<hash> file=<url>
// verified=false | ...". The rule sits between "rule:" and
// " sha256:" so ReconfirmJSSecret can recover it even when the
// rule name contains spaces (jsubfinder rule names do).
func secretProof(tool, rule, hash, src string) string {
	return fmt.Sprintf("tool:%s rule:%s sha256:%s file=%s verified=false | %s %s pattern in %s; secret value never stored — rotate the credential and re-scan to confirm removal",
		tool, rule, hash, src, tool, rule, src)
}

// normalizeStagedPath converts a tool-reported staged path to the
// form used as a fileOf key (filepath.Join on the host OS).
// gitleaks reports forward-slash paths even on Windows, where the
// staged keys use backslashes — without this the fileOf lookup
// silently drops the hit (Batch 3 laptop bug, 2026-11-28:
// TestRunGitleaksLiveLocalhost, 0 candidates). On Linux it is a
// no-op (FromSlash is identity, Clean is already the Join form).
func normalizeStagedPath(p string) string {
	return filepath.Clean(filepath.FromSlash(p))
}

// lookupStaged finds a tool-reported staged path in fileOf: exact
// first (fixture keys and already-native paths), then the
// normalized form (a forward-slash report path against backslash
// staged keys on Windows). Exact-first matters: a forward-slash
// fixture key such as "/tmp/abc.js" must still match on Windows,
// where normalizing the lookup alone would turn it into
// "\tmp\abc.js" and miss.
func lookupStaged(fileOf map[string]string, p string) (string, bool) {
	if v, ok := fileOf[p]; ok {
		return v, true
	}
	v, ok := fileOf[normalizeStagedPath(p)]
	return v, ok
}

// secretCandidates turns parsed hits into candidates: one per
// distinct (rule, source URL, hash). fileOf maps a staged temp
// path back to its source URL; a File that already looks like a
// URL is used as-is (jsubfinder/jsleak report URLs, not paths).
func secretCandidates(tool, module, idPrefix string, hits []secretHit, fileOf map[string]string) []core.Candidate {
	seen := map[string]bool{}
	var cands []core.Candidate
	n := 0
	for _, h := range hits {
		src := h.File
		if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
			mapped, ok := lookupStaged(fileOf, h.File)
			if !ok {
				continue
			}
			src = mapped
		}
		key := h.Rule + "\n" + src + "\n" + h.RawHash
		if seen[key] {
			continue
		}
		seen[key] = true
		n++
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("%s-%03d", idPrefix, n),
			Module:     module,
			Title:      tool + ": " + h.Rule + " secret pattern in " + src,
			URL:        src,
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A07",
			CWE:        "CWE-798",
			Proof:      secretProof(tool, h.Rule, h.RawHash, src),
		})
	}
	return cands
}

// stageSecretJS fetches the inventory's JavaScript files through
// the scope-guarded client into a temp dir (same staging as
// RunTrufflehog: one file per URL, named by the URL's sha256 so
// a URL path can never become a filesystem path) and returns the
// dir, the temp-path -> source-URL map, the fetch count, and a
// skip reason (non-empty when the run did not happen). The
// caller removes the dir.
func stageSecretJS(c *core.Client, inv discovery.Inventory, s *core.Scope, tool string) (string, map[string]string, int, string) {
	jsURLs := collectTrufflehogJS(inv, s)
	if len(jsURLs) == 0 {
		return "", nil, 0, tool + ": no JavaScript files in the inventory"
	}
	tmp, err := os.MkdirTemp("", "shikari-"+tool+"-*")
	if err != nil {
		return "", nil, 0, tool + ": cannot make temp dir: " + err.Error()
	}
	fileOf := map[string]string{}
	fetched := 0
	for _, u := range jsURLs {
		// Raw body: the scanner must see the real bytes — GetFull
		// redacts secret shapes out of the staged file before the
		// scanner runs (wire-all Phase 2, Batch 3 redaction fix).
		res, err := c.GetFullRaw(u)
		if err != nil || res == nil || res.Status != 200 {
			continue
		}
		sum := sha256.Sum256([]byte(u))
		p := filepath.Join(tmp, hex.EncodeToString(sum[:])+".js")
		if err := os.WriteFile(p, []byte(res.Body), 0o644); err != nil {
			continue
		}
		fileOf[p] = u
		fetched++
	}
	if fetched == 0 {
		_ = os.RemoveAll(tmp)
		return "", nil, 0, tool + ": no JavaScript files could be fetched"
	}
	return tmp, fileOf, fetched, ""
}

// stageOneSecretFile fetches one URL into a temp dir for
// re-confirmation and returns the dir, the staged path, and a
// skip reason.
func stageOneSecretFile(c *core.Client, fileURL, tool string) (string, string, string) {
	// Raw body, same reason as stageSecretJS: re-confirmation
	// re-scans the staged file, so it must hold the real bytes.
	res, err := c.GetFullRaw(fileURL)
	if err != nil || res == nil || res.Status != 200 {
		return "", "", tool + ": re-fetch of the file failed"
	}
	tmp, err := os.MkdirTemp("", "shikari-"+tool+"-reconfirm-*")
	if err != nil {
		return "", "", tool + ": cannot make temp dir: " + err.Error()
	}
	sum := sha256.Sum256([]byte(fileURL))
	p := filepath.Join(tmp, hex.EncodeToString(sum[:])+".js")
	if err := os.WriteFile(p, []byte(res.Body), 0o644); err != nil {
		_ = os.RemoveAll(tmp)
		return "", "", tool + ": cannot stage the file: " + err.Error()
	}
	return tmp, p, ""
}

// ---------------------------------------------------------------- jsluice

// jsluiceURL is one line of `jsluice urls` JSONL output.
type jsluiceURL struct {
	URL      string `json:"url"`
	Method   string `json:"method"`
	Type     string `json:"type"`
	Filename string `json:"filename"`
}

// jsluiceSecret is one line of `jsluice secrets` JSONL output.
// Data and Context HOLD THE RAW SECRET VALUES — the parser
// hashes them and drops them, never storing either field.
type jsluiceSecret struct {
	Kind     string         `json:"kind"`
	Data     map[string]any `json:"data"`
	Filename string         `json:"filename"`
	Severity string         `json:"severity"`
}

// JSLuiceSummary is jsluice.json: the staged files scanned, the
// secrets found (candidates), and the endpoints the urls mode
// extracted (recorded — they seed the NEXT discover; the hunt
// does not rewrite inventory.json mid-run).
type JSLuiceSummary struct {
	Tool           string   `json:"tool"`
	Found          bool     `json:"found"`
	Ran            bool     `json:"ran"`
	Note           string   `json:"note,omitempty"`
	FilesScanned   int      `json:"files_scanned"`
	SecretsFound   int      `json:"secrets_found"`
	EndpointsFound int      `json:"endpoints_found"`
	Endpoints      []string `json:"endpoints,omitempty"`
	Generated      string   `json:"generated"`
}

// parseJSLuiceURLs parses `jsluice urls` JSONL into endpoint
// URLs. Relative URLs are resolved against the staged file's
// source origin (the tool was run without -R, so resolution
// happens here in Go); absolute URLs are kept and scope-checked
// by the caller. A line that is not JSON is skipped — the
// endpoint list is a corroborating feed, not a finding.
func parseJSLuiceURLs(data []byte, fileOf map[string]string, s *core.Scope) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var u jsluiceURL
		if err := json.Unmarshal([]byte(line), &u); err != nil || u.URL == "" {
			continue
		}
		src, ok := lookupStaged(fileOf, u.Filename)
		if !ok {
			// The tool reports the staged temp path as the
			// filename; an unmapped filename cannot be
			// attributed to a source origin.
			continue
		}
		if strings.Contains(u.URL, "EXPR") {
			continue // batch10: jsluice placeholder, not a real endpoint
		}
		resolved := u.URL
		if !strings.HasPrefix(resolved, "http://") && !strings.HasPrefix(resolved, "https://") {
			base, err := url.Parse(src)
			if err != nil {
				continue
			}
			rel, err := url.Parse(resolved)
			if err != nil {
				continue
			}
			resolved = base.ResolveReference(rel).String()
		}
		parsed, err := url.Parse(resolved)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			continue
		}
		if !s.HostAllowed(parsed.Hostname()) {
			continue
		}
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		out = append(out, resolved)
	}
	return out
}

// parseJSLuiceSecrets parses `jsluice secrets` JSONL into hits.
// The secret value is every string in Data, joined in sorted
// key order and hashed — the values themselves are dropped
// (Data and Context are never copied out of this function).
func parseJSLuiceSecrets(data []byte) []secretHit {
	var hits []secretHit
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var sec jsluiceSecret
		if err := json.Unmarshal([]byte(line), &sec); err != nil {
			continue
		}
		kind := strings.TrimSpace(sec.Kind)
		if kind == "" || sec.Filename == "" || len(sec.Data) == 0 {
			continue
		}
		keys := make([]string, 0, len(sec.Data))
		for k := range sec.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, k+"="+stringifySecretValue(sec.Data[k]))
		}
		hits = append(hits, secretHit{
			Rule:    kind,
			File:    sec.Filename,
			RawHash: hashSecretValue(strings.Join(parts, "\n")),
		})
	}
	return hits
}

// stringifySecretValue renders one jsluice Data value for
// hashing. Only strings, numbers and bools are flattened; a
// nested object/array is marshalled compactly. The result is
// hashed by the caller — it is never stored.
func stringifySecretValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}

// runJSLuiceMode runs one jsluice mode over the staged files and
// returns its stdout. The files are passed as arguments (the
// tool also accepts remote URLs as arguments — NEVER used: the
// tool would fetch them itself, outside the scope guard).
func runJSLuiceMode(files []string, mode string, strat *strategy.Strategy) ([]byte, error) {
	path, _, ok := tools.Resolve("jsluice")
	if !ok {
		return nil, fmt.Errorf("jsluice not installed - run `shikari tools install jsluice`")
	}
	argv := append([]string{path, mode}, files...)
	// NDJSON stdout parsed by caller: empty stdout on exit 0 is
	// a proven 0 records for this mode, not degraded-empty.
	parseFn := func(out []byte, exit int) int {
		n := 0
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		return n
	}
	out, _, timedOut, runErr := runReconWithStrategyParsed("", secretScanTimeout, -1, strat, parseFn, argv...)
	if timedOut {
		return nil, fmt.Errorf("jsluice %s timed out after %s", mode, secretScanTimeout)
	}
	if runErr != nil && len(out) == 0 {
		// batch10: never tail stdout here - secrets mode output
		// carries raw secret values.
		return nil, fmt.Errorf("jsluice %s failed: %v", mode, runErr)
	}
	return out, nil
}

// RunJSLuice extracts secrets and endpoints from the inventory's
// JavaScript files with jsluice and returns one candidate per
// distinct secret. The endpoints the urls mode finds are
// recorded in jsluice.json (they seed the next discover — the
// hunt does not rewrite inventory.json mid-run). skip is
// non-empty when the run did not happen (missing binary, no JS
// files, nothing fetchable); err is non-nil only when the scan
// itself failed.
func RunJSLuice(c *core.Client, inv discovery.Inventory, s *core.Scope, outDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if _, _, ok := tools.Resolve("jsluice"); !ok {
		return nil, "jsluice not installed - run `shikari tools install jsluice`", nil
	}
	tmp, fileOf, fetched, skip := stageSecretJS(c, inv, s, "jsluice")
	if skip != "" {
		return nil, skip, nil
	}
	defer os.RemoveAll(tmp)
	var files []string
	for p := range fileOf {
		files = append(files, p)
	}
	sort.Strings(files)
	sum := JSLuiceSummary{Tool: "jsluice", Found: true, FilesScanned: fetched}
	urlsOut, err := runJSLuiceMode(files, "urls", strat)
	if err != nil {
		return nil, "", err
	}
	sum.Endpoints = parseJSLuiceURLs(urlsOut, fileOf, s)
	sum.EndpointsFound = len(sum.Endpoints)
	secretsOut, err := runJSLuiceMode(files, "secrets", strat)
	if err != nil {
		return nil, "", err
	}
	hits := parseJSLuiceSecrets(secretsOut)
	cands := secretCandidates("jsluice", "tools_jsluice", "EV-JSLUICE", hits, fileOf)
	sum.SecretsFound = len(cands)
	sum.Ran = true
	sum.Note = fmt.Sprintf("jsluice: %d JS file(s) scanned, %d secret(s) found, %d endpoint(s) extracted (see jsluice.json)", fetched, len(cands), sum.EndpointsFound)
	sum.Generated = time.Now().UTC().Format(time.RFC3339)
	if err := writeReconSummary(outDir, "jsluice.json", sum); err != nil {
		return cands, "jsluice: cannot write jsluice.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// ----------------------------------------------------------------- jsleak

// JSLeakSummary is jsleak.json: the URLs scanned and the secrets
// found (candidates). The patterns file that was used is named
// so a later run can reproduce the scan.
type JSLeakSummary struct {
	Tool         string `json:"tool"`
	Found        bool   `json:"found"`
	Ran          bool   `json:"ran"`
	Note         string `json:"note,omitempty"`
	URLsScanned  int    `json:"urls_scanned"`
	SecretsFound int    `json:"secrets_found"`
	PatternsFile string `json:"patterns_file"`
	Generated    string `json:"generated"`
}

// resolveJSLeakPatterns finds the jsleak -pattern file: the
// $SHIKARI_JSLEAK_PATTERNS env var first, then
// ~/.config/jsleak/patterns.txt, then ./jsleak-patterns.txt
// (the repo ships patterns.txt — the install lane should place
// it at one of these paths). "" when none exists: the caller
// skips with a reason instead of inventing patterns.
func resolveJSLeakPatterns() string {
	if p := strings.TrimSpace(os.Getenv("SHIKARI_JSLEAK_PATTERNS")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if p := filepath.Join(home, ".config", "jsleak", "patterns.txt"); fileExists(p) {
			return p
		}
	}
	// No CWD fallback: a patterns file dropped in the working
	// directory by an untrusted checkout must never be executed
	// as scan rules. Env or ~/.config only.
	return ""
}

// dataFileHash returns sha256[:16] of a data file for summary
// provenance (patterns/signatures), "" when unreadable.
func dataFileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// scopeFilterSecretHits drops hits whose reported URL host is
// out of scope (tool-reported URLs are untrusted), returns
// kept + dropped count.
func scopeFilterSecretHits(hits []secretHit, s *core.Scope) ([]secretHit, int) {
	if s == nil {
		return hits, 0
	}
	var kept []secretHit
	dropped := 0
	for _, h := range hits {
		if u, err := url.Parse(h.File); err == nil && u.Host != "" && !s.HostAllowed(u.Hostname()) {
			dropped++
			continue
		}
		kept = append(kept, h)
	}
	return kept, dropped
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// parseJSLeak parses jsleak stdout triples:
//
//	[+] Url: <url>
//	[+] Pattern: <pattern>
//	[+] Match: <value>
//
// The Match value is the raw secret — it is hashed here and
// dropped. A Match without a preceding Url is skipped (it
// cannot be attributed to a source file).
func parseJSLeak(data []byte) []secretHit {
	var hits []secretHit
	curURL, curPattern := "", ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "[+] Url:"):
			curURL = strings.TrimSpace(strings.TrimPrefix(line, "[+] Url:"))
			curPattern = ""
		case strings.HasPrefix(line, "[+] Pattern:"):
			curPattern = strings.TrimSpace(strings.TrimPrefix(line, "[+] Pattern:"))
		case strings.HasPrefix(line, "[+] Match:"):
			if curURL == "" || curPattern == "" {
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(line, "[+] Match:"))
			if val == "" {
				continue
			}
			hits = append(hits, secretHit{
				Rule:    curPattern,
				File:    curURL,
				RawHash: hashSecretValue(val),
			})
		}
	}
	return hits
}

// RunJSLeak scans the inventory's JavaScript URLs with jsleak
// (stdin URLs — the tool fetches each one itself — plus
// -pattern <file>, -timeout 10) and returns one candidate per
// distinct secret. There is NO -l flag in jsleak v2 (the
// pipelines.json "-l {input_file}" invocation is wrong; the
// README's flags are -json/-pattern/-timeout/-verbose) — the
// runner uses the real invocation. skip is non-empty when the
// run did not happen (missing binary, no patterns file, no JS
// URLs); err is non-nil only when the scan itself failed.
func RunJSLeak(c *core.Client, inv discovery.Inventory, s *core.Scope, outDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	_ = c // jsleak fetches the URLs itself; the client is unused
	// Batch01 DROP-AUTO verdict: same-name project collision +
	// patterns dep; contract never-auto. jsluice/gitleaks cover
	// JS secrets. Manual run only until identity+fixture pinned.
	if os.Getenv("SHIKARI_ALLOW_SUPERSEDED") == "" {
		reason := "jsleak: DROP-AUTO (same-name collision, patterns dep) — manual only, never auto-run"
		journalRunnerSkip("jsleak", reason)
		return nil, reason, nil
	}
	if _, _, ok := tools.Resolve("jsleak"); !ok {
		reason := "jsleak not installed - run `shikari tools install jsleak`"
		journalRunnerSkip("jsleak", reason)
		return nil, reason, nil
	}
	patterns := resolveJSLeakPatterns()
	if patterns == "" {
		reason := "jsleak: no patterns file found — set $SHIKARI_JSLEAK_PATTERNS or place patterns.txt at ~/.config/jsleak/patterns.txt (the repo ships patterns.txt; the install lane should place it)"
		journalRunnerSkip("jsleak", reason)
		return nil, reason, nil
	}
	jsURLs := collectTrufflehogJS(inv, s)
	if len(jsURLs) == 0 {
		reason := "jsleak: no JavaScript files in the inventory"
		journalRunnerSkip("jsleak", reason)
		return nil, reason, nil
	}
	path, _, _ := tools.Resolve("jsleak")
	argv := []string{path, "-pattern", patterns, "-timeout", "10"}
	out, _, timedOut, runErr := runReconWithStrategy(strings.Join(jsURLs, "\n")+"\n", secretScanTimeout, -1, strat, argv...)
	hits, droppedOOS := scopeFilterSecretHits(parseJSLeak(out), s)
	if (timedOut || runErr != nil) && len(hits) == 0 {
		// No stdout tail: it carries raw secret matches.
		return nil, "", fmt.Errorf("jsleak incomplete (timeout=%v err=%v, %d output bytes redacted)", timedOut, runErr, len(out))
	}
	_ = droppedOOS
	cands := secretCandidates("jsleak", "tools_jsleak", "EV-JSLEAK", hits, nil)
	sum := JSLeakSummary{Tool: "jsleak", Found: true, Ran: true, URLsScanned: len(jsURLs),
		SecretsFound: len(cands), PatternsFile: patterns,
		Note:      fmt.Sprintf("jsleak: %d JS URL(s) scanned, %d secret(s) found, patterns sha256:%s, %d OOS hit(s) dropped", len(jsURLs), len(cands), dataFileHash(patterns), droppedOOS),
		Generated: time.Now().UTC().Format(time.RFC3339)}
	if err := writeReconSummary(outDir, "jsleak.json", sum); err != nil {
		return cands, "jsleak: cannot write jsleak.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// ---------------------------------------------------------------- jsubfinder

// jsubfinderSecretLine matches a jsubfinder -s secrets line:
// "<Rule Name> <secret> found in content of <url>". The rule
// name contains spaces ("Google Cloud API Key"); the secret
// token is the single whitespace-free token before " found in
// content of ". The secret is hashed by the caller, never kept.
var jsubfinderSecretLine = regexp.MustCompile(`^(.*) (\S+) found in content of (\S+)$`)

// JSubfinderSummary is jsubfinder.json: the subdomains found
// (they seed the NEXT discover — recorded only, same as
// dirsearch, until discovery gains an exported AddURL merge)
// and the secrets found (candidates).
type JSubfinderSummary struct {
	Tool           string   `json:"tool"`
	Found          bool     `json:"found"`
	Ran            bool     `json:"ran"`
	Note           string   `json:"note,omitempty"`
	URLsScanned    int      `json:"urls_scanned"`
	SecretsFound   int      `json:"secrets_found"`
	SecretsEnabled bool     `json:"secrets_enabled"`
	Subdomains     []string `json:"subdomains,omitempty"`
	Generated      string   `json:"generated"`
}

// jsubfinderSignaturesPath returns ~/.jsf_signatures.yaml when
// it exists, "" otherwise. Secrets mode needs it (the README:
// install the tool AND download .jsf_signatures.yaml to ~/);
// without it the run still finds subdomains/endpoints.
func jsubfinderSignaturesPath() string {
	if p := strings.TrimSpace(os.Getenv("SHIKARI_JSF_SIGNATURES")); p != "" && fileExists(p) {
		return p
	}
	if path, _, ok := tools.Resolve("jsubfinder"); ok {
		for _, name := range []string{".jsf_signatures.yaml", "jsf_signatures.yaml"} {
			if p := filepath.Join(filepath.Dir(path), name); fileExists(p) {
				return p
			}
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	p := filepath.Join(home, ".jsf_signatures.yaml")
	if fileExists(p) {
		return p
	}
	return ""
}

// parseJSubfinderSecrets parses a jsubfinder -s secrets file
// into hits. Lines that do not match the "<rule> <secret>
// found in content of <url>" shape are dropped.
func parseJSubfinderSecrets(data []byte) []secretHit {
	var hits []secretHit
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := jsubfinderSecretLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rule := strings.TrimSpace(m[1])
		if rule == "" {
			continue
		}
		hits = append(hits, secretHit{
			Rule:    rule,
			File:    strings.TrimSpace(m[3]),
			RawHash: hashSecretValue(m[2]),
		})
	}
	return hits
}

// RunJSubfinder searches the inventory's JavaScript URLs with
// jsubfinder (`search -f <in> -o <out> -s <secrets> -S`) and
// returns one candidate per distinct secret. The tool fetches
// each input URL itself (no -crawl, so it fetches exactly the
// pre-filtered list); -K/--nossl defaults true — the tool skips
// TLS verification by default, documented not changed. skip is
// non-empty when the run did not happen (missing binary, no JS
// URLs); err is non-nil only when the scan itself failed.
func RunJSubfinder(inv discovery.Inventory, s *core.Scope, outDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if _, _, ok := tools.Resolve("jsubfinder"); !ok {
		return nil, "jsubfinder not installed - run `shikari tools install jsubfinder`", nil
	}
	jsURLs := collectTrufflehogJS(inv, s)
	if len(jsURLs) == 0 {
		return nil, "jsubfinder: no JavaScript files in the inventory", nil
	}
	inFile, err := os.CreateTemp("", "shikari-jsubfinder-input-*.txt")
	if err != nil {
		return nil, "", fmt.Errorf("jsubfinder: cannot make input file: %w", err)
	}
	inName := inFile.Name()
	defer os.Remove(inName)
	if _, err := inFile.WriteString(strings.Join(jsURLs, "\n") + "\n"); err != nil {
		_ = inFile.Close()
		return nil, "", fmt.Errorf("jsubfinder: cannot write input file: %w", err)
	}
	if err := inFile.Close(); err != nil {
		return nil, "", fmt.Errorf("jsubfinder: cannot write input file: %w", err)
	}
	outFile, err := os.CreateTemp("", "shikari-jsubfinder-*.txt")
	if err != nil {
		return nil, "", fmt.Errorf("jsubfinder: cannot make output file: %w", err)
	}
	outName := outFile.Name()
	_ = outFile.Close()
	defer os.Remove(outName)
	sigPath := jsubfinderSignaturesPath()
	secretsEnabled := sigPath != ""
	secretsFile := ""
	if secretsEnabled {
		sf, err := os.CreateTemp("", "shikari-jsubfinder-secrets-*.txt")
		if err != nil {
			return nil, "", fmt.Errorf("jsubfinder: cannot make secrets file: %w", err)
		}
		secretsFile = sf.Name()
		_ = sf.Close()
		defer os.Remove(secretsFile)
	}
	path, _, _ := tools.Resolve("jsubfinder")
	argv := []string{path, "search", "-f", inName, "-o", outName, "-S"}
	if secretsEnabled {
		argv = append(argv, "-s", secretsFile)
	}
	out, _, timedOut, runErr := runReconWithStrategy("", secretScanTimeout, -1, strat, argv...)
	var subdomains []string
	if data, err := os.ReadFile(outName); err == nil {
		for _, h := range splitLines(data) {
			h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
			if h == "" {
				continue
			}
			if !s.HostAllowed(h) {
				continue // OOS subdomain: dropped, never stored/probed
			}
			subdomains = append(subdomains, h)
		}
	}
	var hits []secretHit
	if secretsEnabled {
		if data, err := os.ReadFile(secretsFile); err == nil {
			hits = parseJSubfinderSecrets(data)
		}
	}
	hits, droppedOOS := scopeFilterSecretHits(hits, s)
	if (timedOut || runErr != nil) && len(subdomains) == 0 && len(hits) == 0 {
		return nil, "", fmt.Errorf("jsubfinder incomplete (timeout=%v err=%v, %d output bytes redacted)", timedOut, runErr, len(out))
	}
	_ = droppedOOS
	cands := secretCandidates("jsubfinder", "tools_jsubfinder", "EV-JSUBFINDER", hits, nil)
	sum := JSubfinderSummary{Tool: "jsubfinder", Found: true, Ran: true, URLsScanned: len(jsURLs),
		SecretsFound: len(cands), SecretsEnabled: secretsEnabled, Subdomains: subdomains,
		Note:      fmt.Sprintf("jsubfinder: %d JS URL(s) scanned, %d secret(s) found, %d in-scope subdomain(s) found, signatures sha256:%s, %d OOS hit(s) dropped (see jsubfinder.json)", len(jsURLs), len(cands), len(subdomains), dataFileHash(sigPath), droppedOOS),
		Generated: time.Now().UTC().Format(time.RFC3339)}
	if !secretsEnabled {
		sum.Note += " — secrets DISABLED/BLOCKED: .jsf_signatures.yaml missing beside binary, in $SHIKARI_JSF_SIGNATURES and ~/ (secret mode finds nothing without it; subdomain mode only)"
	}
	if err := writeReconSummary(outDir, "jsubfinder.json", sum); err != nil {
		return cands, "jsubfinder: cannot write jsubfinder.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// ----------------------------------------------------------------- gitleaks

// GitleaksSummary is gitleaks.json: the roots checked, the ones
// exposing a .git, the files staged, and the secrets found.
type GitleaksSummary struct {
	Tool         string   `json:"tool"`
	Found        bool     `json:"found"`
	Ran          bool     `json:"ran"`
	Note         string   `json:"note,omitempty"`
	RootsChecked int      `json:"roots_checked"`
	ExposedRoots []string `json:"exposed_roots,omitempty"`
	FilesStaged  int      `json:"files_staged"`
	SecretsFound int      `json:"secrets_found"`
	Generated    string   `json:"generated"`
}

// gitleaksFinding is one entry of a gitleaks JSON report. Only
// the fields the parser needs are modelled; Secret is hashed
// at parse time and dropped.
type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	StartColumn int    `json:"StartColumn"`
	Fingerprint string `json:"Fingerprint"`
}

// parseGitleaks parses a gitleaks --report-format json report
// (a JSON array) into hits. The File value is the staged temp
// path; the caller maps it back to a .git URL via fileOf.
func parseGitleaks(data []byte) []secretHit {
	var rep []gitleaksFinding
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil
	}
	var hits []secretHit
	for _, f := range rep {
		rule := strings.TrimSpace(f.RuleID)
		if rule == "" || f.Secret == "" || f.File == "" {
			continue
		}
		// P0 lane C: the runner always passes --redact=100, so
		// Secret arrives as "REDACTED" and hashing it would
		// collapse every distinct secret to one identity.
		// Redacted hits are identified by location instead
		// (fingerprint + column), which re-confirm reproduces
		// exactly; unredacted fixture reports keep the secret
		// hash. The raw value is never stored either way.
		identity := f.Secret
		if f.Secret == "REDACTED" {
			identity = fmt.Sprintf("redacted:%s:%s:%d:%d", rule, strings.TrimSpace(f.File), f.StartLine, f.StartColumn)
			if f.Fingerprint != "" {
				identity = fmt.Sprintf("redacted:%s:%d", f.Fingerprint, f.StartColumn)
			}
		}
		hits = append(hits, secretHit{
			Rule:    rule,
			File:    strings.TrimSpace(f.File),
			RawHash: hashSecretValue(identity),
		})
	}
	return hits
}

// gitHEADExposed probes one root for an exposed .git: GET
// <root>/.git/HEAD must answer 200 with a body starting "ref:".
// Any other outcome (404, 403, non-ref body) is not an exposure.
func gitHEADExposed(c *core.Client, root string) bool {
	res, err := c.GetFull(root + "/.git/HEAD")
	if err != nil || res == nil || res.Status != 200 {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(res.Body), "ref:")
}

// stageGitTextFiles fetches the bounded .git text files for one
// exposed root into dir (flat names: "/" becomes "_") and
// returns the staged-path -> .git-URL map and the staged count.
func stageGitTextFiles(c *core.Client, root, dir string) (map[string]string, int) {
	fileOf := map[string]string{}
	staged := 0
	for _, name := range gitTextFiles {
		// Raw body: .git/config carries tokens in email-shaped
		// URLs (ghp_...@github.com) that GetFull redacts away
		// before gitleaks ever sees them.
		res, err := c.GetFullRaw(root + "/.git/" + name)
		if err != nil || res == nil || res.Status != 200 {
			continue
		}
		flat := strings.ReplaceAll(name, "/", "_")
		p := filepath.Join(dir, flat)
		if err := os.WriteFile(p, []byte(res.Body), 0o644); err != nil {
			continue
		}
		fileOf[p] = root + "/.git/" + name
		staged++
	}
	return fileOf, staged
}

// gitleaksArgv is the pinned gitleaks invocation: dir verb
// (detect/protect deprecated since 8.19), JSON report to a
// per-run file, --redact=100 always (secret raw never reaches
// stdout/journal/report; parser identities are location-based
// for redacted hits), --no-banner. Strategy fragments cannot
// negate --redact (base collision + fragment guard).
func gitleaksArgv(path, dir, reportName string) []string {
	return []string{path, "dir", dir, "--report-format", "json", "--report-path", reportName, "--redact=100", "--no-banner"}
}

// runGitleaksDetect runs `gitleaks dir <dir>` (detect/protect
// deprecated since 8.19; native 8.30.1 verbs git/dir/stdin) over a staged
// <dir> --report-format json --report-path <report>` over a
// staged dir and parses the report. Gitleaks exits 1 when leaks
// are found — tolerated, not a failure.
func runGitleaksDetect(dir string, strat *strategy.Strategy) ([]secretHit, error) {
	path, _, ok := tools.Resolve("gitleaks")
	if !ok {
		return nil, fmt.Errorf("gitleaks not installed - run `shikari tools install gitleaks`")
	}
	report, err := os.CreateTemp("", "shikari-gitleaks-*.json")
	if err != nil {
		return nil, fmt.Errorf("gitleaks: cannot make report file: %w", err)
	}
	reportName := report.Name()
	_ = report.Close()
	defer os.Remove(reportName)
	argv := gitleaksArgv(path, dir, reportName)
	// Findings land in the report file, stdout is empty by
	// design: journal with parsed proof so a clean scan is
	// done (not degraded-empty) and exit 1 (leaks found) is
	// done (not failed).
	var hits []secretHit
	exitNoReport := false
	parseFn := func(out []byte, exit int) int {
		data, rerr := os.ReadFile(reportName)
		if rerr != nil || len(data) == 0 {
			// No report content after a clean/tolerated exit
			// is a proven 0 hits (gitleaks writes "[]" or
			// nothing when clean).
			hits = nil
			// Lane suitefix-C: exit 1 is tolerated ONLY as
			// leaks-found with a report. An old gitleaks
			// (detect/protect verbs only) dies "unknown
			// command dir" with exit 1 and no report; that
			// was journaled as a clean done parsed=0.
			if exit != 0 {
				exitNoReport = true
			}
			return 0
		}
		hits = parseGitleaks(data)
		if exit != 0 && len(hits) == 0 {
			exitNoReport = true
		}
		return len(hits)
	}
	_, _, timedOut, runErr := runReconWithStrategyParsed("", secretScanTimeout, 1, strat, parseFn, argv...)
	if timedOut {
		return nil, fmt.Errorf("gitleaks timed out after %s", secretScanTimeout)
	}
	if runErr != nil {
		return nil, fmt.Errorf("gitleaks failed: %v (output suppressed: may contain secrets)", runErr)
	}
	if exitNoReport {
		// Hunt-next4: purana gitleaks (<8.19, Ubuntu
		// 8.16) dir verb nahi janta -- ek retry detect
		// argv se (detect --source <dir> --no-git,
		// --redact bool form). Wahi staged dir, wahi
		// report file, redact kabhi drop nahi.
		_ = os.Remove(reportName)
		oldArgv := []string{path, "detect", "--source", dir, "--no-git",
			"--report-format", "json", "--report-path", reportName,
			"--redact", "--no-banner"}
		exitNoReport = false
		hits = nil
		_, _, timedOut2, runErr2 := runReconWithStrategyParsed("", secretScanTimeout, 1, strat, parseFn, oldArgv...)
		if timedOut2 {
			return nil, fmt.Errorf("gitleaks timed out after %s", secretScanTimeout)
		}
		if runErr2 != nil {
			return nil, fmt.Errorf("gitleaks failed: %v (output suppressed: may contain secrets)", runErr2)
		}
		if exitNoReport {
			return nil, fmt.Errorf("gitleaks exited non-zero with no findings report (dir + detect dono argv fail; reinstall the pinned release: shikari tools install gitleaks) — scan NOT proven clean")
		}
	}
	return hits, nil
}

// RunGitleaks scans exposed .git directories on the in-scope
// roots for secrets. HARD GATE: it runs ONLY when an in-scope
// root exposes /.git/HEAD (200 + "ref:" body); with no exposure
// it skips with a reason and runs nothing. It NEVER scans
// live-site HTML. The staged files are .git TEXT files only —
// full git history needs a clone (manual follow-up). skip is
// non-empty when the run did not happen (missing binary, no
// exposure); err is non-nil only when the scan itself failed.
func RunGitleaks(c *core.Client, inv discovery.Inventory, s *core.Scope, outDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if _, _, ok := tools.Resolve("gitleaks"); !ok {
		return nil, "gitleaks not installed - run `shikari tools install gitleaks`", nil
	}
	roots := inventoryRoots(inv)
	var inScope []string
	for _, r := range roots {
		u, err := url.Parse(r)
		if err != nil || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		inScope = append(inScope, r)
		if len(inScope) >= maxGitleaksRoots {
			break
		}
	}
	if len(inScope) == 0 {
		return nil, "gitleaks: no in-scope roots to check", nil
	}
	var exposed []string
	for _, r := range inScope {
		if gitHEADExposed(c, r) {
			exposed = append(exposed, r)
		}
	}
	if len(exposed) == 0 {
		return nil, fmt.Sprintf("gitleaks: no exposed .git found on %d in-scope root(s) — gate closed, nothing scanned", len(inScope)), nil
	}
	tmp, err := os.MkdirTemp("", "shikari-gitleaks-*")
	if err != nil {
		return nil, "", fmt.Errorf("gitleaks: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	fileOf := map[string]string{}
	staged := 0
	for i, r := range exposed {
		// Per-root subdir (phase374 G4): flat staging let root 2
		// overwrite root 1 files and misattribute secrets.
		rootDir := filepath.Join(tmp, fmt.Sprintf("root%d", i))
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			continue
		}
		m, n := stageGitTextFiles(c, r, rootDir)
		for k, v := range m {
			fileOf[k] = v
		}
		staged += n
	}
	if staged == 0 {
		return nil, "gitleaks: exposed .git found but no .git text files could be fetched", nil
	}
	hits, err := runGitleaksDetect(tmp, strat)
	if err != nil {
		return nil, "", err
	}
	cands := secretCandidates("gitleaks", "tools_gitleaks", "EV-GITLEAKS", hits, fileOf)
	sum := GitleaksSummary{Tool: "gitleaks", Found: true, Ran: true, RootsChecked: len(inScope),
		ExposedRoots: exposed, FilesStaged: staged, SecretsFound: len(cands),
		Note: fmt.Sprintf("gitleaks: %d root(s) checked, %d exposed .git, %d file(s) staged, %d secret(s) found (text files only — full history needs a clone)",
			len(inScope), len(exposed), staged, len(cands)),
		Generated: time.Now().UTC().Format(time.RFC3339)}
	if err := writeReconSummary(outDir, "gitleaks.json", sum); err != nil {
		return cands, "gitleaks: cannot write gitleaks.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// ------------------------------------------------------- re-confirmation

// ReconfirmJSSecret re-runs one JS secret tool on one file and
// reports whether the same rule still flags the same secret
// hash. It confirms PATTERN PERSISTENCE, never liveness — no
// verification step exists in any argv here, so a re-confirmed
// candidate stays Low with a rotate-manually note (the
// trufflehog contract). tool is the bare tool name (jsluice /
// jsleak / jsubfinder / gitleaks); rule and wantHash come from
// the candidate's Proof ("rule:<rule> sha256:<hash>").
func ReconfirmJSSecret(c *core.Client, tool, fileURL, rule, wantHash string) (bool, string) {
	if fileURL == "" || rule == "" || wantHash == "" {
		return false, "no file/rule/hash in proof — cannot re-confirm"
	}
	switch tool {
	case "jsluice":
		if _, _, ok := tools.Resolve("jsluice"); !ok {
			return false, "jsluice not installed - cannot re-confirm"
		}
		tmp, p, skip := stageOneSecretFile(c, fileURL, "jsluice")
		if skip != "" {
			return false, skip
		}
		defer os.RemoveAll(tmp)
		out, err := runJSLuiceMode([]string{p}, "secrets", nil)
		if err != nil {
			return false, err.Error()
		}
		for _, h := range parseJSLuiceSecrets(out) {
			if h.Rule == rule && h.RawHash == wantHash {
				return true, "reproduced: jsluice still flags " + rule + " with the same secret hash in " + fileURL
			}
		}
		return false, "secret pattern no longer present in " + fileURL
	case "jsleak":
		if _, _, ok := tools.Resolve("jsleak"); !ok {
			return false, "jsleak not installed - cannot re-confirm"
		}
		patterns := resolveJSLeakPatterns()
		if patterns == "" {
			return false, "jsleak: no patterns file — cannot re-confirm"
		}
		path, _, _ := tools.Resolve("jsleak")
		argv := []string{path, "-pattern", patterns, "-timeout", "10"}
		out, _, timedOut, runErr := runRecon(fileURL+"\n", secretScanTimeout, -1, argv...)
		if timedOut {
			return false, "jsleak re-confirm timed out"
		}
		if runErr != nil && len(out) == 0 {
			return false, fmt.Sprintf("jsleak re-confirm failed: %v", runErr)
		}
		for _, h := range parseJSLeak(out) {
			if h.Rule == rule && h.RawHash == wantHash {
				return true, "reproduced: jsleak still flags " + rule + " with the same secret hash in " + fileURL
			}
		}
		return false, "secret pattern no longer present in " + fileURL
	case "jsubfinder":
		if _, _, ok := tools.Resolve("jsubfinder"); !ok {
			return false, "jsubfinder not installed - cannot re-confirm"
		}
		if jsubfinderSignaturesPath() == "" {
			return false, "jsubfinder: ~/.jsf_signatures.yaml missing — cannot re-confirm"
		}
		secretsFile, err := os.CreateTemp("", "shikari-jsubfinder-reconfirm-*.txt")
		if err != nil {
			return false, fmt.Sprintf("cannot make secrets file: %v", err)
		}
		secretsName := secretsFile.Name()
		_ = secretsFile.Close()
		defer os.Remove(secretsName)
		path, _, _ := tools.Resolve("jsubfinder")
		argv := []string{path, "search", "-u", fileURL, "-s", secretsName, "-S"}
		_, _, timedOut, runErr := runRecon("", secretScanTimeout, -1, argv...)
		if timedOut {
			return false, "jsubfinder re-confirm timed out"
		}
		if runErr != nil {
			return false, fmt.Sprintf("jsubfinder re-confirm failed: %v", runErr)
		}
		data, err := os.ReadFile(secretsName)
		if err != nil {
			return false, "jsubfinder wrote no secrets file"
		}
		for _, h := range parseJSubfinderSecrets(data) {
			if h.Rule == rule && h.RawHash == wantHash {
				return true, "reproduced: jsubfinder still flags " + rule + " with the same secret hash in " + fileURL
			}
		}
		return false, "secret pattern no longer present in " + fileURL
	case "gitleaks":
		if _, _, ok := tools.Resolve("gitleaks"); !ok {
			return false, "gitleaks not installed - cannot re-confirm"
		}
		root := fileURL
		if i := strings.Index(fileURL, "/.git/"); i >= 0 {
			root = fileURL[:i]
		}
		tmp, err := os.MkdirTemp("", "shikari-gitleaks-reconfirm-*")
		if err != nil {
			return false, fmt.Sprintf("cannot make temp dir: %v", err)
		}
		defer os.RemoveAll(tmp)
		_, staged := stageGitTextFiles(c, root, tmp)
		if staged == 0 {
			return false, "no .git text files could be fetched for " + root
		}
		hits, err := runGitleaksDetect(tmp, nil)
		if err != nil {
			return false, err.Error()
		}
		for _, h := range hits {
			if h.Rule == rule && h.RawHash == wantHash {
				return true, "reproduced: gitleaks still flags " + rule + " with the same secret hash in " + fileURL
			}
		}
		return false, "secret pattern no longer present in " + fileURL
	default:
		return false, "unknown JS secret tool " + tool + " — cannot re-confirm"
	}
}
