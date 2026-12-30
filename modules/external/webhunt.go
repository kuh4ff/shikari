// Batch 5 web hunters (wire-all Phase 2): afrog, afrog, airixss,
// gxss, ghauri, nosqli, joomscan, wpprobe, kiterunner, x8.
//
// Safety shape (INVENTORY.md "Exploitation shape" + Phase 2
// conventions):
//   - Every runner is scope-guarded (scope.HostAllowed) and writes a
//     <tool>.json summary via writeReconSummary. A missing binary is
//     a skip with an install hint, never a hunt failure.
//   - afrog / afrog are signatures-only (nuclei shape): they run on
//     every hunt, no payload gate, no exploitation.
//   - airixss / gxss / kiterunner / x8 are payload-gated (approved
//     must be true, i.e. --approve payloads) and run on in-scope URLs
//     only. gxss sends a BENIGN marker ("Gxss") and is a pre-filter:
//     its hits are LOW-confidence reflection candidates, never
//     findings — validate rejects them like dalfox (reflection only,
//     needs a live DOM trace).
//   - ghauri / nosqli are CONFIRMERS, not hunters: they run only on
//     existing inj_sqli / inj_nosql deep-runner candidates and
//     STRENGTHEN, never veto. A negative annotates the candidate and
//     leaves it in place; a positive annotates it. Neither emits a
//     candidate of its own. Both reuse sqlmapTargetFromCandidate, so
//     the [PAYLOAD] placeholder discipline (new93 gap) and the
//     fields= requirement for POST points apply unchanged: a POST
//     inj_nosql candidate has no fields= token in its proof, so it
//     skips with that reason instead of being rebuilt wrong.
//   - joomscan / wpprobe are CMS-gated: they run only on their
//     fingerprint (looksJoomla / looksWordPress), never blind.
//   - kiterunner / x8 need a wordlist: SHIKARI_KITERUNNER_WORDLIST /
//     SHIKARI_X8_WORDLIST. Without it the runner skips and names the
//     variable. Both are record-only (routes / params land in
//     <tool>.json); merging them into the inventory needs the exported
//     AddURL wrapper, which is still an open follow-up — no fake
//     candidates are emitted from a route list.
//
// pipelines.json drift (left UNCHANGED per convention; the real
// argv is what the runners below use):
//   - afrog: pipelines "-silent -json-stream -o" is WRONG. Real
//     (zan8in/afrog v3.5.x): `afrog -t <url> -json result.json`
//     (-j alias); -s is a PoC search keyword, NOT silent.
//   - airixss: pipelines "-p {input_file} -s" is WRONG. Real
//     (ferreiraklet/airixss): stdin URLs with the payload already
//     in the URL; `-payload "confirm(1)"` checks reflection of that
//     substring. No file flag.
//   - gxss: pipelines "-p Gxss -c 50" CONFIRMED (KathanP19/Gxss).
//     NOTE: the repo is ARCHIVED and the author calls it
//     DEPRECATED in favour of dalfox discovery. It stays wired as a
//     cheap pre-filter; do not confuse with rverton/gxss (a blind-XSS
//     server, different tool).
//   - ghauri: pipelines "-u {url} --batch" CONFIRMED. --dbs and any
//     other enumeration flag is NOT used (detection only).
//   - afrog: pipelines argv has no -o; real usage is
//     `afrog scan -u <url> -o <outdir>` with the default signature
//     set. The repo is ARCHIVED (author points to vigolium) and
//     needs `afrog config -update` for signatures first.
//   - joomscan: pipelines "-u {url}" CONFIRMED (Kali 0.0.7, Perl).
//   - kiterunner: pipelines "scan {base_url}" has NO wordlist and
//     the binary is `kr`, not `kiterunner`. `kr scan` needs -A or -w;
//     the runner uses `kr brute -w <wordlist>` instead.
//   - nosqli: pipelines "-t {url}" CONFIRMED (Charlie-belmer/nosqli).
//   - wpprobe: pipelines "scan -f {input_file} -o {output_file} -m
//     stealthy" is WRONG. Real (Chocapikk/wpprobe): `wpprobe scan -u
//     <url> --mode stealthy -o results.json`. Needs `wpprobe
//     update-db` first (Wordfence DB); WPPROBE_NO_UPDATE_CHECK=1
//     disables the startup update check.
//   - x8: pipelines "-u {url} -w {wordlist}" CONFIRMED (Sh1Yo/x8).
//     The wordlist is REQUIRED; without it the runner skips.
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
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const (
	// Batch 5 caps (same order of magnitude as the nuclei/dalfox
	// runners they sit beside).
	maxAfrogRoots      = 4
	maxJaelesRoots     = 4
	maxAirixssURLs     = 5
	maxGxssURLs        = 10
	maxConfirmTargets  = 3 // ghauri + nosqli, same as the sqlmap confirmer
	maxKiterunnerRoots = 2
	maxX8Endpoints     = 5

	// Worker D, 2026-12-04: afrog needs ~9.5-10.5 min per root on a
	// Cloudflare-WAF'd target (1,648 PoCs at ~3/s; 93% at 8m47s in a
	// 10-min repro). 300s killed every root at ~50%. 720s lets one
	// root finish; worst case 4 roots x 12m per hunt.
	afrogTimeout      = 720 * time.Second
	jaelesTimeout     = 300 * time.Second
	airixssTimeout    = 120 * time.Second
	gxssTimeout       = 120 * time.Second
	confirmTimeout    = 120 * time.Second // ghauri + nosqli per candidate
	joomscanTimeout   = 300 * time.Second
	wpprobeTimeout    = 300 * time.Second
	kiterunnerTimeout = 300 * time.Second
	x8Timeout         = 120 * time.Second
)

// proofHash is the sha256 hex of s, for candidate Proof fields
// (same shape as the nuclei/dalfox runners).
func proofHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// scopeRoots returns the inventory's host roots (inventoryRoots)
// filtered to in-scope hosts only. inventoryRoots itself does not
// scope-filter, so every Batch 5 root runner applies this.
func scopeRoots(inv discovery.Inventory, scope *core.Scope) []string {
	var out []string
	for _, r := range inventoryRoots(inv) {
		u, err := url.Parse(r)
		if err != nil || u.Host == "" {
			continue
		}
		if !scope.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// scopeParamURLs is paramURLs filtered to in-scope hosts only
// (paramURLs itself does not scope-filter).
func scopeParamURLs(inv discovery.Inventory, scope *core.Scope, max int) []string {
	var out []string
	// batch10: filter BEFORE cap - capping first let out-of-scope
	// rows starve in-scope targets.
	for _, u := range paramURLs(inv, 1<<30) {
		if len(out) >= max {
			break
		}
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" {
			continue
		}
		if !scope.HostAllowed(pu.Hostname()) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// resolveNative resolves a native (go/pip) binary via tools.Resolve,
// the same call the nuclei/dalfox/arjun runners use. Returns the
// path, or "" plus the install hint when the binary is absent.
func resolveNative(name string) (string, string) {
	path, _, ok := tools.Resolve(name)
	if !ok {
		installName := name
		if name == "kr" {
			installName = "kiterunner" // catalog name; kr is only the binary
		}
		return "", name + " not installed - run `shikari tools install " + installName + "`"
	}
	return path, ""
}

// ---------------------------------------------------------------------
// afrog — signatures-only scanner (nuclei shape)
// ---------------------------------------------------------------------

// AfrogStats is the afrog.json summary.
type AfrogStats struct {
	Roots      []string `json:"roots"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// afrogHit is one entry of afrog's -json output: a JSON array of
// {target, fulltarget, id, info:{name, severity, description,
// reference}}. The array may be truncated mid-run (afrog streams
// it), so the parser retries with a closing "]" appended.
type afrogHit struct {
	Target     string `json:"target"`
	FullTarget string `json:"fulltarget"`
	ID         string `json:"id"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Reference   []string `json:"reference"`
	} `json:"info"`
}

// parseAfrogReport parses afrog -json output (a JSON array, possibly
// truncated). Returns the hits; a wholly unparseable report is an
// error, never 0 matches (wpscan precedent).
func parseAfrogReport(data []byte) ([]afrogHit, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	var hits []afrogHit
	if err := json.Unmarshal([]byte(trimmed), &hits); err == nil {
		return hits, nil
	}
	// Truncated stream: close the array and retry once.
	if strings.HasPrefix(trimmed, "[") && !strings.HasSuffix(trimmed, "]") {
		if err := json.Unmarshal([]byte(trimmed+"]"), &hits); err == nil {
			return hits, nil
		}
	}
	return nil, fmt.Errorf("afrog report is not a JSON array (%d bytes)", len(data))
}

// RunAfrog runs afrog against up to maxAfrogRoots inventory roots.
// Signatures only, every hunt, no payload gate. afrog also writes an
// HTML report into the process working directory by default; the
// JSON file under outDir is the machine-readable record.
// journalRunnerSkip writes the run-journal record for a tail
// tool that decided not to run (fix wave lane B, 18 Dec 2026).
// Before this, gxss/airixss/afrog/afrog/xsser/jsleak skip
// strings only reached the skips slice -- no journal record, so
// registry accounting showed them as unexplained no-record
// (dalfox already journaled). RecordToolSkipClassified dedups
// by tool+reason, so the main.go choke point reporting the same
// decision stays exactly one record. Timeout/failure returns
// are NOT journaled here: the run itself is captured.
func journalRunnerSkip(tool, reason string) {
	core.RecordToolSkipClassified(tool, reason)
}

func RunAfrog(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, AfrogStats, []string) {
	_ = c
	stats := AfrogStats{}
	roots := scopeRoots(inv, scope)
	if len(roots) > maxAfrogRoots {
		roots = roots[:maxAfrogRoots]
	}
	stats.Roots = roots
	if len(roots) == 0 {
		stats.Skipped = true
		stats.Reason = "afrog: no in-scope roots in the inventory"
		journalRunnerSkip("afrog", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("afrog")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "afrog: binary not found — " + hint
		journalRunnerSkip("afrog", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	if !approved {
		// phase374: afrog PoCs are payloads; gate honoured
		// (was _ = approved, ungated every hunt).
		stats.Skipped = true
		stats.Reason = "afrog: payload-gated - needs --approve payloads"
		journalRunnerSkip("afrog", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	var cands []core.Candidate
	n := 0
	for i, root := range roots {
		outFile := filepath.Join(outDir, fmt.Sprintf("afrog-%d.json", i+1))
		// Remove any stale report first: afrog writes no JSON
		// file at all on a 0-findings run (3.5.x, proven by
		// direct repro), so a leftover file from a previous
		// run in the same outDir must never be read as this
		// run's findings.
		_ = os.Remove(outFile)
		// pipelines.json says "-silent -json-stream -o": WRONG.
		// Real v3.5.x argv: -t <url> -json <file>.
		// phase374 verified afrog 3.5.12: -rl/-rlt req/s, -c concurrency.
		_, _, timedOut, err := runReconWithStrategy("", afrogTimeout, -1, strat, bin, "-t", root, "-json", outFile, "-rl", "5", "-rlt", "5", "-c", "2", "-duc", "-doh", "-no-save-db", "-timeout", "10", "-retries", "0", "-brute-max-requests", "0", "-w-assets=0", "-w-favicon=false", "-nc", "-silent") // batch10 lab: vendor defaults rl150/timeout50/brute5000/assets10 + HTML report + sqlite DB; critical-only lab run still took 159s at rl5, no report/DB pollution with pins
		if timedOut {
			stats.Reason = fmt.Sprintf("afrog: timed out after %s on %s", afrogTimeout, root)
			continue
		}
		data, readErr := os.ReadFile(outFile)
		if readErr != nil {
			if err != nil {
				stats.Reason = fmt.Sprintf("afrog: %s failed on %s: %v (no JSON report written)", bin, root, err)
				continue
			}
			// Clean exit (0) with no report file is afrog's
			// 0-findings signal, not a failure: synthesize an
			// empty-but-valid report so the run records as
			// 0 findings for this root instead of a skip.
			if werr := os.WriteFile(outFile, []byte("[]\n"), 0o644); werr != nil {
				stats.Reason = fmt.Sprintf("afrog: no JSON report at %s for %s and could not synthesize empty report: %v", outFile, root, werr)
				continue
			}
			data = []byte("[]")
		}
		hits, perr := parseAfrogReport(data)
		if perr != nil {
			// A run error with an unparseable report is an error,
			// never 0 matches — but one bad root must not kill the
			// other roots.
			stats.Reason = fmt.Sprintf("afrog: %s: %v", root, perr)
			continue
		}
		stats.Targets++
		stats.Findings += len(hits)
		for _, h := range hits {
			n++
			target := h.FullTarget
			if target == "" {
				target = h.Target
			}
			if target == "" {
				target = root
			}
			if scope != nil {
				if pu, perr := url.Parse(target); perr == nil && pu.Host != "" && !scope.HostAllowed(pu.Hostname()) {
					continue // batch10: redirect/OOS hit never becomes a candidate
				}
			}
			name := h.Info.Name
			if name == "" {
				name = h.ID
			}
			if name == "" {
				name = "afrog finding"
			}
			cwe := ""
			if len(h.Info.Reference) > 0 {
				cwe = cweFromReference(h.Info.Reference)
			}
			cands = append(cands, core.Candidate{
				ID:         fmt.Sprintf("EV-AFROG-%03d", n),
				Module:     "tools_afrog",
				Title:      "Afrog: " + name + " on " + target,
				URL:        target,
				Severity:   mapNucleiSeverity(h.Info.Severity),
				Confidence: "Medium",
				OWASP:      owaspForCWE(cwe),
				CWE:        cwe,
				Proof: fmt.Sprintf("afrog:%s sha256:%s matched %s | severity: %s | root: %s",
					h.ID, proofHash(target+"|"+h.ID), target, h.Info.Severity, root),
			})
		}
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "afrog", "roots": stats.Roots, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "afrog.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("afrog: could not write afrog.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(cands) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return cands, stats, []string{stats.Reason}
	}
	return cands, stats, nil
}

// cweFromReference pulls a CWE-### out of a reference URL list
// (e.g. https://cwe.mitre.org/data/definitions/89.html).
var cweRefRe = regexp.MustCompile(`(?i)(?:cwe[-_ ]?|definitions/)(\d+)`)

func cweFromReference(refs []string) string {
	for _, r := range refs {
		if m := cweRefRe.FindStringSubmatch(r); m != nil {
			return "CWE-" + m[1]
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// airixss — XSS scanner (dalfox shape, payload-gated)
// ---------------------------------------------------------------------

// AirixssStats is the airixss.json summary.
type AirixssStats struct {
	URLs       []string `json:"urls"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// airixssPayload is the marker airixss looks for in the response.
// It is a reflection probe only (confirm(1) never executes in this
// runner — there is no headless browser here, same as dalfox).
const airixssPayload = `"><svg onload=confirm(1)>`

// airixssANSIRe strips the ANSI SGR color codes airixss wraps its
// output in (live 2026-11-28: "\x1b[1;31mVulnerable - <url>\x1b[0;0m").
var airixssANSIRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// parseAirixssLine extracts the vulnerable URL from one airixss
// output line. Real airixss prints "Vulnerable - <url>" wrapped in
// ANSI color codes; the fake-binary contract is a bare URL per line
// (no prefix, no color). A "Not Vulnerable" line, progress text, or
// a non-URL is not a hit. Out-of-scope URLs are refused, like
// parseGxssLine.
func parseAirixssLine(line string, scope *core.Scope) (string, bool) {
	line = strings.TrimSpace(airixssANSIRe.ReplaceAllString(line, ""))
	if line == "" {
		return "", false
	}
	// phase374 B4: bare-URL lines are NOT hits; real airixss
	// prints "Vulnerable - <url>" and marker must be present.
	rest, ok := strings.CutPrefix(line, "Vulnerable - ")
	if !ok {
		return "", false
	}
	line = strings.TrimSpace(rest)
	if !strings.Contains(line, "confirm(1)") && !strings.Contains(line, "confirm%281%29") {
		return "", false
	}
	u, err := url.Parse(line)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if !scope.HostAllowed(u.Hostname()) {
		return "", false
	}
	return line, true
}

// RunAirixss runs airixss over up to maxAirixssURLs param URLs.
// Payload-gated: approved must be true (--approve payloads).
// Each input URL has its first param value replaced with the probe
// marker and is fed on stdin; airixss prints each vulnerable URL
// on its own line. Output lines that are not in-scope URLs are
// ignored. Like dalfox, hits are reflection-only candidates —
// validate rejects them (reflection only, needs a live DOM trace).
func RunAirixss(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, AirixssStats, []string) {
	_ = c
	stats := AirixssStats{}
	// Batch01 REPLACE verdict: contract is MANUAL:superseded
	// (kxss + dalfox discovery). Never auto-run, even approved.
	if os.Getenv("SHIKARI_ALLOW_SUPERSEDED") == "" {
		stats.Skipped = true
		stats.Reason = "airixss: superseded by kxss + dalfox discovery — manual only, never auto-run"
		journalRunnerSkip("airixss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	if !approved {
		stats.Skipped = true
		stats.Reason = "airixss: payload-gated — needs --approve payloads"
		journalRunnerSkip("airixss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	urls := scopeParamURLs(inv, scope, maxAirixssURLs)
	if len(urls) == 0 {
		stats.Skipped = true
		stats.Reason = "airixss: no in-scope param URLs in the inventory"
		journalRunnerSkip("airixss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("airixss")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "airixss: binary not found — " + hint
		journalRunnerSkip("airixss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	// airixss reads stdin URLs and checks whether the -payload
	// substring reflects. The payload must already be IN the URL
	// (pipelines.json "-p {input_file} -s" is WRONG — there is no
	// file flag and -s is not a switch here).
	var probed []string
	for _, u := range urls {
		probed = append(probed, replaceFirstParamValue(u, airixssPayload))
	}
	stats.URLs = probed
	stats.Targets = len(probed)
	out, exit, timedOut, err := runReconWithStrategy(strings.Join(probed, "\n")+"\n", airixssTimeout, 1, strat, bin, "-payload", "confirm(1)", "-c", "2", "-s") // phase374 B4 verified -c/-s, vendor default 50
	if timedOut {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("airixss: timed out after %s", airixssTimeout)
		return nil, stats, []string{stats.Reason}
	}
	if err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("airixss: %s failed (exit %d): %v", bin, exit, err)
		return nil, stats, []string{stats.Reason}
	}
	var cands []core.Candidate
	n := 0
	for _, line := range splitLines(out) {
		line, ok := parseAirixssLine(line, scope)
		if !ok {
			continue
		}
		stats.Findings++
		n++
		param := firstQueryParam(line)
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-AIRIXSS-%03d", n),
			Module:     "tools_airixss",
			Title:      "Airixss reflected XSS (candidate) on " + line,
			URL:        line,
			Severity:   "Medium",
			Confidence: "Medium",
			OWASP:      "A03",
			CWE:        "CWE-79",
			Proof: fmt.Sprintf("payload-ref=airixss:%s param=%s | airixss reflected the confirm(1) marker on %s (headless verification skipped)",
				proofHash(line), param, line),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "airixss", "urls": stats.URLs, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"exit": exit, "skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "airixss.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("airixss: could not write airixss.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(cands) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return cands, stats, []string{stats.Reason}
	}
	return cands, stats, nil
}

// replaceFirstParamValue returns u with its first query param's
// value replaced by val (used to plant a probe marker). URLs without
// a query get the marker appended as a first param named "q".
func replaceFirstParamValue(u, val string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	q := parsed.Query()
	if len(q) == 0 {
		q = url.Values{}
		q.Set("q", val)
		parsed.RawQuery = q.Encode()
		return parsed.String()
	}
	// Preserve URL order: first param in the raw query wins
	// (map iteration is random and Encode sorts keys).
	parts := strings.Split(parsed.RawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		key := part
		if j := strings.Index(part, "="); j >= 0 {
			key = part[:j]
		}
		parts[i] = key + "=" + url.QueryEscape(val)
		break
	}
	parsed.RawQuery = strings.Join(parts, "&")
	return parsed.String()
}

// ---------------------------------------------------------------------
// gxss — benign reflection pre-filter (dalfox shape, payload-gated)
// ---------------------------------------------------------------------

// GxssStats is the gxss.json summary.
type GxssStats struct {
	URLs       []string `json:"urls"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// gxssMarker is the benign string gxss injects and looks for. It is
// not a payload: reflection of "Gxss" proves only that the param
// value reaches the response, which is why gxss candidates are LOW
// confidence and validate rejects them like dalfox.
const gxssMarker = "Gxss"

// parseGxssLine parses one gxss -o output line. gxss prints the
// vulnerable URL (with the marker in the param value) per line; a
// line is a hit only when it is an in-scope URL containing the
// marker. Returns the URL and the reflected param name.
func parseGxssLine(line string, scope *core.Scope) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || !strings.Contains(line, gxssMarker) {
		return "", "", false
	}
	u, err := url.Parse(line)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", false
	}
	if !scope.HostAllowed(u.Hostname()) {
		return "", "", false
	}
	param := ""
	for k, vs := range u.Query() {
		for _, v := range vs {
			if v == gxssMarker {
				param = k
				break
			}
		}
		if param != "" {
			break
		}
	}
	if param == "" {
		param = firstQueryParam(line)
	}
	return line, param, true
}

// RunGxss runs gxss over up to maxGxssURLs param URLs, as a
// pre-filter before dalfox. Payload-gated: approved must be true
// (--approve payloads). NOTE: KathanP19/Gxss is ARCHIVED and the
// author calls it DEPRECATED in favour of dalfox discovery — it
// stays wired as a cheap pre-filter only.
func RunGxss(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, GxssStats, []string) {
	_ = c
	stats := GxssStats{}
	// Batch01 REPLACE verdict: upstream archived/deprecated,
	// contract MANUAL:superseded (dalfox discovery). Never auto-run.
	if os.Getenv("SHIKARI_ALLOW_SUPERSEDED") == "" {
		stats.Skipped = true
		stats.Reason = "gxss: superseded by dalfox discovery (upstream archived) — manual only, never auto-run"
		journalRunnerSkip("gxss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	if !approved {
		stats.Skipped = true
		stats.Reason = "gxss: payload-gated — needs --approve payloads"
		journalRunnerSkip("gxss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	urls := scopeParamURLs(inv, scope, maxGxssURLs)
	if len(urls) == 0 {
		stats.Skipped = true
		stats.Reason = "gxss: no in-scope param URLs in the inventory"
		journalRunnerSkip("gxss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("gxss")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "gxss: binary not found — " + hint
		journalRunnerSkip("gxss", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	stats.URLs = urls
	stats.Targets = len(urls)
	outFile := filepath.Join(outDir, "gxss-out.txt")
	// stdin URLs, -p payload, -c concurrency, -o output file.
	// (pipelines.json "-p Gxss -c 50" CONFIRMED.)
	out, exit, timedOut, err := runReconWithStrategy(strings.Join(urls, "\n")+"\n", gxssTimeout, 1, strat, bin, "-p", gxssMarker, "-c", "5", "-o", outFile)
	if timedOut {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("gxss: timed out after %s", gxssTimeout)
		return nil, stats, []string{stats.Reason}
	}
	if err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("gxss: %s failed (exit %d): %v", bin, exit, err)
		return nil, stats, []string{stats.Reason}
	}
	// Prefer the -o file when it exists; fall back to stdout.
	lines := splitLines(out)
	if data, rerr := os.ReadFile(outFile); rerr == nil && len(strings.TrimSpace(string(data))) > 0 {
		lines = splitLines(data)
	}
	var cands []core.Candidate
	n := 0
	for _, line := range lines {
		hitURL, param, ok := parseGxssLine(line, scope)
		if !ok {
			continue
		}
		stats.Findings++
		n++
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-GXSS-%03d", n),
			Module:     "tools_gxss",
			Title:      "Gxss reflected parameter (candidate) on " + hitURL,
			URL:        hitURL,
			Severity:   "Low",
			Confidence: "Low",
			OWASP:      "A03",
			CWE:        "CWE-79",
			Proof: fmt.Sprintf("payload-ref=gxss:%s param=%s | gxss reflected the benign marker %q on %s — reflection only, not exploitation (headless verification skipped)",
				proofHash(hitURL), param, gxssMarker, hitURL),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "gxss", "urls": stats.URLs, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"exit": exit, "skipped": stats.Skipped, "reason": stats.Reason,
		"note": "KathanP19/Gxss is archived/deprecated upstream; pre-filter only",
	}
	if werr := writeReconSummary(outDir, "gxss.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("gxss: could not write gxss.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(cands) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return cands, stats, []string{stats.Reason}
	}
	return cands, stats, nil
}

// ---------------------------------------------------------------------
// ghauri — SQLi confirmer (sqlmap shape: strengthens, never vetoes)
// ---------------------------------------------------------------------

// GhauriStats is the ghauri.json summary.
type GhauriStats struct {
	Checked    int      `json:"checked"`
	Confirmed  int      `json:"confirmed"`
	SkippedN   int      `json:"skipped"`
	SkippedAll bool     `json:"skipped_all"`
	Reason     string   `json:"reason,omitempty"`
	Details    []string `json:"details,omitempty"`
}

// ghauriResult is the parsed outcome of one ghauri run.
type ghauriResult struct {
	vulnerable bool
	dbms       string
	detail     string
}

// parseGhauri scans ghauri stdout for its vulnerability verdict.
// ghauri prints lines like "parameter 'q' is vulnerable" and a
// DBMS line ("back-end DBMS: MySQL"); an explicit "not vulnerable"
// line is a negative. Case-insensitive. No verdict marker at all
// means the output is unparseable — the caller treats that as an
// error, never as 0.
func parseGhauri(out string) (ghauriResult, error) {
	// Line-based verdict (batch03): the old whole-output substring
	// search let any "not vulnerable" anywhere veto a positive,
	// and any "vulnerable" substring (banner/help echo) confirm.
	// Real shape (loopback lab 16 Dec): "GET parameter 'id' is
	// vulnerable" / "Parameter: id (GET)" + "Type:" block, or
	// "does not seem to be injectable" + "do not appear to be
	// injectable" for the negative.
	positive, negative := false, false
	dbms := ""
	for _, line := range strings.Split(out, "\n") {
		ll := strings.ToLower(line)
		if strings.Contains(ll, "does not seem to be injectable") ||
			strings.Contains(ll, "do not appear to be injectable") ||
			strings.Contains(ll, "is not vulnerable") {
			negative = true
			continue
		}
		if strings.Contains(ll, "is vulnerable") ||
			(strings.HasPrefix(strings.TrimSpace(ll), "type:") && strings.Contains(ll, "blind")) ||
			strings.HasPrefix(strings.TrimSpace(ll), "type:") {
			positive = true
		}
		if dbms == "" && strings.Contains(ll, "back-end dbms") {
			dbms = strings.TrimSpace(line)
		}
	}
	if positive {
		return ghauriResult{vulnerable: true, dbms: dbms, detail: "ghauri: injection confirmed"}, nil
	}
	if negative {
		return ghauriResult{vulnerable: false, detail: "ghauri: no injection detected"}, nil
	}
	return ghauriResult{}, fmt.Errorf("ghauri output has no vulnerability verdict (%d bytes)", len(out))
}

// ConfirmSQLIWithGhauri runs ghauri as a second confirmer on the
// inj_sqli candidates the sqlmap confirmer already saw. Detection
// only: --batch, --flush-session, no --dbs / enumeration flags.
// A positive annotates the candidate (" | ghauri: confirmed
// <dbms>"); a negative annotates it (" | ghauri: no injection
// detected") and leaves the candidate in place — ghauri strengthens,
// never vetoes. Query-kind points are rebuilt with
// sqlmapTargetFromCandidate (same [PAYLOAD] discipline as sqlmap);
// POST points need fields=, which the inj_sqli proof carries; a
// point that cannot be rebuilt skips with that reason.
func ConfirmSQLIWithGhauri(c *core.Client, scope *core.Scope, cands []core.Candidate, approved bool, outDir string, strat *strategy.Strategy) (GhauriStats, []string) {
	_ = c
	stats := GhauriStats{}
	if !approved {
		stats.SkippedAll = true
		stats.Reason = "ghauri: payload-gated — needs --approve payloads"
		return stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("ghauri")
	if bin == "" {
		stats.SkippedAll = true
		stats.Reason = "ghauri: binary not found — " + hint
		return stats, []string{stats.Reason}
	}
	checked := 0
	for i := range cands {
		if cands[i].Module != "inj_sqli" {
			continue
		}
		if checked >= maxConfirmTargets {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: cap of %d confirmations per hunt reached", cands[i].ID, maxConfirmTargets))
			continue
		}
		t, reason := sqlmapTargetFromCandidate(cands[i])
		if reason != "" {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: %s", cands[i].ID, reason))
			continue
		}
		if scope != nil {
			u, err := url.Parse(t.url)
			if err != nil || !scope.HostAllowed(u.Hostname()) {
				stats.SkippedN++
				stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: target out of scope", cands[i].ID))
				continue
			}
		}
		checked++
		// BET excludes S stacked queries from vendor BEST default;
		// --delay 0.2s = 5 req/s budget (batch03).
		argv := []string{bin, "-u", t.url, "--batch", "--flush-session", "-p", t.param,
			"--technique=BET", "--level=1", "--threads=1", "--delay=0.2", "--timeout=10", "--retries=1"}
		if t.kind == "post-form" || t.kind == "post-json" {
			argv = append(argv, "--data", t.data)
		}
		// ghauri is a pip tool; run it with a clean per-run
		// session so a previous hunt's session cannot leak a
		// verdict in. --flush-session is in argv already.
		out, _, timedOut, err := runReconWithStrategy("", confirmTimeout, -1, strat, argv...)
		_ = err
		if timedOut {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: timed out after %s", cands[i].ID, confirmTimeout))
			cands[i].Proof += " | ghauri: timed out (candidate unchanged)"
			continue
		}
		res, perr := parseGhauri(string(out))
		if perr != nil {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: %v", cands[i].ID, perr))
			cands[i].Proof += " | ghauri: output unparseable (candidate unchanged)"
			continue
		}
		if res.vulnerable {
			stats.Confirmed++
			note := " | ghauri: confirmed injection"
			if res.dbms != "" {
				note = " | ghauri: confirmed injection (" + tailString(res.dbms, 120) + ")"
			}
			cands[i].Proof += note
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: confirmed", cands[i].ID))
		} else {
			cands[i].Proof += " | ghauri: no injection detected (candidate unchanged)"
			stats.Details = append(stats.Details, fmt.Sprintf("%s: ghauri: no injection detected", cands[i].ID))
		}
	}
	stats.Checked = checked
	// Next11: checked==0 (har candidate rebuild/scope/cap par
	// skip) SkippedAll hai, "empty" nahi -- warna outcome
	// funnel empty-unproven degraded mint karta tha jab tool
	// chala hi nahi (nosqli lab proof, ghauri wahi shape).
	if checked == 0 {
		stats.SkippedAll = true
		if len(stats.Details) > 0 {
			stats.Reason = strings.Join(stats.Details, "; ")
		} else {
			stats.Reason = "ghauri: no inj_sqli candidates to confirm (confirm-only)"
		}
		_ = journalSkipNote("ghauri", stats.Reason)
	}
	summary := map[string]any{
		"tool": "ghauri", "checked": stats.Checked, "confirmed": stats.Confirmed,
		"skipped": stats.SkippedN, "details": stats.Details, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "ghauri.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("ghauri: could not write ghauri.json: %v", werr)}
	}
	return stats, nil
}

// ---------------------------------------------------------------------
// nosqli — NoSQL confirmer (sqlmap shape: strengthens, never vetoes)
// ---------------------------------------------------------------------

// NosqliStats is the nosqli.json summary.
type NosqliStats struct {
	Checked    int      `json:"checked"`
	Confirmed  int      `json:"confirmed"`
	SkippedN   int      `json:"skipped"`
	SkippedAll bool     `json:"skipped_all"`
	Reason     string   `json:"reason,omitempty"`
	Details    []string `json:"details,omitempty"`
}

// parseNosqli scans nosqli stdout for its verdict block. nosqli
// prints "Found Error based NoSQL Injection:" (and boolean/timing
// equivalents) with URL/param/Injection lines. An explicit negative
// ("No injection found" / "not vulnerable") is a negative. No
// marker at all is unparseable — an error, never 0.
func parseNosqli(out string) (bool, string, error) {
	lower := strings.ToLower(out)
	// phase374 B5: explicit negative wins over positive substrings.
	if strings.Contains(lower, "no injection found") ||
		strings.Contains(lower, "not vulnerable") ||
		strings.Contains(lower, "no nosql injection") {
		return false, "nosqli: no injection detected", nil
	}
	if strings.Contains(lower, "found boolean based nosql injection") ||
		strings.Contains(lower, "found time based nosql injection") {
		return true, "nosqli: injection confirmed (boolean/time differential)", nil
	}
	if strings.Contains(lower, "found error based nosql injection") ||
		strings.Contains(lower, "nosql injection found") ||
		strings.Contains(lower, "is vulnerable to nosql") {
		// Error-based alone is a hint, not confirmation.
		return false, "nosqli: error-based signal only - not confirmed injection", nil
	}
	if strings.Contains(lower, "found get parameter nosql injection") {
		// batch09 live lab: GET-parameter shape fired on a SAFE
		// reflecting endpoint. Weak signal only.
		return false, "nosqli: get-parameter shape only (FP-prone, candidate unchanged)", nil
	}
	return false, "", fmt.Errorf("nosqli output has no injection verdict (%d bytes)", len(out))
}

// ConfirmNoSQLWithNosqli runs nosqli as a second confirmer on the
// inj_nosql candidates. Same contract as ghauri: strengthens, never
// vetoes; detection only; cap maxConfirmTargets; 120s each. Query
// points are rebuilt with sqlmapTargetFromCandidate; POST inj_nosql
// points carry no fields= token in their proof, so they skip with
// that reason instead of being rebuilt wrong.
func ConfirmNoSQLWithNosqli(c *core.Client, scope *core.Scope, cands []core.Candidate, approved bool, outDir string, strat *strategy.Strategy) (NosqliStats, []string) {
	_ = c
	stats := NosqliStats{}
	if !approved {
		stats.SkippedAll = true
		stats.Reason = "nosqli: payload-gated — needs --approve payloads"
		return stats, []string{stats.Reason}
	}
	// Lane suitefix-C: candidate truth first (kxss order). With
	// no inj_nosql candidates the named gate is "no candidates",
	// even when the binary is also missing; reporting
	// binary-not-found there mis-journals why nothing ran.
	hasCandidate := false
	for i := range cands {
		if cands[i].Module == "inj_nosql" {
			hasCandidate = true
			break
		}
	}
	bin, hint := resolveNative("nosqli")
	if bin == "" && hasCandidate {
		stats.SkippedAll = true
		stats.Reason = "nosqli: binary not found — " + hint
		return stats, []string{stats.Reason}
	}
	checked := 0
	for i := range cands {
		if cands[i].Module != "inj_nosql" {
			continue
		}
		// batch09: nosqli has NO rate flag; live lab measured
		// ~160 requests in <1s per scan. Cap 1 confirmation
		// per hunt, approve-gated, burst named -- never claim
		// rate-budget compliance for this tool.
		if checked >= 1 {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: cap of 1 confirmation per hunt reached (no rate flag; ~160-req burst measured)", cands[i].ID))
			continue
		}
		t, reason := sqlmapTargetFromCandidate(cands[i])
		if reason != "" {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: %s", cands[i].ID, reason))
			continue
		}
		if scope != nil {
			u, err := url.Parse(t.url)
			if err != nil || !scope.HostAllowed(u.Hostname()) {
				stats.SkippedN++
				stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: target out of scope", cands[i].ID))
				continue
			}
		}
		checked++
		argv := []string{bin, "scan", "-t", t.url}
		if t.kind == "post-form" || t.kind == "post-json" {
			argv = append(argv, "-d", t.data)
		}
		out, _, timedOut, err := runReconWithStrategy("", confirmTimeout, -1, strat, argv...)
		_ = err
		if timedOut {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: timed out after %s", cands[i].ID, confirmTimeout))
			cands[i].Proof += " | nosqli: timed out (candidate unchanged)"
			continue
		}
		confirmed, detail, perr := parseNosqli(string(out))
		if perr != nil {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: %v", cands[i].ID, perr))
			cands[i].Proof += " | nosqli: output unparseable (candidate unchanged)"
			continue
		}
		if confirmed {
			stats.Confirmed++
			cands[i].Proof += " | nosqli: confirmed injection"
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: confirmed", cands[i].ID))
		} else {
			cands[i].Proof += " | nosqli: no injection detected (candidate unchanged)"
			stats.Details = append(stats.Details, fmt.Sprintf("%s: nosqli: no injection detected", cands[i].ID))
		}
		_ = detail
	}
	stats.Checked = checked
	// Lane J2: no-candidate confirmer must journal its named
	// gate (0.144 registry guessed signal-gated; nosqli.json
	// alone never reached registry accounting).
	// Next11: candidate tha par har ek rebuild/scope/cap par
	// skip hua (checked==0, details non-empty) -- pehle
	// SkippedAll false rehta tha, outcome "empty" banta tha
	// aur registry degraded-empty empty-unproven dikhata tha
	// jabki tool chala hi nahi (lab EV-NOSQL-001). Ab dono
	// checked==0 shape skipped named hain.
	if checked == 0 {
		stats.SkippedAll = true
		if len(stats.Details) > 0 {
			stats.Reason = strings.Join(stats.Details, "; ")
		} else {
			stats.Reason = "nosqli: no inj_nosql candidates to confirm (confirm-only; nosql-deep produced none this run)"
			stats.Details = append(stats.Details, stats.Reason)
		}
		_ = journalSkipNote("nosqli", stats.Reason)
	}
	summary := map[string]any{
		"tool": "nosqli", "checked": stats.Checked, "confirmed": stats.Confirmed,
		"skipped": stats.SkippedN, "details": stats.Details, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "nosqli.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("nosqli: could not write nosqli.json: %v", werr)}
	}
	if stats.SkippedAll && stats.Reason != "" {
		return stats, []string{stats.Reason}
	}
	return stats, nil
}

// ---------------------------------------------------------------------
// joomscan — Joomla scanner (CMS-gated, wpscan shape)
// ---------------------------------------------------------------------

// JoomscanStats is the joomscan.json summary.
type JoomscanStats struct {
	Bases      []string `json:"bases"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// joomlaPathSignals mirror wpPathSignals for Joomla: inventory paths
// that fingerprint a Joomla install without sending a request.
// Joomla-specific paths only (batch03): bare /administrator/,
// /components/, /modules/, /templates/ exist on countless
// non-Joomla stacks and fired the scanner blind.
var joomlaPathSignals = []string{
	"/administrator/index.php",
	"/media/jui/",
	"/language/en-GB/",
	"/plugins/system/",
	"/components/com_",
}

// looksJoomla mirrors looksWordPress: whatweb.json Tech entries
// containing "Joomla" OR Joomla paths in the inventory. It sends NO
// request of its own. Both missing means "not fingerprinted" and
// joomscan NEVER runs blind.
func looksJoomla(inv discovery.Inventory, s *core.Scope, runDir string) (bool, string) {
	if data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json")); err == nil {
		var sum WhatWebSummary
		if err := json.Unmarshal(data, &sum); err == nil {
			for _, r := range sum.Results {
				for _, tech := range r.Tech {
					if strings.Contains(strings.ToLower(tech), "joomla") {
						return true, "whatweb fingerprinted Joomla on " + r.Base
					}
				}
			}
		}
	}
	var example string
	n := 0
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		p := u.Path
		for _, sig := range joomlaPathSignals {
			if strings.HasPrefix(p, sig) || p == strings.TrimSuffix(sig, "/") {
				n++
				if example == "" {
					example = ep.URL
				}
				break
			}
		}
		// index.php?option=com_* is a Joomla component route.
		if strings.Contains(u.RawQuery, "option=com_") {
			n++
			if example == "" {
				example = ep.URL
			}
		}
	}
	if n > 0 {
		return true, fmt.Sprintf("inventory holds %d Joomla path(s) (e.g. %s)", n, example)
	}
	return false, "not fingerprinted as Joomla (no Joomla plugin in discovery/whatweb.json, no Joomla paths in the inventory) — joomscan never runs blind"
}

// bindJoomlaBase picks the base the Joomla evidence points at
// (whatweb Joomla base / inventory Joomla-path host), mirroring
// bindWPBase. NEXT126: joomscan scanned roots[0] blind -- on a
// multi-root inventory (clean main + WP + Joomla + TLS roots)
// that is the clean root, a false-clean verdict. Falls back to
// the first in-scope base only when no evidence host matches.
func bindJoomlaBase(inv discovery.Inventory, s *core.Scope, runDir string, bases []string) string {
	evidenceHosts := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json")); err == nil {
		var sum WhatWebSummary
		if json.Unmarshal(data, &sum) == nil {
			for _, r := range sum.Results {
				for _, tech := range r.Tech {
					if strings.Contains(strings.ToLower(tech), "joomla") {
						if u, err := url.Parse(r.Base); err == nil {
							evidenceHosts[strings.ToLower(u.Host)] = true
						}
					}
				}
			}
		}
	}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		for _, sig := range joomlaPathSignals {
			if strings.HasPrefix(u.Path, sig) || u.Path == strings.TrimSuffix(sig, "/") {
				evidenceHosts[strings.ToLower(u.Host)] = true
			}
		}
		if strings.Contains(u.RawQuery, "option=com_") {
			evidenceHosts[strings.ToLower(u.Host)] = true
		}
	}
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && evidenceHosts[strings.ToLower(u.Host)] {
			if s == nil || s.HostAllowed(u.Hostname()) {
				return b
			}
		}
	}
	if len(bases) > 0 {
		return bases[0]
	}
	return ""
}

// wpEvidenceRoots filters roots to those the WordPress evidence
// points at (whatweb WordPress base / inventory wp-path host).
// NEXT126: wpprobe scanned EVERY root (clean main, Joomla, TLS
// https roots included) -- wasted probes and a report mixing
// non-WordPress targets. No evidence match falls back to all
// roots (the looksWordPress gate already passed on some
// evidence; never scan zero roots silently).
func wpEvidenceRoots(inv discovery.Inventory, s *core.Scope, runDir string, roots []string) []string {
	evidenceHosts := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json")); err == nil {
		var sum WhatWebSummary
		if json.Unmarshal(data, &sum) == nil {
			for _, r := range sum.Results {
				if r.WordPress {
					if u, err := url.Parse(r.Base); err == nil {
						evidenceHosts[strings.ToLower(u.Host)] = true
					}
				}
			}
		}
	}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		for _, sig := range wpPathSignals {
			if strings.HasPrefix(u.Path, sig) || u.Path == strings.TrimSuffix(sig, "/") {
				evidenceHosts[strings.ToLower(u.Host)] = true
			}
		}
	}
	var out []string
	for _, b := range roots {
		if u, err := url.Parse(b); err == nil && evidenceHosts[strings.ToLower(u.Host)] {
			if s == nil || s.HostAllowed(u.Hostname()) {
				out = append(out, b)
			}
		}
	}
	if len(out) == 0 {
		return roots
	}
	return out
}

// parseJoomscanLine parses one joomscan stdout line. Real shape
// (Kali documented output, batch03): "[+] <section>" is a header
// ("Detecting Joomla Version", "Checking Directory Listing"),
// "[++] <finding>" is the result line. The old parser took the
// headers as candidates and dropped every finding. Negative
// result lines are honest negatives, not candidates.
func parseJoomscanLine(line string) (string, bool) {
	// NEXT126: real joomscan colourises the marker itself
	// ("\x1b[33m[++] Joomla 4.4.3") -- strip ANSI first or
	// every finding is dropped (findings=0 false-clean).
	line = strings.TrimSpace(airixssANSIRe.ReplaceAllString(line, ""))
	if !strings.HasPrefix(line, "[++]") {
		return "", false
	}
	text := strings.TrimSpace(strings.TrimPrefix(line, "[++]"))
	if text == "" {
		return "", false
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "not vulnerable") ||
		strings.Contains(lower, "are not found") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no vulnerabilities") {
		return "", false
	}
	return text, true
}

// RunJoomscan runs joomscan (Linux-only apt tool, via WSL on
// Windows) against the first in-scope root, and only when
// looksJoomla fingerprints Joomla. Findings are "[+]" lines:
// version/component/vulnerability notes become Low/Medium
// candidates (a bare version line is Low; anything mentioning
// "vulnerab" is Medium).
func RunJoomscan(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, JoomscanStats, []string) {
	_ = c
	stats := JoomscanStats{}
	if !approved {
		// Payload-gated (batch03): joomscan sends hundreds of
		// enumeration probes; the old code ignored the gate.
		stats.Skipped = true
		stats.Reason = "joomscan: payload-gated — needs --approve payloads"
		return nil, stats, []string{stats.Reason}
	}
	ok, reason := looksJoomla(inv, scope, outDir)
	if !ok {
		stats.Skipped = true
		stats.Reason = "joomscan: " + reason
		return nil, stats, []string{stats.Reason}
	}
	roots := scopeRoots(inv, scope)
	if len(roots) == 0 {
		stats.Skipped = true
		stats.Reason = "joomscan: no in-scope roots in the inventory"
		return nil, stats, []string{stats.Reason}
	}
	lt, skip := resolveLinuxTool("joomscan")
	if skip != "" {
		stats.Skipped = true
		stats.Reason = "joomscan: " + skip
		return nil, stats, []string{stats.Reason}
	}
	// NEXT126: scan the fingerprinted Joomla base, not roots[0].
	base := bindJoomlaBase(inv, scope, outDir, roots)
	stats.Bases = []string{base}
	stats.Targets = 1
	out, _, timedOut, err := runResolvedToolStrat(lt, joomscanTimeout, -1, strat, "-u", base)
	if timedOut {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("joomscan: timed out after %s on %s", joomscanTimeout, base)
		return nil, stats, []string{stats.Reason}
	}
	if err != nil && !strings.Contains(string(out), "[++]") {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("joomscan: %s failed on %s: %v", lt.name, base, err)
		return nil, stats, []string{stats.Reason}
	}
	var cands []core.Candidate
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		text, ok := parseJoomscanLine(line)
		if !ok {
			continue
		}
		stats.Findings++
		n++
		sev := "Low"
		if strings.Contains(strings.ToLower(text), "vulnerab") {
			sev = "Medium"
		}
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-JOOMSCAN-%03d", n),
			Module:     "tools_joomscan",
			Title:      "Joomscan: " + tailString(text, 160) + " on " + base,
			URL:        base,
			Severity:   sev,
			Confidence: "Low",
			OWASP:      "A05",
			CWE:        "",
			Proof: fmt.Sprintf("joomscan sha256:%s matched %s | %s",
				proofHash(base+"|"+text), base, tailString(text, 300)),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "joomscan", "bases": stats.Bases, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"gate": reason, "skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "joomscan.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("joomscan: could not write joomscan.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(cands) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return cands, stats, []string{stats.Reason}
	}
	return cands, stats, nil
}

// ---------------------------------------------------------------------
// wpprobe — WordPress prober (wpscan shape, same looksWordPress gate)
// ---------------------------------------------------------------------

// WPProbeStats is the wpprobe.json summary.
type WPProbeStats struct {
	Bases      []string `json:"bases"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// parseWPProbeReport walks a wpprobe results.json generically for
// "vulnerabilities" arrays (same walk as parseWPScan): each entry
// yields a finding with its title, severity and references. Plugin
// enumeration alone is NOT a finding — only vulnerabilities are.
// The report is a JSON array, one object per target.
func parseWPProbeReport(data []byte) ([]wpProbeFinding, error) {
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("wpprobe report is not JSON (%d bytes)", len(data))
	}
	var out []wpProbeFinding
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if vulns, ok := t["vulnerabilities"]; ok {
				if arr, ok := vulns.([]any); ok {
					for _, item := range arr {
						if m, ok := item.(map[string]any); ok {
							f := wpProbeFinding{}
							if s, ok := m["title"].(string); ok {
								f.Title = s
							}
							if s, ok := m["name"].(string); ok && f.Title == "" {
								f.Title = s
							}
							if s, ok := m["severity"].(string); ok {
								f.Severity = s
							}
							if refs, ok := m["references"].([]any); ok {
								for _, r := range refs {
									if s, ok := r.(string); ok {
										f.References = append(f.References, s)
									}
								}
							}
							if f.Title == "" {
								f.Title = "WordPress vulnerability"
							}
							out = append(out, f)
						}
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(raw)
	return out, nil
}

type wpProbeFinding struct {
	Title      string
	Severity   string
	References []string
}

// RunWPProbe runs wpprobe (stealthy mode) against the first
// in-scope root, and only when looksWordPress fingerprints
// WordPress (the same gate as wpscan). WPPROBE_NO_UPDATE_CHECK=1
// disables the startup update check so the run does not stall on
// the network; the Wordfence DB still needs `wpprobe update-db`
// first — a run whose report says the DB is stale/missing is a
// skip with reason. Only vulnerabilities become candidates
// (Medium); plugin enumeration alone lands in wpprobe.json.
// WPProbeArgs builds the wpprobe argv (batch08): stealthy
// mode, --rate-limit 5 (vendor default 50), -t 2 threads
// (default 10), -f roots list, -o results file. Bruteforce/
// hybrid modes are never auto-run.
func WPProbeArgs(bin, listFile, outFile string) []string {
	return []string{bin, "scan", "-f", listFile, "--mode", "stealthy",
		"--rate-limit", "5", "-t", "2", "-o", outFile}
}

// wpprobeDBPresent reports whether a wpprobe vulnerability
// DB exists in its config dir (anything beyond the version-
// check cache). Presence-only; contents never read.
func wpprobeDBPresent() bool {
	var dirs []string
	if cfg, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, filepath.Join(cfg, "wpprobe"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".wpprobe"))
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Name() != "version_check.json" {
				return true
			}
		}
	}
	return false
}

func RunWPProbe(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, WPProbeStats, []string) {
	_ = c
	stats := WPProbeStats{}
	_ = approved // wpprobe is a signature scanner, not a payload runner.
	ok, reason := looksWordPressFor("wpprobe", inv, scope, outDir)
	if !ok {
		stats.Skipped = true
		stats.Reason = "wpprobe: " + reason
		return nil, stats, []string{stats.Reason}
	}
	// NEXT126: only WordPress-evidence roots, not every root.
	roots := wpEvidenceRoots(inv, scope, outDir, scopeRoots(inv, scope))
	if len(roots) == 0 {
		stats.Skipped = true
		stats.Reason = "wpprobe: no in-scope roots in the inventory"
		return nil, stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("wpprobe")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "wpprobe: binary not found — " + hint
		return nil, stats, []string{stats.Reason}
	}
	// batch08: DB gate. Live lab 16 Dec: with no vulnerability
	// DB, wpprobe still scans and writes plugins/themes with
	// 0 vulnerabilities -- a false-clean. Missing DB is a
	// named BLOCKED skip, never 0 findings.
	if !wpprobeDBPresent() {
		stats.Skipped = true
		stats.Reason = "wpprobe: BLOCKED:dep-missing vulnerability database not found — run `wpprobe update-db` first (scan without DB reports false-clean 0)"
		return nil, stats, []string{stats.Reason}
	}
	// batch08: every WordPress root (cap 10, truncation in
	// stats), one -f list run. scan -f/-m are real flags
	// (scan --help 16 Dec); the old single-root -u truncated
	// surface and vendor defaults are --rate-limit 50 /
	// --threads 10, pinned here to 5/2.
	if len(roots) > 10 {
		roots = roots[:10]
	}
	base := roots[0]
	stats.Bases = roots
	stats.Targets = len(roots)
	outFile := filepath.Join(outDir, "wpprobe-results.json")
	listFile, lerr := writeLinesTemp("shikari-wpprobe-*.txt", roots)
	if lerr != nil {
		stats.Skipped = true
		stats.Reason = "wpprobe: cannot make roots file: " + lerr.Error()
		return nil, stats, []string{stats.Reason}
	}
	defer os.Remove(listFile)
	_, _, timedOut, err := runReconEnvWithStrategy("", wpprobeTimeout, -1,
		[]string{"WPPROBE_NO_UPDATE_CHECK=1"}, strat,
		WPProbeArgs(bin, listFile, outFile)...)
	if timedOut {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("wpprobe: timed out after %s on %s", wpprobeTimeout, base)
		return nil, stats, []string{stats.Reason}
	}
	data, readErr := os.ReadFile(outFile)
	if readErr != nil {
		if err != nil {
			stats.Skipped = true
			stats.Reason = fmt.Sprintf("wpprobe: %s failed on %s: %v (no results file written)", bin, base, err)
		} else {
			stats.Skipped = true
			stats.Reason = fmt.Sprintf("wpprobe: no results file at %s for %s — run `wpprobe update-db` first (Wordfence DB)", outFile, base)
		}
		return nil, stats, []string{stats.Reason}
	}
	findings, perr := parseWPProbeReport(data)
	if perr != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("wpprobe: %s: %v", base, perr)
		return nil, stats, []string{stats.Reason}
	}
	stats.Findings = len(findings)
	var cands []core.Candidate
	n := 0
	for _, f := range findings {
		n++
		cwe := cweFromReference(f.References)
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-WPPROBE-%03d", n),
			Module:     "tools_wpprobe",
			Title:      "WPProbe: " + f.Title + " on " + base,
			URL:        base,
			Severity:   mapNucleiSeverity(f.Severity),
			Confidence: "Medium",
			OWASP:      owaspForCWE(cwe),
			CWE:        cwe,
			Proof: fmt.Sprintf("wpprobe:%s sha256:%s matched %s | severity: %s",
				tailString(f.Title, 80), proofHash(base+"|"+f.Title), base, f.Severity),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "wpprobe", "bases": stats.Bases, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"gate": reason, "skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "wpprobe.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("wpprobe: could not write wpprobe.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(cands) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return cands, stats, []string{stats.Reason}
	}
	return cands, stats, nil
}

// ---------------------------------------------------------------------
// kiterunner — API route brute-forcer (record-only, wordlist-gated)
// ---------------------------------------------------------------------

// KiterunnerStats is the kiterunner.json summary. Routes are
// recorded, not candidates: merging them into the inventory needs
// the exported AddURL wrapper (open follow-up).
type KiterunnerStats struct {
	Roots    []string `json:"roots"`
	Targets  int      `json:"targets"`
	Routes   []string `json:"routes"`
	Skipped  bool     `json:"skipped"`
	Reason   string   `json:"reason,omitempty"`
	Wordlist string   `json:"wordlist,omitempty"`
}

// kiterunnerLineRe matches `kr brute` output lines:
// "GET 200 [1234] https://host/api/v1/users".
var kiterunnerLineRe = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\d{3})\s+\[[^\]]*\]\s+(https?://\S+)`)

// parseKiterunnerLine parses one `kr brute` output line into
// (method, status, url, ok).
func parseKiterunnerLine(line string) (string, int, string, bool) {
	m := kiterunnerLineRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return "", 0, "", false
	}
	status, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, "", false
	}
	return m[1], status, m[3], true
}

// kiterunnerArgs pins kr to the scope rate (flow P0.2):
// 1 connection/host, 1 parallel host, --delay = 1/rate
// (Go duration, upstream --delay). Vendor -x 3/-j 50 with no
// delay ran outside the per-host limiter.
func kiterunnerArgs(bin, root, wordlist string, rate int) []string {
	if rate <= 0 || rate > 5 {
		rate = 5
	}
	delayMs := 1000 / rate
	return []string{bin, "brute", root, "-w", wordlist, "-x", "1", "-j", "1",
		"--delay", fmt.Sprintf("%dms", delayMs),
		"--fail-status-codes", "404,501,502"}
}

// x8Args pins x8 delay to the scope rate (flow P0.2):
// -d is ms between requests; scope=1 => 1000ms, not 200ms.
func x8Args(bin, u, wordlist string, rate int) []string {
	if rate <= 0 || rate > 5 {
		rate = 5
	}
	return []string{bin, "-u", u, "-w", wordlist, "--disable-colors", "--disable-progress-bar",
		"-c", "1", "-W", "1", "-d", fmt.Sprint(1000 / rate), "--max", "64", "--timeout", "10", "--verify"}
}

// RunKiterunner runs `kr brute` (binary name is `kr`, not
// `kiterunner`) against up to maxKiterunnerRoots in-scope roots.
// Payload-gated AND wordlist-gated: SHIKARI_KITERUNNER_WORDLIST
// must point at a wordlist (compiled .kite or text), else the
// runner skips and names the variable. Record-only: found routes
// land in kiterunner.json; no candidates are emitted.
func RunKiterunner(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) (KiterunnerStats, []string) {
	_ = c
	stats := KiterunnerStats{}
	if !approved {
		stats.Skipped = true
		stats.Reason = "kiterunner: payload-gated — needs --approve payloads"
		return stats, []string{stats.Reason}
	}
	// Lane H2: bundled routes wordlist when the env var is
	// unset (env override wins); wordlist-gated skip only when
	// neither resolves. Binary kr missing stays a named skip.
	wordlist, wlSource, wlErr := laneH2WordlistOrBundled("SHIKARI_KITERUNNER_WORDLIST", "routes", outDir)
	if wlErr != nil {
		stats.Skipped = true
		stats.Reason = "kiterunner: " + wlErr.Error()
		return stats, []string{stats.Reason}
	}
	stats.Wordlist = wordlist + " (" + wlSource + ")"
	roots := scopeRoots(inv, scope)
	if len(roots) > maxKiterunnerRoots {
		roots = roots[:maxKiterunnerRoots]
	}
	stats.Roots = roots
	if len(roots) == 0 {
		stats.Skipped = true
		stats.Reason = "kiterunner: no in-scope roots in the inventory"
		return stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("kr")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "kiterunner: binary not found (looked for `kr`) — " + hint
		return stats, []string{stats.Reason}
	}
	var routes []string
	for _, root := range roots {
		// pipelines.json "scan {base_url}" has NO wordlist and
		// `kr scan` needs -A or -w; `kr brute -w` is the
		// wordlist-driven form. --fail-status-codes keeps the
		// noise (404/403/...) out of the record.
		out, exit, timedOut, err := runReconWithStrategy("", kiterunnerTimeout, 1, strat, kiterunnerArgs(bin, root, wordlist, discovery.SubprocessRate(scope))...) // flow P0.2 rate knob; kr binary absent, live verify owed
		if timedOut {
			stats.Reason = fmt.Sprintf("kiterunner: timed out after %s on %s", kiterunnerTimeout, root)
			continue
		}
		if err != nil {
			stats.Reason = fmt.Sprintf("kiterunner: %s failed on %s (exit %d): %v", bin, root, exit, err)
			continue
		}
		stats.Targets++
		for _, line := range strings.Split(string(out), "\n") {
			_, _, u, ok := parseKiterunnerLine(line)
			if !ok {
				continue
			}
			pu, perr := url.Parse(u)
			if perr != nil || (!scope.HostAllowed(pu.Hostname())) {
				continue
			}
			routes = append(routes, u)
		}
	}
	routes = dedupeLines(routes)
	sort.Strings(routes)
	stats.Routes = routes
	summary := map[string]any{
		"tool": "kiterunner", "roots": stats.Roots, "targets": stats.Targets,
		"routes": stats.Routes, "wordlist": stats.Wordlist,
		"skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "kiterunner.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("kiterunner: could not write kiterunner.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(stats.Routes) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return stats, []string{stats.Reason}
	}
	return stats, nil
}

// ---------------------------------------------------------------------
// x8 — hidden-parameter discovery (record-only, wordlist-gated)
// ---------------------------------------------------------------------

// X8Stats is the x8.json summary. Params are recorded, not
// candidates: they feed the injection hunters on the NEXT hunt
// (arjun pattern), they are not findings on their own.
type X8Stats struct {
	URLs     []string            `json:"urls"`
	Targets  int                 `json:"targets"`
	Params   map[string][]string `json:"params"`
	Skipped  bool                `json:"skipped"`
	Reason   string              `json:"reason,omitempty"`
	Wordlist string              `json:"wordlist,omitempty"`
	Merged   int                 `json:"merged_new_params,omitempty"`
}

// x8LineRe matches the legacy "[+] debug (reflected)" shape.
var x8LineRe = regexp.MustCompile(`^\[\+\]\s+(\S+)\s+\(([^)]*)\)`)

// x8DiffRe matches x8 4.3.0's REAL found-param lines (batch09
// live lab): "debug: page 143 -> 177 (-1,1 +1,1)" and
// "admin=true: page 143 -> 160 (...)". The old [+] parser
// matched NOTHING the installed binary prints, so x8 always
// recorded 0 params.
var x8DiffRe = regexp.MustCompile(`^([A-Za-z0-9_\-\.]+)(=[^:\s]*)?: page \d+ -> \d+`)

// x8SummaryRe matches "GET <url> % debug, admin=true".
var x8SummaryRe = regexp.MustCompile(`^GET\s+\S+\s+%\s+(.+)$`)

// parseX8Line parses one x8 output line into (param, reason, ok).
func parseX8Line(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if m := x8LineRe.FindStringSubmatch(line); m != nil {
		return m[1], m[2], true
	}
	if m := x8DiffRe.FindStringSubmatch(line); m != nil {
		return m[1], "diff" + m[2], true
	}
	return "", "", false
}

// parseX8Output extracts found params from x8 stdout: diff
// lines plus the GET summary line, deduped.
func parseX8Output(out string) []string {
	var found []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if i := strings.Index(p, "="); i > 0 {
			p = p[:i]
		}
		if p != "" && !seen[p] {
			seen[p] = true
			found = append(found, p)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if param, _, ok := parseX8Line(line); ok {
			add(param)
			continue
		}
		if m := x8SummaryRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			for _, p := range strings.Split(m[1], ",") {
				add(p)
			}
		}
	}
	return found
}

// RunX8 runs x8 against up to maxX8Endpoints in-scope param URLs.
// Payload-gated AND wordlist-gated: SHIKARI_X8_WORDLIST must point
// at a param wordlist, else the runner skips and names the
// variable. Record-only: discovered params land in x8.json keyed by
// URL; no candidates are emitted.
func RunX8(c *core.Client, inv *discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) (X8Stats, []string) {
	_ = c
	stats := X8Stats{Params: map[string][]string{}}
	if !approved {
		stats.Skipped = true
		stats.Reason = "x8: payload-gated — needs --approve payloads"
		return stats, []string{stats.Reason}
	}
	// Lane H2: bundled param wordlist when the env var is
	// unset (env override wins).
	wordlist, wlSource, wlErr := laneH2WordlistOrBundled("SHIKARI_X8_WORDLIST", "params", outDir)
	if wlErr != nil {
		stats.Skipped = true
		stats.Reason = "x8: " + wlErr.Error()
		return stats, []string{stats.Reason}
	}
	stats.Wordlist = wordlist + " (" + wlSource + ")"
	// Lane J2: shape-diverse targets from a wider pool; five
	// copies of one shape must not starve distinct surfaces.
	urls := laneJ2ShapeDiverse(scopeParamURLs(*inv, scope, 50), maxX8Endpoints)
	if len(urls) == 0 {
		// Lane H2 chicken-egg fix: param discovery must not
		// require an already-known param URL. Fall back to
		// top in-scope non-static route endpoints; discovered
		// params merge back and feed dalfox/bxss/kxss next.
		urls = laneH2RouteEndpoints(*inv, scope, maxX8Endpoints)
	}
	if len(urls) == 0 {
		stats.Skipped = true
		stats.Reason = "x8: no in-scope param or route endpoints in the inventory"
		return stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("x8")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "x8: binary not found — " + hint
		return stats, []string{stats.Reason}
	}
	stats.URLs = urls
	for _, u := range urls {
		// -w is REQUIRED (pipelines.json "-u {url} -w
		// {wordlist}" CONFIRMED). --disable-colors keeps the
		// parse stable.
		// phase374 verified x8 4.3.0: -c -W -d(ms) --max --timeout --verify.
		out, exit, timedOut, err := runReconWithStrategy("", x8Timeout, 1, strat, x8Args(bin, u, wordlist, discovery.SubprocessRate(scope))...) // flow P0.2 scope-rate delay
		if timedOut {
			stats.Reason = fmt.Sprintf("x8: timed out after %s on %s", x8Timeout, u)
			continue
		}
		if err != nil {
			stats.Reason = fmt.Sprintf("x8: %s failed on %s (exit %d): %v", bin, u, exit, err)
			continue
		}
		stats.Targets++
		found := parseX8Output(string(out))
		if len(found) > 0 {
			stats.Params[u] = found
			// batch09: merge into the inventory (arjun pattern)
			// instead of record-only orphan; x8 runs after the
			// payload probe, so merged params feed the NEXT
			// hunt -- the summary says so, never same-hunt.
			if ep := findArjunEndpoint(inv, u); ep != nil {
				var newParams []string
				for _, p := range found {
					if !hasString(ep.Params, p) {
						newParams = append(newParams, p)
					}
				}
				if len(newParams) > 0 {
					ep.Params = discovery.MergeParams(ep.Params, newParams)
					stats.Merged += len(newParams)
				}
			}
		}
	}
	summary := map[string]any{
		"tool": "x8", "urls": stats.URLs, "targets": stats.Targets,
		"params": stats.Params, "wordlist": stats.Wordlist,
		"skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "x8.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("x8: could not write x8.json: %v", werr)}
	}
	// A run that produced nothing AND recorded a failure reason
	// is a skip, not "0 findings" — the reason names the
	// failure (a clean empty run has no reason set).
	if len(stats.Params) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return stats, []string{stats.Reason}
	}
	return stats, nil
}
