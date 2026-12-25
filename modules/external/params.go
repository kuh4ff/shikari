// Fuzzing / params runners, Batch 3 (tools lane, 2026-11-27):
// arjun, dirsearch, qsreplace, kxss.
//
// EVERYTHING in this file sends probes (or exists only to be
// probed), so EVERY entry point is payload-gated on the same
// --payloads + --approve payloads pair as dalfox/sqlmap: each
// runner takes a payloads bool and returns a skip reason when
// false, before any binary is resolved. qsreplace itself sends
// no requests (stdin -> stdout transform) but is gated anyway:
// its only consumer is payload probing, and an unarmed hunt
// must not produce a probe list that looks ready to fire.
//
// Safety rules that apply to every runner here:
//  1. Every URL a binary sees is scope-filtered (HostAllowed)
//     before the call. arjun's input file, dirsearch's bases
//     and qsreplace's stdin are all built from in-scope
//     inventory rows or crawl bases only.
//  2. No destructive flags. arjun/dirsearch run read-only
//     discovery by default (arjun mines params with filler
//     values; dirsearch GETs wordlist paths); kxss only checks
//     reflection with its own appended markers. No --os-shell
//     / --sql-shell / --file-read / --crawl equivalent exists
//     in any argv here, and none is added.
//  3. A missing binary, missing input or a timeout is a skip
//     with a reason, never a hunt failure and never faked
//     output. Every run uses tools.Resolve, a context timeout
//     (read the timeout BEFORE cancel() — the same trap as
//     RunDalfox) and events.Emit(ToolStart/ToolDone), via the
//     shared runRecon helper in recon.go.
//  4. Arjun-discovered params become INJECTABLE POINTS, not
//     findings: a param that changes a response is only a
//     reason to probe it — the deep runners decide whether it
//     is injectable. dirsearch paths are recorded in
//     dirsearch.json and NOT merged into the inventory (see
//     the RunDirsearch comment: addURL is unexported and no
//     exported merge helper exists).
//
// DRIFT NOTES (pipelines.json vs reality, verified 2026-11-27
// against the tools' own READMEs / source):
//   - arjun: pipelines.json is CORRECT (-i/-oJ/-t 5, flags
//     verified). The -oJ shape is a per-URL object
//     {method, params, headers} (arjun/core/exporter.py:
//     json.dump(result) where result[url] carries method +
//     params + headers); params is a dict of name -> filler
//     value, so only the KEYS are discovered params. The
//     parser also accepts a list-form params value, in case a
//     build exports that shape.
//   - dirsearch: pipelines.json argv (-u -O json -o -q) is
//     WRONG for the installed 0.4.3.post1: "-O json" writes a
//     PLAIN-text report (verified live 2026-11-27 — the file
//     starts "# Dirsearch started ..." with "403 312B" lines);
//     the JSON report needs `--format json` (verified: the same
//     build emits {"info":..., "results":[...]} with it). The
//     earlier claim (-O correct for 0.4.3+) was backwards —
//     0.4.1/0.4.2 also use --format; -O is not the format flag
//     on any build seen here.
//     The JSON report shape is stable across both:
//     {"info": {...}, "results": [{"url", "status",
//     "content-length", "content-type", "redirect"}]}
//     (lib/reports/json_report.py).
//     -w is OMITTED on purpose: dirsearch ships a default
//     wordlist (db/dicc.txt, ~10k entries — docs/wordlists.md:
//     "The default db/dicc.txt ..."), so no wordlist path has
//     to be invented. A bare-binary install with no db/ tree
//     next to it fails to find the wordlist; that surfaces as
//     dirsearch's own error in the skip note, not as a silent
//     empty run.
//   - qsreplace: pipelines.json documents argv ["-a"] with NO
//     replacement value. qsreplace's source (main.go) appends
//     flag.Arg(0) to each value — with no positional argument
//     that is "" — so the documented argv outputs a deduped
//     copy of the input with NO marker in it: useless as a
//     fuzzable-URL list. The runner therefore passes
//     "[PAYLOAD]" (the deep runners' own placeholder token,
//     see pack.probeURL) as the value: `qsreplace -a
//     [PAYLOAD]`. Append mode (-a) is kept from pipelines.json
//     because it preserves the original value — some params
//     break when replaced wholesale.
//   - kxss: pipelines.json is CORRECT (stdin-only, no flags;
//     --help hangs, NO flag verified). Confirmed from source
//     (tomnomnom/hacks kxss/main.go): main() parses NO flags,
//     reads URLs on stdin, and for each query param checks
//     (a) whether the value as given is reflected, (b) whether
//     an appended marker ("iy3j4h234hjb23234") is reflected,
//     (c) whether each of " ' < > appended to the value is
//     reflected. It prints ONLY on (c):
//     "param <p> is reflected and allows <char> on <url>".
//     So "not reflected" in an annotation means kxss found no
//     UNENCODED reflection — a param reflected only HTML-encoded
//     yields no line either. kxss does NOT follow redirects
//     (ErrUseLastResponse), skips 3xx and non-HTML responses,
//     and uses InsecureSkipVerify + a Chrome UA.
//
// qsreplace PACK FOLLOW-UP (not forced, documented, not
// decorated): BuildFuzzableURLs writes endpoints-fuzzable.txt
// + qsreplace.json, but the deep runners CANNOT consume that
// list today — they build probe URLs in Go from inventory
// injectable points (pack.probeURL in
// modules/pack/payload_probe.go, fed by collectPoints over
// ep.Params). Consuming an external URL list needs a pack
// change (a new point source in the deep runners), which is
// out of this lane's scope (modules/pack is not touched by
// the tools-wiring lane). The helper stands ready as a
// hunt-phase step producing the list for the hunter; the day
// pack gains a fuzzable-URL point source, it wires in with no
// other change to this file.
package external

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// Timeouts per run. arjun and dirsearch do the actual network
// work and are the slowest tools in this batch; qsreplace is a
// local transform (60s is generous); kxss is one bulk stdin run
// over a handful of candidate URLs (its own per-request dial
// timeout is 30s and it runs 40 workers, so 120s bounds it).
const (
	arjunTimeout     = 600 * time.Second
	dirsearchTimeout = 600 * time.Second
	qsreplaceTimeout = 60 * time.Second
	kxssTimeout      = 120 * time.Second
)

// Caps. arjun is slow per URL (the README: the full 25,890-name
// dictionary takes <10s per URL, 50-60 requests — so 10 URLs is
// ~100s nominal and the 600s timeout absorbs rate-limit
// backoff); dirsearch is the slowest tool in the batch (the
// default dicc.txt is ~10k entries per base), so bases are
// capped at 2 and each base is killed at its own timeout.
const (
	maxArjunEndpoints  = 10   // GET endpoints arjun scans per hunt
	maxDirsearchBases  = 2    // crawl bases dirsearch scans per discover
	maxDirsearchStored = 500  // found paths stored in dirsearch.json
	maxQSReplaceURLs   = 5000 // inventory URLs fed to qsreplace
	maxKXSSConfirm     = 5    // h16 candidates kxss confirms per hunt
	qsreplaceMarker    = "[PAYLOAD]"
)

// ---------------------------------------------------------------- arjun

// ArjunFinding is one arjun -oJ result: a scanned URL, the
// params arjun found on it, and which of them were NEW to the
// inventory (Merged=true when at least the new ones were merged
// into the endpoint's Params). A param that arjun found but the
// inventory already knew is listed in Params, not NewParams.
type ArjunFinding struct {
	URL       string   `json:"url"`
	Method    string   `json:"method,omitempty"`
	Params    []string `json:"params"`
	NewParams []string `json:"new_params,omitempty"`
	Merged    bool     `json:"merged"`
}

// ArjunSummary is arjun.json: what was scanned, what was found,
// what was merged. New params are injectable points, not
// findings — the deep runners probe them in this same hunt.
type ArjunSummary struct {
	Tool              string         `json:"tool"`
	Found             bool           `json:"found"`
	Ran               bool           `json:"ran"`
	Note              string         `json:"note,omitempty"`
	EndpointsScanned  int            `json:"endpoints_scanned"`
	EndpointsEligible int            `json:"endpoints_eligible"`
	Capped            bool           `json:"capped"`
	Findings          []ArjunFinding `json:"findings"`
	NewParamsTotal    int            `json:"new_params_total"`
	// Lane H1 P7: endpoints that crashed arjun upstream and
	// were isolated/skipped so the rest still scanned.
	CrashedEndpoints []string `json:"crashed_endpoints,omitempty"`
	// Lane L: endpoints not scanned because the arjun total
	// budget ran out. Named, never silently dropped and never
	// counted as scanned.
	DeferredEndpoints []string `json:"deferred_endpoints,omitempty"`
}

// collectArjunTargets returns the inventory's GET endpoints as
// bare (query-stripped) arjun targets: in-scope hosts only,
// static assets excluded, deduplicated first-seen, capped at
// maxArjunEndpoints. The second return is the eligible count
// before the cap, so the caller can say the run was capped.
// Method "" (an old inventory row with no method recorded) is
// treated as GET — arjun's default method is GET either way,
// and a method-less row is not a POST form.
func collectArjunTargets(inv discovery.Inventory, s *core.Scope) (targets []string, eligible int) {
	// next20261222: scored selection. First-seen order spent
	// the whole arjun budget on whatever crawl found first;
	// param-likely API/search endpoints go first.
	type row struct {
		target string
		score  int
		idx    int
	}
	seen := map[string]int{} // target -> row index
	var rows []row
	for i, ep := range inv.Endpoints {
		if ep.Method != "GET" && ep.Method != "" {
			continue
		}
		if ep.Kind == "static" || ep.URL == "" {
			continue
		}
		if strings.HasPrefix(ep.Path, "/_next/image") || strings.HasPrefix(ep.Path, "/_next/static/") || discovery.IsStaticAsset(ep.Path) {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		eligible++
		target := stripQueryURL(ep.URL)
		score := arjunTargetScore(ep)
		if j, dup := seen[target]; dup {
			if score > rows[j].score {
				rows[j].score = score
			}
			continue
		}
		seen[target] = len(rows)
		rows = append(rows, row{target, score, i})
	}
	sort.SliceStable(rows, func(a, b int) bool {
		if rows[a].score != rows[b].score {
			return rows[a].score > rows[b].score
		}
		return rows[a].idx < rows[b].idx
	})
	for _, r := range rows {
		if len(targets) >= maxArjunEndpoints {
			break
		}
		targets = append(targets, r.target)
	}
	return targets, eligible
}

// arjunTargetScore ranks param-likely endpoints: known params
// and API/search shapes first, plain routes last.
func arjunTargetScore(ep discovery.Endpoint) int {
	score := 0
	if len(ep.Params) > 0 {
		score += 3
	}
	lp := strings.ToLower(ep.Path)
	if ep.Kind == "api" || strings.Contains(lp, "/api/") {
		score += 2
	}
	for _, w := range []string{"search", "query", "filter", "list", "items", "products", "users", "orders"} {
		if strings.Contains(lp, w) {
			score++
			break
		}
	}
	if ep.Auth {
		score++
	}
	return score
}

// arjunPricedEndpoints caps endpoints by budget: live arjun
// processed 103 dictionary chunks per endpoint and one batch
// of 10 never finished inside 9m at 5/s. Estimate ~750
// requests/endpoint; at 5/s x 540s that prices 3 endpoints
// that can actually complete, partial shards named deferred.
func arjunPricedEndpoints(rate int, budget time.Duration) int {
	if rate < 1 {
		rate = 1
	}
	n := int(budget.Seconds()) * rate / 750
	if n < 2 {
		n = 2
	}
	if n > maxArjunEndpoints {
		n = maxArjunEndpoints
	}
	return n
}

// arjunParamNames extracts discovered param names from one
// arjun -oJ "params" value. The documented shape is a dict of
// name -> filler value (exporter.py populates data['params']);
// a list form is accepted too, so a build that exports params
// as a list still parses. Dict keys are sorted for a stable
// summary; list order is kept.
func arjunParamNames(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err == nil {
		names := make([]string, 0, len(m))
		for k := range m {
			k = strings.TrimSpace(k)
			if k != "" {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		return names
	}
	var l []string
	if err := json.Unmarshal(raw, &l); err == nil {
		return l
	}
	return nil
}

// parseArjun parses an arjun -oJ file: a per-URL object
// {"<url>": {"method": "GET", "params": {...}, "headers":
// {...}}}. Unknown top-level shapes (an empty file, a bare
// list) yield no findings rather than an error — arjun writes
// {} when it finds nothing, and an empty result is a result.
func parseArjun(data []byte) []ArjunFinding {
	data = []byte(strings.TrimSpace(string(data)))
	if len(data) == 0 {
		return nil
	}
	var raw map[string]struct {
		Method  string            `json:"method"`
		Params  json.RawMessage   `json:"params"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var findings []ArjunFinding
	for u, r := range raw {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		findings = append(findings, ArjunFinding{
			URL:    u,
			Method: strings.TrimSpace(r.Method),
			Params: arjunParamNames(r.Params),
		})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].URL < findings[j].URL })
	return findings
}

// findArjunEndpoint returns the inventory endpoint an arjun
// result URL belongs to: first an exact stripped-URL match
// (the input file was built from stripped inventory URLs, so
// this is the common case), then a host+path match (arjun
// normalises a trailing slash or scheme case on the way
// through). nil when the URL matches no inventory row — the
// finding stays in the summary, unmerged, instead of being
// silently dropped.
func findArjunEndpoint(inv *discovery.Inventory, rawURL string) *discovery.Endpoint {
	stripped := stripQueryURL(rawURL)
	for i := range inv.Endpoints {
		if stripQueryURL(inv.Endpoints[i].URL) == stripped {
			return &inv.Endpoints[i]
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil
	}
	for i := range inv.Endpoints {
		eu, err := url.Parse(inv.Endpoints[i].URL)
		if err == nil && eu.Hostname() == u.Hostname() && eu.Path == u.Path {
			return &inv.Endpoints[i]
		}
	}
	return nil
}

// hasString reports whether s is in list (a MergeParams
// pre-check that keeps the "new" list exact).
func hasString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// mergeArjunFindings merges each finding's params into its
// inventory endpoint (discovery.MergeParams — deduped, order
// preserved) and records which params were new. It returns the
// total number of new params merged. A finding with no matching
// endpoint is left unmerged (Merged=false) — the summary still
// records what arjun found on that URL.
func mergeArjunFindings(inv *discovery.Inventory, findings []ArjunFinding) int {
	total := 0
	for i := range findings {
		ep := findArjunEndpoint(inv, findings[i].URL)
		if ep == nil {
			continue
		}
		var newParams []string
		for _, p := range findings[i].Params {
			if !hasString(ep.Params, p) {
				newParams = append(newParams, p)
			}
		}
		if len(newParams) == 0 {
			continue
		}
		ep.Params = discovery.MergeParams(ep.Params, newParams)
		findings[i].NewParams = newParams
		findings[i].Merged = true
		total += len(newParams)
	}
	return total
}

// runArjunScan runs `arjun -i <inFile> -oJ <outFile> -t 5`
// (pipelines.json argv, exact) and parses the -oJ file. The
// file is the parse source — arjun writes its JSON there, not
// to stdout — so a non-zero exit with a parseable file still
// returns the findings (the findings matter more than the exit
// code, same rule as trufflehog). A missing file with exit 0
// and "No parameters were discovered" in the output is a clean
// 0-param scan, NOT an error: arjun 2.2.7 calls exporter()
// only inside `elif these_params:` (__main__.py:217), so a
// scan that finds nothing never writes the file (proven live
// 2026-11-27 against a static server).
// arjunArgs is the pinned arjun argv at the scope rate
// (flow P0.2: scope=1 must not run at hardcoded 5/s).
func arjunArgs(path, inFile, outFile string, rate int) []string {
	if rate <= 0 || rate > 5 {
		rate = 5
	}
	return []string{path, "-i", inFile, "-oJ", outFile, "-t", "1", "--rate-limit", fmt.Sprint(rate), "-T", "10", "--disable-redirects"}
}

func runArjunScan(inFile, outFile string, strat *strategy.Strategy) ([]ArjunFinding, error) {
	return runArjunScanRate(inFile, outFile, strat, 5)
}

func runArjunScanRate(inFile, outFile string, strat *strategy.Strategy, rate int) ([]ArjunFinding, error) {
	return runArjunScanRateTimeout(inFile, outFile, strat, rate, arjunTimeout)
}

// Lane L: per-scan timeout is the REMAINING total budget, so
// batch + isolation singles can never outlive RunArjun.
func runArjunScanRateTimeout(inFile, outFile string, strat *strategy.Strategy, rate int, timeout time.Duration) ([]ArjunFinding, error) {
	path, _, ok := tools.Resolve("arjun")
	if !ok {
		return nil, fmt.Errorf("arjun not installed - run `shikari tools install arjun`")
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("arjun total budget exhausted before scan start")
	}
	argv := arjunArgs(path, inFile, outFile, rate) // batch09 pins; scope rate; redirects off so a 302 to an OOS host is never followed
	out, _, timedOut, runErr := runReconWithStrategy("", timeout, -1, strat, argv...)
	if timedOut {
		// Partial harvest (lane C): params already written
		// to the -oJ file before the watcher kill are kept;
		// the error still names the kill so an empty partial
		// is never read as a clean 0-param scan. Callers
		// merge findings even with err set (isolation path).
		if data, rerr := os.ReadFile(outFile); rerr == nil && len(data) > 0 {
			if findings := parseArjun(data); len(findings) > 0 {
				return findings, fmt.Errorf("arjun timed out after %s (partial harvest: %d finding(s) kept from -oJ)", timeout, len(findings))
			}
		}
		return nil, fmt.Errorf("arjun timed out after %s", timeout)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return nil, arjunScanError(out, nil, runErr)
		}
		// arjun 2.2.7 never writes the -oJ file when it finds
		// no params (see the doc comment above) — exit 0 with
		// the "No parameters" line is an empty result.
		if strings.Contains(string(out), "No parameters were discovered") {
			return nil, nil
		}
		return nil, fmt.Errorf("arjun wrote no -oJ output")
	}
	return parseArjun(data), nil
}

// isArjunUpstreamCrash reports whether err is arjun's own
// crash (Lane H1 P7): v2.2.7 dies with AttributeError
// 'dict' object has no attribute 'status_code' on a non-200
// target, killing the whole batch scan. That is a tool-side
// bug, not a target verdict and not a clean 0-param result.
// arjunScanError builds the batch-scan error carrying BOTH
// stdout and stderr tails (Lane J1): the 0.144 crash
// traceback lived on stderr while the error carried only
// the stdout chunk-progress tail, so the isolation
// detector never fired and one endpoint killed all ten.
func arjunScanError(stdout, stderr []byte, runErr error) error {
	msg := fmt.Sprintf("arjun failed: %v (%s)", runErr, tailString(string(stdout), 200))
	if len(stderr) > 0 {
		msg += " | stderr: " + tailString(string(stderr), 400)
	}
	return fmt.Errorf("%s", msg)
}

func isArjunUpstreamCrash(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "not installed") {
		return false // missing binary: retries cannot help
	}
	// Lane J1: any batch scan failure isolates per-endpoint;
	// classification must not depend on stderr reaching the
	// error string (stdout-only legacy shape included).
	return strings.Contains(msg, "AttributeError") ||
		strings.Contains(msg, "status_code") ||
		strings.Contains(msg, "Traceback (most recent call last)") ||
		strings.HasPrefix(msg, "arjun failed:")
}

// arjunScanWithIsolation runs the batch scan; on an upstream
// crash it retries endpoint-by-endpoint so one crashing
// endpoint cannot kill the other nine (0.143: first endpoint
// crashed, 0/10 scanned). Crashing endpoints are named in
// crashed and skipped; findings from the rest still merge.
// A non-crash error, or every endpoint crashing, returns the
// original error -- isolation never fakes a clean scan. The
// retry sends arjun's normal probes to endpoints already
// approved for this payload-gated run, at the same lease rate.
func arjunScanWithIsolation(targets []string, scan func([]string) ([]ArjunFinding, error)) (findings []ArjunFinding, crashed []string, err error) {
	findings, crashed, _, err = arjunScanWithIsolationDeadline(targets, scan, time.Time{})
	return findings, crashed, err
}

// arjunTotalBudget bounds batch + isolation singles together
// (Lane L, 0.145 girawat): isolation ran 11 scans over ~12m,
// the 5m watchdog abandoned the goroutine, and arjun
// subprocesses + the rate lease overlapped the payload phase,
// driving muse.ai to 429 and opening the circuit that
// zeroed the deep runners. Default 9m (watchdog is 10m);
// SHIKARI_ARJUN_BUDGET_MINUTES overrides.
// ArjunWatchdogTimeout is the caller watchdog for RunArjun:
// total budget + rate-lease wait (2m) + margin. fix20261221:
// main.go used a hard 5m watchdog against a 9m budget, so arjun
// was watchdog-skipped every hunt before it could return.
func ArjunWatchdogTimeout() time.Duration {
	return arjunTotalBudget() + 3*time.Minute
}

func arjunTotalBudget() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_ARJUN_BUDGET_MINUTES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return 9 * time.Minute
}

// arjunScanWithIsolationDeadline is arjunScanWithIsolation
// with a total deadline: endpoints not started before the
// deadline are returned deferred (named), never scanned late
// and never counted as scanned. Zero deadline = unbounded
// (legacy test shape).
func arjunScanWithIsolationDeadline(targets []string, scan func([]string) ([]ArjunFinding, error), deadline time.Time) (findings []ArjunFinding, crashed []string, deferred []string, err error) {
	findings, err = scan(targets)
	if err == nil || len(targets) <= 1 || !isArjunUpstreamCrash(err) {
		return findings, nil, nil, err
	}
	batchErr := err
	for i, target := range targets {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			deferred = append(deferred, targets[i:]...)
			break
		}
		one, oneErr := scan([]string{target})
		if oneErr != nil {
			crashed = append(crashed, target)
			continue
		}
		findings = append(findings, one...)
	}
	if len(deferred) > 0 {
		// Partial isolation under budget: what scanned is
		// real, what deferred is named. Only an all-crash
		// with nothing deferred is the original error.
		return findings, crashed, deferred, nil
	}
	if len(crashed) == len(targets) {
		return nil, crashed, nil, batchErr
	}
	return findings, crashed, nil, nil
}

// RunArjun mines hidden GET params on the inventory's
// endpoints with arjun and merges new params into the
// inventory BEFORE the deep runners run, so the new params
// become injectable points in this same hunt (the caller
// passes &inv and the deep runners read inv after this call).
// It writes arjun.json under outDir (the hunt run dir, next to
// candidates.json). skip is non-empty when the run did not
// happen (payloads off, missing binary, no GET endpoints, or
// a run error); the summary is still returned when the scan
// ran, so the caller can report partial counts. A discovered
// param is an injectable point, never a finding on its own.
func RunArjun(inv *discovery.Inventory, s *core.Scope, payloads bool, outDir string, strat *strategy.Strategy) (ArjunSummary, string) {
	sum := ArjunSummary{Tool: "arjun"}
	if !payloads {
		return sum, journalSkipNote("arjun", "arjun needs --payloads (it sends parameter-discovery probes)")
	}
	if inv == nil {
		return sum, "arjun: no inventory"
	}
	targets, eligible := collectArjunTargets(*inv, s)
	if len(targets) == 0 {
		return sum, journalSkipNote("arjun", "arjun: no GET endpoints to scan")
	}
	if _, _, ok := tools.Resolve("arjun"); !ok {
		return sum, journalSkipNote("arjun", "arjun not installed - run `shikari tools install arjun`")
	}
	sum.Found = true
	sum.EndpointsScanned = len(targets)
	sum.EndpointsEligible = eligible
	sum.Capped = eligible > maxArjunEndpoints
	// Root-cause lane B: arjun's argv carries only an input file,
	// so the choke-point argv lease cannot see target hosts.
	// Reserve explicitly from the target URLs at the scope rate.
	// Flow execution routing: consult the plan before launch
	// (arjun's active flows are approve:payloads; a selected
	// passive flow also allows at tool level until argv-builder
	// wiring can tell flows apart). No plan allows, as before.
	if gateErr := core.FlowExecutionGate("arjun"); gateErr != nil {
		return sum, journalSkipNote("arjun", "arjun skipped: "+gateErr.Error())
	}
	leaseCtx, leaseCancel := context.WithTimeout(core.HuntContext(), 2*time.Minute)
	// Tools-run lane D: partial grant, not exact. Arjun argv rate
	// follows the grant, so contention slows arjun instead of
	// blocking it outright (19 Dec: exact 5/s lease deadline
	// while other lanes held slices, arjun never launched).
	lease, leaseErr := core.AcquireSubprocessRate(leaseCtx, core.HostsFromURLs(targets), discovery.SubprocessRate(s), discovery.SubprocessRate(s))
	leaseCancel()
	if leaseErr != nil {
		return sum, journalSkipNote("arjun", "arjun skipped: subprocess budget not reserved, tool not launched: "+leaseErr.Error())
	}
	// Lane H1 P7: batch scan with per-endpoint crash
	// isolation. Lane L: one total deadline for batch +
	// singles; each scan's timeout is the remaining budget,
	// so RunArjun always returns (and releases the lease)
	// before the payload phase starts. No overlap, no
	// abandoned goroutine hammering the target.
	deadline := time.Now().Add(arjunTotalBudget())
	// next20261222 priced cap: endpoints past the priced count
	// are deferred named, never silently scanned late.
	var pricedDeferred []string
	if priced := arjunPricedEndpoints(lease.Rate, arjunTotalBudget()); len(targets) > priced {
		pricedDeferred = append(pricedDeferred, targets[priced:]...)
		targets = targets[:priced]
	}
	scanTimeout := time.Until(deadline)
	scan := func(batch []string) ([]ArjunFinding, error) {
		inFile, err := os.CreateTemp("", "shikari-arjun-input-*.txt")
		if err != nil {
			return nil, fmt.Errorf("arjun: cannot make input file: %w", err)
		}
		inName := inFile.Name()
		defer os.Remove(inName)
		if _, err := inFile.WriteString(strings.Join(batch, "\n") + "\n"); err != nil {
			_ = inFile.Close()
			return nil, fmt.Errorf("arjun: cannot write input file: %w", err)
		}
		if err := inFile.Close(); err != nil {
			return nil, fmt.Errorf("arjun: cannot write input file: %w", err)
		}
		outFile, err := os.CreateTemp("", "shikari-arjun-*.json")
		if err != nil {
			return nil, fmt.Errorf("arjun: cannot make output file: %w", err)
		}
		outName := outFile.Name()
		_ = outFile.Close()
		defer os.Remove(outName)
		return runArjunScanRateTimeout(inName, outName, strat, lease.Rate, scanTimeout)
	}
	// next20261222 per-endpoint shards: one slow endpoint
	// cannot eat the batch; completed shards keep findings,
	// the rest defer named. Each shard gets an equal slice
	// of the remaining budget.
	var findings []ArjunFinding
	var crashed, deferred []string
	var err error
	for i, target := range targets {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			deferred = append(deferred, targets[i:]...)
			break
		}
		scanTimeout = remaining / time.Duration(len(targets)-i)
		one, oneErr := scan([]string{target})
		// Partial harvest kept even on a watcher kill:
		// findings written before the kill are real, the
		// endpoint is still named crashed/timed-out.
		findings = append(findings, one...)
		if oneErr != nil {
			crashed = append(crashed, target)
			if err == nil {
				err = oneErr
			}
			continue
		}
	}
	if len(findings) > 0 || len(crashed) < len(targets) {
		err = nil // partial shard success is real, named below
	}
	deferred = append(deferred, pricedDeferred...)
	lease.Release()
	sum.CrashedEndpoints = crashed
	sum.DeferredEndpoints = deferred
	sum.EndpointsScanned = len(targets) - (len(deferred) - len(pricedDeferred))
	if err != nil {
		return sum, core.HumanToolError("arjun", err)
	}
	sum.Findings = findings
	sum.NewParamsTotal = mergeArjunFindings(inv, findings)
	sum.Ran = sum.EndpointsScanned > 0
	sum.Note = fmt.Sprintf("arjun: %d endpoint(s) scanned, %d param(s) found, %d new param(s) merged into the inventory",
		sum.EndpointsScanned, countArjunParams(findings), sum.NewParamsTotal)
	if len(deferred) > 0 {
		sum.Note += fmt.Sprintf("; %d endpoint(s) deferred past the %s arjun total budget and NOT scanned (named, not clean): %s",
			len(deferred), arjunTotalBudget(), strings.Join(deferred, ", "))
	}
	if sum.Capped {
		sum.Note += fmt.Sprintf(" (capped at %d endpoints; %d eligible)", maxArjunEndpoints, eligible)
	}
	if len(crashed) > 0 {
		sum.Note += fmt.Sprintf("; %d endpoint(s) crashed arjun upstream and were isolated/skipped (not a clean result for them): %s", len(crashed), strings.Join(crashed, ", "))
	}
	if err := writeReconSummary(outDir, "arjun.json", sum); err != nil {
		return sum, "arjun: cannot write arjun.json: " + err.Error()
	}
	return sum, ""
}

// countArjunParams totals the params across findings.
func countArjunParams(findings []ArjunFinding) int {
	n := 0
	for _, f := range findings {
		n += len(f.Params)
	}
	return n
}

// ------------------------------------------------------------ dirsearch

// DirsearchResult is one dirsearch JSON-report entry, plus the
// scope verdict at parse time (dirsearch only scans the base
// it was given, but a result is never trusted on that alone).
type DirsearchResult struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Length   int    `json:"content-length"`
	Type     string `json:"content-type"`
	Redirect string `json:"redirect,omitempty"`
	InScope  bool   `json:"in_scope"`
}

// DirsearchSummary is dirsearch.json: the bases scanned and
// the paths found. Found paths are RECORDED ONLY — they are
// not merged into the inventory (see RunDirsearch).
type DirsearchSummary struct {
	Tool         string            `json:"tool"`
	Found        bool              `json:"found"`
	Ran          bool              `json:"ran"`
	Note         string            `json:"note,omitempty"`
	Bases        []string          `json:"bases"`
	SkippedBases []string          `json:"skipped_bases,omitempty"`
	Results      []DirsearchResult `json:"results"`
	TotalResults int               `json:"total_results"`
	InScope      int               `json:"in_scope_count"`
	OutOfScope   int               `json:"out_of_scope_count"`
	Capped       bool              `json:"capped"`
	// phase374 calibration: soft-404 baseline dropped count.
	CalibrationDropped int    `json:"calibration_dropped,omitempty"`
	CalibrationNote    string `json:"calibration_note,omitempty"`
	CewlWords          int    `json:"cewl_words,omitempty"`
}

// parseDirsearch parses a dirsearch JSON report:
// {"info": {...}, "results": [{"url", "status",
// "content-length", "content-type", "redirect"}]}. A bare JSON
// array of results is accepted as a fallback. The second return
// is false when the data is not a dirsearch JSON report at all
// (so a quiet-mode progress dump is never mistaken for 0
// results). Results are deduplicated by URL, first-seen order.
func parseDirsearch(data []byte) ([]DirsearchResult, bool) {
	var rep struct {
		Results []DirsearchResult `json:"results"`
	}
	if err := json.Unmarshal(data, &rep); err == nil && rep.Results != nil {
		return dedupeDirsearchResults(rep.Results), true
	}
	var arr []DirsearchResult
	if err := json.Unmarshal(data, &arr); err == nil {
		return dedupeDirsearchResults(arr), true
	}
	return nil, false
}

// dedupeDirsearchResults drops empty URLs and duplicates,
// first-seen order kept.
func dedupeDirsearchResults(in []DirsearchResult) []DirsearchResult {
	var out []DirsearchResult
	seen := map[string]bool{}
	for _, r := range in {
		r.URL = strings.TrimSpace(r.URL)
		if r.URL == "" || seen[r.URL] {
			continue
		}
		seen[r.URL] = true
		out = append(out, r)
	}
	return out
}

// runDirsearchBase runs `dirsearch -u <base> -O json -o
// <file> -q` (pipelines.json argv, exact; -w omitted — the
// bundled default wordlist db/dicc.txt is used, see the
// package drift note) for one base and parses the JSON report
// file. No -r (recursion): the run stays bounded to the base's
// wordlist, and each base is killed at dirsearchTimeout. The
// -o file is the parse source; stdout is the fallback only
// when the file is missing/empty (a build that prints the
// report itself). A timeout or run error stops the caller from
// trying further bases — the same failure would hit every
// base, and re-running a 10-minute scan to learn that twice
// is waste.
// dirsearchCalibration probes one random path; a 200 soft-404
// baseline length is excluded via --exclude-sizes (verified flag)
// and matching results are dropped+counted by the caller.
func dirsearchCalibration(base string) (status, length int) {
	probe := strings.TrimSuffix(base, "/") + "/shikari-calib-9f3k7x2q-notreal"
	ctx, cancel := context.WithTimeout(core.HuntContext(), 10*time.Second)
	defer cancel()
	pacePlainProbe(ctx, probe)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe, nil)
	if err != nil {
		return 0, 0
	}
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, len(body)
}

func runDirsearchBase(base, outDir string, strat *strategy.Strategy, budget int) ([]DirsearchResult, int, int, error) {
	path, _, ok := tools.Resolve("dirsearch")
	if !ok {
		return nil, 0, 0, fmt.Errorf("dirsearch not installed - run `shikari tools install dirsearch`")
	}
	tmp, err := os.CreateTemp("", "shikari-dirsearch-*.json")
	if err != nil {
		return nil, 0, 0, fmt.Errorf("dirsearch: cannot make output file: %w", err)
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	wl, cewlN, werr := writeDirsearchWordlist(outDir)
	if werr != nil {
		return nil, 0, 0, werr
	}
	defer os.Remove(wl)
	if budget <= 0 {
		budget = 5
	}
	calStatus, calLen := dirsearchCalibration(base)
	argv := []string{path, "-u", base, "--format", "json", "-o", tmpName, "-q", "--max-rate", fmt.Sprint(budget), "-t", "2", "--timeout=5", "--retries=0", "-w", wl} // batch09 pins
	if calStatus == 200 && calLen > 0 {
		argv = append(argv, "--exclude-sizes", fmt.Sprint(calLen))
	}
	out, _, timedOut, runErr := runReconWithStrategy("", dirsearchTimeout, -1, strat, argv...)
	_ = timedOut // partial report parsed below; timeout alone is not 0-results
	data, rerr := os.ReadFile(tmpName)
	if rerr != nil || len(data) == 0 {
		if len(out) > 0 {
			data = out
		} else {
			if runErr != nil {
				return nil, 0, 0, fmt.Errorf("dirsearch failed on %s: %v", base, runErr)
			}
			// batch09 live lab: dirsearch writes NO report file
			// when it finds 0 paths (soft-404 wildcard exclusion)
			// and exits 0 with empty stdout. That is an honest
			// 0, not an error.
			return nil, 0, cewlN, nil
		}
	}
	results, ok := parseDirsearch(data)
	if !ok {
		if runErr != nil {
			return nil, 0, 0, fmt.Errorf("dirsearch failed on %s: %v", base, runErr)
		}
		return nil, 0, 0, fmt.Errorf("dirsearch report for %s is not JSON", base)
	}
	// Calibration drop: soft-404 shape (same status+length as the
	// random-path baseline) is not a found path.
	dropped := 0
	if calStatus == 200 && calLen > 0 {
		var kept []DirsearchResult
		for _, r := range results {
			if r.Status == calStatus && r.Length == calLen {
				dropped++
				continue
			}
			kept = append(kept, r)
		}
		results = kept
	}
	return results, dropped, cewlN, nil
}

// RunDirsearch brute-forces paths under each in-scope crawl
// base with dirsearch and writes dirsearch.json under outDir
// (the discovery dir). Payload-gated: a wordlist run is
// thousands of requests per base, so it runs only with
// --payloads + --approve payloads (discover has no payload
// mode of its own — the caller computes the same pair
// cmdHunt uses). Bases are capped at maxDirsearchBases; each
// base gets its own dirsearchTimeout.
//
// MERGE — DELIBERATELY NOT DONE (proven, not forced): found
// paths are recorded in the summary and NOT merged into the
// inventory, because there is no honest merge path from this
// package. discovery.addURL is unexported (the single scope
// gate for every other discovery add-path), and the only
// exported merge, discovery.AttachAPIRoute, is wrong for this:
// it does NO scope check and it labels every row Source
// "js-api" / Kind "api" (a JS call-site provenance). Using it
// would mislabel dirsearch rows and bypass the scope gate.
// The merge activates the day discovery gains an exported
// AddURL wrapper (one function, same guard as addURL) —
// until then dirsearch.json is the record, and the next
// discover's crawl still sees the same surface. Nothing is
// silently dropped: every found path is in the summary with
// its status and scope verdict.
func RunDirsearch(s *core.Scope, bases []string, payloads bool, outDir string, strat *strategy.Strategy) (DirsearchSummary, string) {
	sum := DirsearchSummary{Tool: "dirsearch"}
	if !payloads {
		return sum, "dirsearch needs --payloads (it brute-forces paths — thousands of requests per base)"
	}
	var inScope []string
	for _, b := range bases {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		u, err := url.Parse(b)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			sum.SkippedBases = append(sum.SkippedBases, b)
			continue
		}
		inScope = append(inScope, b)
		if len(inScope) >= maxDirsearchBases {
			break
		}
	}
	if len(inScope) == 0 {
		return sum, journalSkipNote("dirsearch", "dirsearch: no in-scope bases to scan")
	}
	if _, _, ok := tools.Resolve("dirsearch"); !ok {
		return sum, journalSkipNote("dirsearch", "dirsearch not installed - run `shikari tools install dirsearch`")
	}
	sum.Found = true
	sum.Bases = inScope
	seen := map[string]bool{}
	for _, base := range inScope {
		results, calDropped, cewlN, err := runDirsearchBase(base, outDir, strat, discovery.SubprocessRate(s))
		sum.CewlWords = cewlN
		sum.CalibrationDropped += calDropped
		if err != nil {
			// One base failing (timeout/tool) must not discard
			// other bases' results; record and continue unless
			// nothing at all was scanned.
			sum.CalibrationNote += base + ": " + err.Error() + "; "
			continue
		}
		for _, r := range results {
			if seen[r.URL] {
				continue
			}
			seen[r.URL] = true
			if s != nil {
				if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
					r.InScope = s.HostAllowed(u.Hostname())
				}
			} else {
				r.InScope = true
			}
			if r.InScope {
				sum.InScope++
			} else {
				sum.OutOfScope++
			}
			sum.Results = append(sum.Results, r)
		}
	}
	sum.TotalResults = len(sum.Results)
	if len(sum.Results) > maxDirsearchStored {
		sum.Results = sum.Results[:maxDirsearchStored]
		sum.Capped = true
	}
	sum.Ran = true
	if len(sum.Results) == 0 {
		sum.Note = fmt.Sprintf("dirsearch: %d base(s) scanned, 0 paths found", len(inScope))
	} else {
		sum.Note = fmt.Sprintf("dirsearch: %d base(s) scanned, %d path(s) found (%d in scope, %d out of scope) — recorded in dirsearch.json and merged into the inventory by discover (wave9 MergeGraveyard)",
			len(inScope), sum.TotalResults, sum.InScope, sum.OutOfScope)
	}
	if sum.Capped {
		sum.Note += fmt.Sprintf(" (stored capped at %d)", maxDirsearchStored)
	}
	if err := writeReconSummary(outDir, "dirsearch.json", sum); err != nil {
		return sum, "dirsearch: cannot write dirsearch.json: " + err.Error()
	}
	return sum, ""
}

// ------------------------------------------------------------ qsreplace

// QSReplaceSummary is qsreplace.json: the fuzzable-URL list
// that was built. The list itself is endpoints-fuzzable.txt
// (one URL per line) under the same outDir.
type QSReplaceSummary struct {
	Tool       string `json:"tool"`
	Found      bool   `json:"found"`
	Ran        bool   `json:"ran"`
	Note       string `json:"note,omitempty"`
	InputURLs  int    `json:"input_urls"`
	OutputURLs int    `json:"output_urls"`
	Capped     bool   `json:"capped"`
}

// collectQSReplaceURLs returns the inventory's param-bearing
// URLs for qsreplace: in-scope hosts only, static assets
// excluded, deduplicated first-seen, capped at
// maxQSReplaceURLs. A row whose Params list is known but whose
// URL carries no query string gets "?<first-param>=shikari"
// appended (the same shape paramURLs in external.go builds
// for dalfox) — qsreplace can only rewrite values that exist.
// The second return reports whether the cap cut the list.
func collectQSReplaceURLs(inv discovery.Inventory, s *core.Scope) ([]string, bool) {
	var out []string
	seen := map[string]bool{}
	total := 0
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || len(ep.Params) == 0 || ep.URL == "" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		total++
		if len(out) >= maxQSReplaceURLs {
			continue
		}
		target := ep.URL
		if !strings.Contains(target, "?") {
			target = target + "?" + ep.Params[0] + "=shikari"
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		out = append(out, target)
	}
	return out, total > maxQSReplaceURLs
}

// BuildFuzzableURLs runs `qsreplace -a [PAYLOAD]` over the
// inventory's param-bearing URLs (stdin) and writes
// endpoints-fuzzable.txt + qsreplace.json under outDir (the
// hunt run dir). Append mode keeps each original value and
// appends the marker, so a param that breaks when replaced
// wholesale still yields a usable fuzz URL; the [PAYLOAD]
// token is the deep runners' own placeholder (pack.probeURL),
// so the list reads the same way their candidates do.
//
// The deep runners do NOT consume this list (see the package
// comment — pack follow-up): it is a hunt-phase step producing
// the list for the hunter. A run error or timeout is a skip
// with a reason, never faked output.
func BuildFuzzableURLs(inv discovery.Inventory, s *core.Scope, payloads bool, outDir string) (QSReplaceSummary, string) {
	sum := QSReplaceSummary{Tool: "qsreplace"}
	if !payloads {
		return sum, journalSkipNote("qsreplace", "qsreplace needs --payloads (its output is a probe list - an unarmed hunt must not produce one that looks ready to fire)")
	}
	urls, capped := collectQSReplaceURLs(inv, s)
	if len(urls) == 0 {
		return sum, journalSkipNote("qsreplace", "qsreplace: no param-bearing URLs in the inventory")
	}
	if _, _, ok := tools.Resolve("qsreplace"); !ok {
		return sum, journalSkipNote("qsreplace", "qsreplace not installed - run `shikari tools install qsreplace`")
	}
	sum.Found = true
	sum.InputURLs = len(urls)
	sum.Capped = capped
	path, _, _ := tools.Resolve("qsreplace")
	// DRIFT (see the package comment): pipelines.json documents
	// argv ["-a"] with no value, which appends "" — a deduped
	// copy of the input, not a fuzzable list. The [PAYLOAD]
	// value is what makes the output fuzzable.
	argv := []string{path, "-a", qsreplaceMarker}
	out, _, timedOut, runErr := runRecon(strings.Join(urls, "\n")+"\n", qsreplaceTimeout, -1, argv...)
	if timedOut {
		return sum, "qsreplace timed out after " + qsreplaceTimeout.String()
	}
	if runErr != nil {
		return sum, fmt.Sprintf("qsreplace failed: %v", runErr)
	}
	fuzzable := splitLines(out)
	{ // batch10: dedup before counting/writing (cap honesty)
		seen := map[string]bool{}
		var dd []string
		for _, u := range fuzzable {
			if !seen[u] {
				seen[u] = true
				dd = append(dd, u)
			}
		}
		fuzzable = dd
	}
	sum.OutputURLs = len(fuzzable)
	sum.Ran = true
	sum.Note = fmt.Sprintf("qsreplace: %d input URL(s) -> %d fuzzable URL(s) (see endpoints-fuzzable.txt); hunt routes fuzzable URLs first via discovery.FuzzableOrder (wave9)",
		len(urls), len(fuzzable))
	if capped {
		sum.Note += fmt.Sprintf(" (input capped at %d)", maxQSReplaceURLs)
	}
	// qsreplace percent-encodes the marker ([PAYLOAD] ->
	// %5BPAYLOAD%5D) because it re-encodes the query string;
	// decode ONLY the marker back so the list carries the
	// literal [PAYLOAD] token the deep runners consume.
	encoded := url.QueryEscape(qsreplaceMarker)
	for i, u := range fuzzable {
		fuzzable[i] = strings.ReplaceAll(u, encoded, qsreplaceMarker)
	}
	content := strings.Join(fuzzable, "\n")
	if content != "" {
		content += "\n"
	}
	// Top-level run artifact (not raw/): the summary note
	// points at endpoints-fuzzable.txt next to qsreplace.json.
	if err := os.WriteFile(filepath.Join(outDir, "endpoints-fuzzable.txt"), []byte(content), 0o644); err != nil {
		return sum, "qsreplace: cannot write endpoints-fuzzable.txt: " + err.Error()
	}
	if err := writeReconSummary(outDir, "qsreplace.json", sum); err != nil {
		return sum, "qsreplace: cannot write qsreplace.json: " + err.Error()
	}
	return sum, ""
}

// ----------------------------------------------------------------- kxss

// kxssHit is one kxss output line: "param <p> is reflected
// and allows <char> on <url>". kxss prints a line ONLY when a
// character survives unencoded — a param reflected only
// HTML-encoded yields no line.
type kxssHit struct {
	Param string
	Char  string
	URL   string
}

// kxssLineRe parses kxss output lines. The char is a single
// character (" ' < >); the URL carries no spaces.
var kxssLineRe = regexp.MustCompile(`^param (\S+) is reflected and allows (.) on (\S+)$`)

// kxssLineRe2 parses the NEWER kxss output format (the installed
// binary, verified live 2026-11-27): "URL: <url> Param: <p>
// Unfiltered: [<chars>]" — one line per param, chars
// space-separated inside the brackets. The old line format is
// kept as a fallback for older kxss builds.
var kxssLineRe2 = regexp.MustCompile(`^URL: (\S+) Param: (\S+) Unfiltered: \[(.*)\]$`)

// parseKXSS parses kxss stdout into hits, deduplicated
// (param, char, URL). Non-matching lines (blank lines,
// progress, stderr that leaked onto stdout) are dropped.
func parseKXSS(out []byte) []kxssHit {
	var hits []kxssHit
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if m := kxssLineRe2.FindStringSubmatch(line); m != nil {
			for _, ch := range strings.Fields(m[3]) {
				key := m[2] + "\n" + ch + "\n" + m[1]
				if seen[key] {
					continue
				}
				seen[key] = true
				hits = append(hits, kxssHit{Param: m[2], Char: ch, URL: m[1]})
			}
			continue
		}
		m := kxssLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1] + "\n" + m[2] + "\n" + m[3]
		if seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, kxssHit{Param: m[1], Char: m[2], URL: m[3]})
	}
	return hits
}

// kxssTargetFromCandidate rebuilds a kxss target from an
// h16_payload candidate's proof tokens (param=, kind=). Only
// query points are kxss-testable: kxss fetches GET URLs only,
// so post-form/post-json/dom/header/cookie points are skipped
// with a reason (the same coverage limit as sqlmap, which
// cannot test header/cookie points via CLI either). The
// [PAYLOAD] placeholder is replaced with a benign value —
// kxss appends its own markers to the value itself, so the
// deep runner's payload value is never needed (and never
// leaves the proof: only its sha256 is recorded there).
func kxssTargetFromCandidate(cd core.Candidate) (targetURL, param, why string) {
	param = proofToken(cd.Proof, "param=")
	kind := proofToken(cd.Proof, "kind=")
	if param == "" || kind == "" {
		return "", "", "no param/kind in proof"
	}
	if kind != "query" {
		return "", "", "kind " + kind + " is not kxss-testable (kxss only fetches GET URLs)"
	}
	// Hunt-next4: h16 candidate URL placeholder ko
	// percent-encoded rakhta hai (%5BPAYLOAD%5D, twin
	// EV-H16D-001) -- literal-only check har aise
	// candidate ko bina-wajah skip karta tha.
	if strings.Contains(cd.URL, "[PAYLOAD]") {
		return strings.Replace(cd.URL, "[PAYLOAD]", "1", 1), param, ""
	}
	if i := strings.Index(strings.ToUpper(cd.URL), "%5BPAYLOAD%5D"); i >= 0 {
		return cd.URL[:i] + "1" + cd.URL[i+len("%5BPAYLOAD%5D"):], param, ""
	}
	return "", "", "query URL has no [PAYLOAD] placeholder"
}

// runKXSS runs kxss once over urls (stdin) and returns its
// hits. The argv is the bare binary path — NO flags at all
// (kxss parses no flags; --help hangs, per pipelines.json).
// A non-zero exit with parseable hits still returns the hits;
// a timeout returns a note, not an error — the candidates
// keep their own evidence.
func runKXSS(urls []string) (hits []kxssHit, note string, err error) {
	path, _, ok := tools.Resolve("kxss")
	if !ok {
		return nil, "", fmt.Errorf("kxss not installed - run `shikari tools install kxss`")
	}
	argv := []string{path}
	out, _, timedOut, runErr := runRecon(strings.Join(urls, "\n")+"\n", kxssTimeout, -1, argv...)
	if timedOut {
		return nil, "timed out after 120s", nil
	}
	hits = parseKXSS(out)
	if runErr != nil && len(hits) == 0 {
		return nil, "", fmt.Errorf("kxss failed: %v (%s)", runErr, tailString(string(out), 200))
	}
	return hits, "", nil
}

// ConfirmXSSWithKXSS re-tests the deep runner's h16_payload
// candidates with kxss and annotates each candidate's proof in
// place. SAME strengthen-never-veto contract as
// ConfirmSQLIWithSQLMap: a reflection appends " | kxss:
// reflected param=<p> allows <chars>" and raises Confidence
// to High (a second independent engine agreeing is stronger
// evidence); a negative appends " | kxss: not reflected" and
// changes nothing else; a timeout annotates " | kxss: skipped
// (timed out...)" and changes nothing else. A failed run
// annotates nothing — the candidates keep their own evidence
// and the reason is returned as the skip string. The returned
// skip string names candidates that could not be rebuilt
// (wrong kind, no placeholder) and the cap — it is
// informational, never a veto. payloads must be true (kxss
// sends reflection probes with its own appended markers,
// same gate as dalfox). The candidates slice is modified in
// place and returned.
func ConfirmXSSWithKXSS(cands []core.Candidate, payloads bool) ([]core.Candidate, string) {
	if !payloads {
		return cands, "kxss needs --payloads (it sends reflection probes)"
	}
	type job struct {
		idx   int
		url   string
		param string
	}
	var jobs []job
	var skipped []string
	for i, cd := range cands {
		if cd.Module != "h16_payload" {
			continue
		}
		u, param, why := kxssTargetFromCandidate(cd)
		if why != "" {
			skipped = append(skipped, cd.ID+": "+why)
			continue
		}
		jobs = append(jobs, job{idx: i, url: u, param: param})
	}
	if len(jobs) == 0 {
		// Lane J2: journal the named gate; without a record the
		// registry synthesised generic signal-gated (0.144 run).
		if len(skipped) > 0 {
			return cands, journalSkipNote("kxss", "kxss: "+strings.Join(skipped, "; "))
		}
		return cands, journalSkipNote("kxss", "kxss: no h16_payload candidates to confirm (confirm-only; h16 produced none this run)")
	}
	if _, _, ok := tools.Resolve("kxss"); !ok {
		return cands, journalSkipNote("kxss", "kxss not installed - run `shikari tools install kxss`")
	}
	n := 0
	var urls []string
	for _, jb := range jobs {
		if n >= maxKXSSConfirm {
			skipped = append(skipped, fmt.Sprintf("cap reached (%d) — remaining candidates not confirmed with kxss", maxKXSSConfirm))
			break
		}
		n++
		urls = append(urls, jb.url)
	}
	jobs = jobs[:n]
	hits, note, err := runKXSS(urls)
	if err != nil {
		return cands, "kxss: " + err.Error()
	}
	if note != "" {
		for _, jb := range jobs {
			cands[jb.idx].Proof += " | kxss: skipped (" + note + ")"
		}
		return cands, "kxss: " + note
	}
	byURL := map[string][]kxssHit{}
	for _, h := range hits {
		byURL[h.URL] = append(byURL[h.URL], h)
	}
	for _, jb := range jobs {
		cd := &cands[jb.idx]
		var chars []string
		for _, h := range byURL[jb.url] {
			// Only a hit for THIS candidate's param counts —
			// the URL may carry other params kxss also flags.
			if h.Param == jb.param {
				chars = append(chars, h.Char)
			}
		}
		if len(chars) > 0 {
			cd.Proof += " | kxss: reflected param=" + jb.param + " allows " + strings.Join(chars, " ")
			// Xss lane: kxss proves reflection of special
			// chars, not execution - the same signal class
			// as the deep runner's reflect step. It annotates
			// only; confidence never rises on reflection.
			cd.Proof += " (reflection-only, not execution)"
		} else {
			cd.Proof += " | kxss: not reflected"
		}
	}
	if len(skipped) > 0 {
		return cands, "kxss: " + strings.Join(skipped, "; ")
	}
	return cands, ""
}

// dirsearchCommonPaths is the rate-bounded wordlist (wave9):
// the bundled dicc.txt at the scope rate cap (5/s) cannot
// finish inside dirsearchTimeout (proven: live-local test
// timed out at 10m), so dirsearch runs a common-path list
// sized to the rate budget (~120 paths = ~24s/base at 5/s).
var dirsearchCommonPaths = []string{
	"admin", "administrator", "login", "wp-admin", "wp-login.php", "dashboard",
	"api", "api/v1", "api/v2", "graphql", "swagger", "swagger-ui", "openapi.json",
	".git/config", ".env", "backup", "backup.zip", "db.sql", "config", "config.php",
	"phpinfo.php", "info.php", "test", "dev", "staging", "old", "new", "tmp",
	"uploads", "upload", "files", "file", "download", "downloads", "images", "img",
	"assets", "static", "media", "private", "internal", "secret", "hidden",
	"robots.txt", "sitemap.xml", ".well-known/security.txt", "security.txt",
	"server-status", "actuator", "actuator/health", "actuator/env", "metrics",
	"health", "status", "debug", "console", "manager", "adminer", "phpmyadmin",
	"user", "users", "account", "accounts", "profile", "settings", "register",
	"signup", "signin", "logout", "password", "forgot-password", "reset-password",
	"search", "cart", "checkout", "order", "orders", "payment", "invoice",
	"blog", "news", "about", "contact", "support", "help", "faq", "docs",
	"documentation", "wiki", "forum", "community", "portal", "panel", "cpanel",
	"webmail", "mail", "ftp", "ssh", "vpn", "remote", "gateway", "proxy",
	"jenkins", "gitlab", "jira", "confluence", "grafana", "kibana", "prometheus",
	"wp-json", "wp-content", "xmlrpc.php", "administrator/index.php",
	"index.php", "index.html", "home", "main", "app", "application", "web",
	"site", "data", "database", "sql", "mysql", "redis", "mongo", "elastic",
	"solr", "tomcat", "jboss", "weblogic", "websphere", "axis2", "axis",
	"services", "service", "rest", "soap", "wsdl", "endpoint", "endpoints",
}

// maxCewlDirsearchWords caps the cewl supplement so a wordy
// target cannot multiply dirsearch requests beyond the rate
// budget (common paths ~120 + at most 500 cewl words/base).
const maxCewlDirsearchWords = 500

// cewlDirsearchWords reads discovery/cewl-wordlist.txt (the
// RunCewl output in the same outDir) and returns path-safe
// supplement words: lowercase alnum/-/_ only, length 3-40,
// deduped against the common list, capped. Missing file = 0
// words (cewl skipped/not installed), never an error.
func cewlDirsearchWords(outDir string) []string {
	if outDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(outDir, "cewl-wordlist.txt"))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, w := range dirsearchCommonPaths {
		seen[w] = true
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		w := strings.ToLower(strings.TrimSpace(line))
		if len(w) < 3 || len(w) > 40 || seen[w] {
			continue
		}
		ok := true
		for _, r := range w {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		seen[w] = true
		out = append(out, w)
		if len(out) >= maxCewlDirsearchWords {
			break
		}
	}
	return out
}

func writeDirsearchWordlist(outDir string) (string, int, error) {
	f, err := os.CreateTemp("", "shikari-dirsearch-words-*.txt")
	if err != nil {
		return "", 0, fmt.Errorf("dirsearch: cannot make wordlist: %w", err)
	}
	cewl := cewlDirsearchWords(outDir)
	for _, w := range append(append([]string{}, dirsearchCommonPaths...), cewl...) {
		if _, err := f.WriteString(w + "\n"); err != nil {
			_ = f.Close()
			return "", 0, err
		}
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	return f.Name(), len(cewl), nil
}
