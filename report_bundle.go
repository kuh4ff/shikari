package main

// Wave5 report bundle: every hunt/report saves a professional,
// self-contained bundle under Downloads/SHIKARI/<target>-<runid>-
// <timestamp>/ with main-report.pdf, logs.pdf, how-it-worked.pdf,
// index.html, findings.json, findings.sarif, manifest.json and
// SHA256SUMS. One deterministic, redacted model feeds every
// renderer; counts are asserted across formats before the
// manifest is written. Bundle failure is an ERROR (wave8):
// hunt/report exit nonzero when the bundle cannot be written,
// so a missing bundle is never hidden behind rc0.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/tools"
)

type bundleOptions struct {
	RunDir     string
	OutRoot    string // explicit root; empty = Downloads resolution
	Target     string // override; empty = inventory/scope
	AIEnabled  bool
	AIModel    string
	Now        time.Time
	NoBook     bool // session book opt-out (--no-session-book)
	SingleFile bool // single-file book export (--book-single-file)
	// Lane B (19 Dec 2026): Phase is "hunt" (INTERIM bundle,
	// generated before validate/report -- labelled interim
	// everywhere, never the final record) or "report" (FINAL).
	// Empty = final (direct/report generation); a final bundle
	// that predates the validate/report done checkpoint is
	// refused as stale in generateReportBundle.
	Phase string
	// Snapshot is the ONE bundle model for a report command:
	// coverage line, session sections and the Downloads bundle
	// all render from it, so journal records written during
	// report generation (H30/H41 ran rows, checkpoints) can
	// never make two outputs disagree on registry counts
	// (0.162.8 fresh test: report-cmd ran 76/skipped 41 vs
	// bundle ran 78/skipped 39, journal grew between loads).
	Snapshot *bundleModel
}

type bundleFinding struct {
	ID          string `json:"id"`
	Module      string `json:"module"`
	Title       string `json:"title"`
	URL         string `json:"url"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Status      string `json:"status"` // confirmed | candidate | rejected
	OWASP       string `json:"owasp,omitempty"`
	CWE         string `json:"cwe,omitempty"`
	Proof       string `json:"proof,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// Scenario/signal context from core.Candidate (was dropped
	// by the bundle model, so HTML could not show signals).
	Param            string   `json:"param,omitempty"`
	Context          string   `json:"context,omitempty"`
	Signals          []string `json:"signals,omitempty"`
	Control          string   `json:"control,omitempty"`
	Rung             string   `json:"rung,omitempty"`
	StrategyTool     string   `json:"strategy_tool,omitempty"`
	StrategyVariants []string `json:"strategy_variants,omitempty"`
	// InfoDemoted marks the info-advisory bucket by ORIGIN:
	// an Info candidate validate verdicted rejected, moved
	// here from candidates by journal reconciliation and
	// deliberately absent from rejected.json. A rejected.json
	// row is hard even when its reason starts "info-advisory:"
	// (a non-Info candidate whose reconfirm gate demoted it
	// with that wording -- validate counts it hard, so the
	// report must too; 0.162.8 fresh test split 3+46 vs 1+48).
	InfoDemoted bool `json:"-"`
}

type hunterScore struct {
	Module     string `json:"module"`
	Status     string `json:"status"` // done | skipped | blocked | failed | no-signal
	Candidates int    `json:"candidates"`
	Confirmed  int    `json:"confirmed"`
	Rejected   int    `json:"rejected"`
	Evaluation string `json:"evaluation"`
	Reason     string `json:"reason,omitempty"`
	Fix        string `json:"fix,omitempty"`
}

type bundleModel struct {
	Target      string
	RunID       string
	GeneratedAt time.Time
	Version     string
	Endpoints   int
	Coverage    string
	Findings    []bundleFinding // confirmed, distinct, sorted
	Candidates  []bundleFinding // distinct, not confirmed
	Rejected    []bundleFinding
	NeedsReview []bundleFinding
	RawFindings int
	RawCands    int
	Scorecard   []hunterScore
	LogLines    []string // display excerpt for logs.pdf; full logs ship as journal artifacts
	LogTotal    int
	Journal     *journalData
	Registry    []registryRow
	// SurfaceChains: surface-coverage.json + chains.json folded
	// in (integration); nil fields inside name their own gap.
	SurfaceChains *surfaceChainsData
	AIEnabled     bool
	AIModel       string
	AINarrative   string // verified AI-assisted text, "" = template
	AINote        string
	Narrative     string // deterministic executive narrative
	DownloadsSrc  string
	// Lane B: freshness + pattern-level confirmed dedup.
	Phase     string
	Freshness bundleFreshness
	RunBase   string
	Patterns  []confirmedPattern
	GateAudit []string
	// Lane C: ONE count source -- journal verdicts +
	// distinct candidate IDs. Manifest/findings counts are
	// these, never the deduped partition lengths alone
	// (run-2: manifest 10/3 vs hunt 21 / validate 10).
	CandidatesTotal int
	RoutingLedger   map[string]int
	CoverageHoles   int
	// Lane H1 P3: payload approval as RECORDED in the run dir
	// (payload-stats.json mode/armed). False when absent/off --
	// approval is never inferred.
	PayloadArmed          bool
	PayloadApprovalSource string
	// AutoApprove is the recorded per-run --auto-approve
	// state from run-manifest.json (never inferred).
	AutoApprove       bool
	AutoApprovedGates []string
	AutoApprovedCount int
	// Resolution is the hunt-time binary-resolution snapshot
	// from install-consent.json (NEXT14); nil when the run
	// recorded none. Registry no-evidence classification reads
	// this, not the report-time env.
	Resolution *resolutionSnapshot
	// Scheduling is the recorded per-flow scheduling verdict
	// from multiflow-accounting.jsonl (NEXT16B); nil when the
	// run recorded none. Registry no-evidence classification
	// cites it instead of claiming the verdict unknown.
	Scheduling map[string]*schedulingVerdict
	// Report sections (23 Dec 2026): multiflow / manual / AI
	// hisaab folded from run-dir journals + seed census.
	Multiflow multiflowSummary
	Manual    manualSummary
	AISummary aiSummary
	OAST      oastSummary
	AuthIDOR  authIDORSummary // NEXT21: auth/IDOR section hisaab
	// Nextwave truth (24 Dec 2026): run-dir facts every
	// renderer must carry -- target health, keys, subdomain
	// routing, distinct endpoints. Registry is the one
	// source scorecard/holes/renderers read.
	RunDir string
	// NEXT19: candidate modules with no registry row
	// (module -> distinct candidate IDs), named in the
	// coverage line + counts instead of silently dropped
	// from registry candidate attribution.
	UnmappedCandidateModules map[string]int
	Health                   targetHealth
	Keys                     keysSummary
	Subdomains               subdomainSummary
	EndpointsRaw             int
	EndpointPaths            []string
	Cells                    cellBundleData    // NEXT124 (Ledgers.Cells ki copy, ek load source)
	Profiles                 profileBundleData // NEXT126 (Ledgers.Profiles ki copy)
	Ledgers                  ledgerBundleData  // NEXT139 7-ledger folded model, ek source
	// NEXT143: combined-impact + contract-starved section
	// hisaab (validate/chains.json se; absent = jaanch nahi
	// hui named, khaali-clean nahi).
	CombinedImpact  *combinedImpactReport
	StarvedNames    []string
	StarvedUnknown  string
	DistinctStarved int
	StarvedPresent  bool
}

// approvals is the recorded approval state for registry
// classification (run_journal.go classifyToolNoEvidence).
func (m *bundleModel) approvals() runApprovals {
	if m == nil {
		return runApprovals{}
	}
	return runApprovals{PayloadArmed: m.PayloadArmed, Source: m.PayloadApprovalSource, AutoApprove: m.AutoApprove, Resolution: m.Resolution, Scheduling: m.Scheduling}
}

// loadResolutionSnapshot reads the hunt-time resolution
// verdicts. NEXT122: full-catalog resolution-snapshot.json
// pehle (subset se alag, 152/152), install-consent record ke
// Installed/Failed uspar merge. Snapshot absent (purana run) =
// install-consent plan fallback, subset jitna hi cover karega
// aur baaki row report-time inference named rahengi.
// Installed-during-hunt overrides the missing lane; failed
// installs stay missing. No verdicts at all returns nil.
func loadResolutionSnapshot(runDir string) *resolutionSnapshot {
	if full := loadFullResolutionSnapshot(runDir); full != nil {
		for _, rel := range []string{"install-consent.json", filepath.Join("journal", "install-consent.json")} {
			var rec installConsentRecord
			if !readJSONFile(filepath.Join(runDir, rel), &rec) {
				continue
			}
			for name := range rec.Failed {
				full.Missing[strings.ToLower(name)] = true
				delete(full.Present, strings.ToLower(name))
			}
			for _, name := range rec.Installed {
				key := strings.ToLower(name)
				full.Present[key] = true
				delete(full.Missing, key)
				delete(full.PlatformBlocked, key)
			}
			break
		}
		return full
	}
	for _, rel := range []string{"install-consent.json", filepath.Join("journal", "install-consent.json")} {
		var rec installConsentRecord
		if !readJSONFile(filepath.Join(runDir, rel), &rec) {
			continue
		}
		snap := &resolutionSnapshot{
			Present:         map[string]bool{},
			Missing:         map[string]bool{},
			PlatformBlocked: map[string]string{},
			Source:          rel,
			Generated:       rec.Generated,
			GOOS:            rec.Plan.GOOS,
			CatalogTotal:    rec.Plan.CatalogTotal,
		}
		for _, name := range rec.Plan.PresentNames {
			snap.Present[strings.ToLower(name)] = true
		}
		for _, lane := range [][]tools.ConsentTool{rec.Plan.Native, rec.Plan.WSL, rec.Plan.Manual} {
			for _, row := range lane {
				snap.Missing[strings.ToLower(row.Name)] = true
			}
		}
		for _, row := range rec.Plan.Blocked {
			why := row.SkipReason
			if why == "" {
				why = "platform-blocked at hunt time"
			}
			snap.PlatformBlocked[strings.ToLower(row.Name)] = why
		}
		for name := range rec.Failed {
			snap.Missing[strings.ToLower(name)] = true
		}
		for _, name := range rec.Installed {
			key := strings.ToLower(name)
			snap.Present[key] = true
			delete(snap.Missing, key)
			delete(snap.PlatformBlocked, key)
		}
		if len(snap.Present)+len(snap.Missing)+len(snap.PlatformBlocked) == 0 {
			return nil
		}
		return snap
	}
	return nil
}

// rejectedSplit splits the rejected partition into hard
// rejections (rejected.json rows) and info-advisory demotions
// (Info candidates validate verdicted rejected, deliberately
// absent from rejected.json -- main.go info-advisory branch).
// Lane H1 P4: one partition, both buckets named,
// hard+info == total. Classification is by ORIGIN
// (InfoDemoted), never by reason wording: a non-Info row in
// rejected.json whose reconfirm reason starts
// "info-advisory:" is hard in validate's own count, and the
// report reclassifying it by prefix made the two disagree
// (0.162.8: validate 3 hard + 46 info, report 1 + 48).
func rejectedSplit(rows []bundleFinding) (hard, info int) {
	for _, r := range rows {
		if r.InfoDemoted {
			info++
		} else {
			hard++
		}
	}
	return hard, info
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "target"
	}
	if len(out) > 48 {
		out = strings.Trim(out[:48], "-")
	}
	return out
}

var oastURLRe = regexp.MustCompile(`https?://([A-Za-z0-9.-]*(?:oast|interactsh)[A-Za-z0-9.-]*)[^\s"'<>]*`)

// redactBundleText is applied to every string before any renderer
// sees it: core secret redaction plus OAST full-URL -> host only
// (the full collaborator URL stays on the laptop, never in a
// report that may be shared).
var secretAssignRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|authorization|cookie|session[_-]?token)(\s*[:=]\s*)[^\s"']+`)

// nonNilSlice keeps empty partitions as [] in JSON, never
// null (23 Dec bundle: findings/candidates/auto_approved_gates
// shipped null; consumers iterating them crash or read null
// as absent data instead of an honest zero).
func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func redactBundleText(s string) string {
	s = oastURLRe.ReplaceAllString(s, "$1")
	// Secret-shaped assignments (incl. probe values in URLs) are
	// masked here so the canary scan never sees them; core.Redact
	// alone does not cover every query-param shape.
	s = secretAssignRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := secretAssignRe.FindStringSubmatch(m)
		if len(parts) < 3 {
			return m
		}
		val := strings.TrimPrefix(m, parts[1]+parts[2])
		// A bare number after the label is a count, not a
		// secret ("param class secret: 2 distinct endpoints"
		// shipped as "secret: [REDACTED] distinct endpoints").
		if val != "" && strings.Trim(val, "0123456789") == "" {
			return m
		}
		return parts[1] + parts[2] + "[REDACTED]"
	})
	return core.Redact(s)
}

var secretScanRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|authorization|cookie|session[_-]?token)\s*[:=]\s*[^\s"'\]]{6,}`),
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]{12,}`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`),
}

// bundlePlaceholderRe matches SHIKARI's own redaction markers,
// including a marker split by PDF line wrapping. The scan strips
// them first: a placeholder is proof of redaction, never a secret
// (wave8 P0: cookie runs failed their own bundle scan).
var bundlePlaceholderRe = regexp.MustCompile(`(?i)\[[A-Z-]*\s*REDACT[A-Z-]*\s*\]`)

// scanBundleBytes is the canary gate: rendered artefacts must not
// carry secret-shaped values. [REDACTED] markers pass.
func scanBundleBytes(name string, data []byte) error {
	text := bundlePlaceholderRe.ReplaceAllString(string(data), "[REDACTED]")
	for _, re := range secretScanRes {
		for _, m := range re.FindAllString(text, -1) {
			lower := strings.ToLower(m)
			if strings.Contains(lower, "redact") {
				continue
			}
			// Prose like "api_key= assignments;" is not a secret:
			// a plain identifier value (letters, - and _ only, no
			// digits) passes -- e.g. a cookie NAME left before a
			// stripped placeholder (cookie:lab_session=) or a PDF
			// wrap that split name from placeholder. Real
			// canary/key shapes carry digits or symbols.
			if i := strings.IndexAny(m, "=:"); i >= 0 {
				val := strings.Trim(m[i+1:], " \t;.,)=:")
				if val != "" && strings.Trim(val, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_") == "" {
					continue
				}
				if strings.HasPrefix(val, "[") {
					continue
				}
			}
			// Never echo the matched value: the first chars of a
			// real secret must not land in logs either.
			return fmt.Errorf("redaction scan failed in %s: secret-shaped value present (value withheld)", name)
		}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// resolveDownloadsDir returns the per-OS Downloads folder and how
// it was resolved. Fallback chain: explicit env override ->
// OS Downloads -> home/Downloads -> runDir/reports-bundle.
func resolveDownloadsDir(runDir string) (string, string) {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DOWNLOADS_DIR")); v != "" {
		return v, "SHIKARI_DOWNLOADS_DIR env override"
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			return filepath.Join(up, "Downloads"), "Windows USERPROFILE\\Downloads"
		}
	case "linux":
		if home != "" {
			if data, err := os.ReadFile(filepath.Join(home, ".config", "user-dirs.dirs")); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					if strings.HasPrefix(line, "XDG_DOWNLOAD_DIR=") {
						v := strings.Trim(strings.TrimPrefix(line, "XDG_DOWNLOAD_DIR="), `"`)
						v = strings.ReplaceAll(v, "$HOME", home)
						if v != "" {
							return v, "Linux XDG_DOWNLOAD_DIR"
						}
					}
				}
			}
		}
	}
	if home != "" {
		return filepath.Join(home, "Downloads"), runtime.GOOS + " home/Downloads"
	}
	return filepath.Join(runDir, "reports-bundle"), "fallback run-dir/reports-bundle (no home dir)"
}

func readJSONFile(path string, v any) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

func sevRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func confRank(c string) int {
	switch strings.ToLower(c) {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

func toBundleFinding(c core.Candidate, status, reason string) bundleFinding {
	// Backend audit: the bundle fingerprint must be the SAME
	// identity dedupCandidates uses (module+CWE+normalised
	// URL without query payload values+param) plus the
	// normalised title. The old module|full-URL|title hash
	// split one bug across payload-value variants (confirmed
	// + candidate double-count) and collapsed distinct params
	// on one URL into one row.
	title := strings.Join(strings.Fields(strings.ToLower(
		strings.TrimSuffix(strings.TrimSpace(c.Title), "(candidate)"))), " ")
	fp := sha256.Sum256([]byte(candidateFingerprint(c) + "|" + title))
	return bundleFinding{
		ID: redactBundleText(c.ID), Module: redactBundleText(c.Module),
		Title: redactBundleText(c.Title), URL: redactBundleText(c.URL),
		Severity: redactBundleText(c.Severity), Confidence: redactBundleText(c.Confidence),
		Status: status, OWASP: redactBundleText(c.OWASP), CWE: redactBundleText(c.CWE),
		Proof:  redactBundleText(cleanProofForReport(c.Proof)),
		Reason: redactBundleText(reason), Fingerprint: hex.EncodeToString(fp[:8]),
		Param: redactBundleText(c.Param), Context: redactBundleText(c.Context),
		Signals: func() []string {
			out := make([]string, len(c.Signals))
			for i, sig := range c.Signals {
				out[i] = redactBundleText(sig)
			}
			return out
		}(),
		Control: redactBundleText(c.Control), Rung: redactBundleText(c.Rung),
		StrategyTool:     redactBundleText(c.StrategyTool),
		StrategyVariants: c.StrategyVariants,
	}
}

type ckptLine struct {
	Step   string `json:"step"`
	Item   string `json:"item"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	TS     string `json:"ts"`
}

func loadBundleModel(opts bundleOptions) (*bundleModel, error) {
	runDir := opts.RunDir
	if runDir == "" {
		runDir = "."
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	m := &bundleModel{GeneratedAt: now, Version: version, AIEnabled: opts.AIEnabled, AIModel: opts.AIModel, RunDir: runDir}
	m.Health = loadTargetHealth(runDir)
	m.Keys = loadKeysSummary(runDir)
	m.Subdomains = loadSubdomainSummary(runDir)
	// Target + endpoints from inventory (generic, tolerant).
	var inv struct {
		Target    string            `json:"target"`
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	if readJSONFile(filepath.Join(runDir, "inventory.json"), &inv) {
		m.Target = inv.Target
		m.EndpointsRaw = len(inv.Endpoints)
		// Distinct host+path is the headline (0.160: 4 rows =
		// 3 distinct paths, apex slash dup counted twice).
		m.Endpoints, m.EndpointPaths = distinctEndpointPaths(inv.Endpoints)
	}
	if opts.Target != "" {
		m.Target = opts.Target
	}
	if m.Target == "" {
		m.Target = "unknown-target"
	}
	m.Target = redactBundleText(m.Target)
	base := filepath.Base(filepath.Clean(runDir))
	if base == "." || base == string(filepath.Separator) || base == "" {
		base = "run"
	}
	m.RunID = slugify(base) + "-" + now.Format("20060102-150405")
	m.RunBase = base
	m.Phase, _ = normaliseBundlePhase(opts.Phase)
	m.Freshness = loadBundleFreshness(runDir, opts.Phase, now)
	// Lane H1 P3: thread the RECORDED payload approval into
	// the model. payload-stats.json is written by hunt with
	// mode=on / armed=true only when --payloads --approve
	// payloads armed the run. Absent or mode=off = no
	// approval; never infer from probe counts.
	{
		var ps struct {
			Mode  string `json:"mode"`
			Armed bool   `json:"armed"`
		}
		if readJSONFile(filepath.Join(runDir, "payload-stats.json"), &ps) &&
			(ps.Armed || ps.Mode == "on") {
			m.PayloadArmed = true
			m.PayloadApprovalSource = "payload-stats.json mode=on"
		}
	}
	// Auto-approve as RECORDED in run-manifest.json by the
	// run itself; absent/false = off, never inferred.
	{
		var mf struct {
			AutoApprove       bool     `json:"auto_approve"`
			AutoApprovedCount int      `json:"auto_approved_count"`
			AutoApprovedGates []string `json:"auto_approved_gates"`
		}
		if readJSONFile(filepath.Join(runDir, "run-manifest.json"), &mf) && mf.AutoApprove {
			m.AutoApprove = true
			m.AutoApprovedCount = mf.AutoApprovedCount
			m.AutoApprovedGates = mf.AutoApprovedGates
			if m.PayloadArmed && m.PayloadApprovalSource != "" {
				m.PayloadApprovalSource += " + auto-approve"
			}
		}
	}

	// NEXT14: hunt-time resolution snapshot. install-consent.json
	// is written by hunt before the first target request with the
	// exact present/missing/platform verdict per catalog tool
	// under the hunt env; the bundle ships it as journal/
	// install-consent.json, so a report regenerated from the run
	// dir OR the bundle dir classifies no-evidence rows from
	// hunt truth. Absent/plan-unavailable = nil = named
	// report-time fallback per row, never a silent env read.
	m.Resolution = loadResolutionSnapshot(runDir)
	// NEXT16B: recorded scheduling verdicts from
	// multiflow-accounting.jsonl (run dir or bundle journal/
	// dir). Absent = nil = NEXT15 honest-unknown per row.
	m.Scheduling = loadSchedulingVerdicts(runDir)

	var findings, cands []core.Candidate
	readJSONFile(filepath.Join(runDir, "findings.json"), &findings)
	readJSONFile(filepath.Join(runDir, "candidates.json"), &cands)
	// NEXT139 bundle regen: findings.json object roop se
	// partitions wapas banao, target/endpoints bhi wahi se.
	bundleFindings := loadBundleFindingsFilePtr(runDir)
	if bundleFindings != nil {
		if len(findings) == 0 {
			findings = candidatesFromBundleFindings(bundleFindings.Findings)
		}
		if len(cands) == 0 {
			cands = candidatesFromBundleFindings(bundleFindings.Candidates)
		}
		if m.Target == "unknown-target" && bundleFindings.Target != "" {
			m.Target = redactBundleText(bundleFindings.Target)
		}
		if m.Endpoints == 0 && bundleFindings.EndpointsDistinct > 0 {
			m.Endpoints = bundleFindings.EndpointsDistinct
			m.EndpointsRaw = bundleFindings.EndpointsRaw
			m.EndpointPaths = bundleFindings.EndpointPaths
		}
	}
	m.RawFindings, m.RawCands = len(findings), len(cands)
	findings, _ = dedupCandidates(findings)
	cands, _ = dedupCandidates(cands)
	confirmedKeys := map[string]bool{}
	for _, f := range findings {
		if core.IsLabelledCandidate(f) {
			continue // labelled rows are never confirmed findings
		}
		bf := toBundleFinding(f, "confirmed", "")
		m.Findings = append(m.Findings, bf)
		confirmedKeys[bf.Fingerprint] = true
	}
	for _, c := range cands {
		bf := toBundleFinding(c, "candidate", "")
		if confirmedKeys[bf.Fingerprint] {
			continue
		}
		m.Candidates = append(m.Candidates, bf)
	}
	// Rejected + needs-review rows. Validate writes ONLY
	// {id, reason} (main.go rejected struct) -- the old parser
	// expected module/title and silently dropped every row, so
	// reports showed rejected=0 while the validate log said 9.
	// Join by ID back to candidates.json to recover the full
	// row; a row whose candidate is gone is STILL kept (id +
	// reason), never dropped.
	candByID := map[string]core.Candidate{}
	for _, c := range append(append([]core.Candidate{}, cands...), findings...) {
		if c.ID != "" {
			candByID[c.ID] = c
		}
	}
	loadVerdictRows := func(file, status string) []bundleFinding {
		var raw []map[string]any
		if !readJSONFile(filepath.Join(runDir, file), &raw) {
			return nil
		}
		var out []bundleFinding
		seen := map[string]bool{}
		for _, r := range raw {
			get := func(k string) string {
				if v, ok := r[k].(string); ok {
					return v
				}
				return ""
			}
			c, joined := candByID[get("id")]
			if !joined {
				c = core.Candidate{ID: get("id"), Module: get("module"), Title: get("title"),
					URL: get("url"), Severity: get("severity"), Confidence: get("confidence"),
					OWASP: get("owasp"), CWE: get("cwe"), Proof: get("proof"),
					Param: get("param"), Context: get("context"), Control: get("control"),
					Rung: get("rung"), StrategyTool: get("strategy_tool")}
				if sigs, ok := r["signals"].([]any); ok {
					for _, sig := range sigs {
						if str, ok := sig.(string); ok {
							c.Signals = append(c.Signals, str)
						}
					}
				}
			}
			if c.Title == "" {
				c.Title = "(candidate row not in candidates.json; verdict kept from " + file + ")"
			}
			if c.Module == "" {
				c.Module = "unknown"
			}
			bf := toBundleFinding(c, status, get("reason"))
			key := bf.ID + "|" + bf.Fingerprint
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, bf)
		}
		return out
	}
	m.Rejected = loadVerdictRows("rejected.json", "rejected")
	m.NeedsReview = loadVerdictRows("needs-review.json", "needs-review")
	if bundleFindings != nil {
		if len(m.Rejected) == 0 {
			for _, f := range bundleFindings.Rejected {
				bf := toBundleFinding(candidateFromBundleFinding(f), "rejected", f.Reason)
				bf.InfoDemoted = strings.HasPrefix(f.Reason, "info-advisory")
				m.Rejected = append(m.Rejected, bf)
			}
		}
		if len(m.NeedsReview) == 0 {
			for _, f := range bundleFindings.NeedsReview {
				m.NeedsReview = append(m.NeedsReview,
					toBundleFinding(candidateFromBundleFinding(f), "needs-review", f.Reason))
			}
		}
	}
	// Partition: a row validate rejected (or parked needs-review)
	// is not also an unconfirmed candidate. The old bundle listed
	// 36 findings in both lists; distinct partitions must sum to
	// the candidate universe with no double-count.
	{
		verdictIDs := map[string]bool{}
		verdictFPs := map[string]bool{}
		for _, rows := range [][]bundleFinding{m.Rejected, m.NeedsReview} {
			for _, r := range rows {
				verdictIDs[r.ID] = true
				verdictFPs[r.Fingerprint] = true
			}
		}
		kept := m.Candidates[:0]
		for _, c := range m.Candidates {
			if verdictIDs[c.ID] || verdictFPs[c.Fingerprint] {
				continue
			}
			kept = append(kept, c)
		}
		m.Candidates = kept
	}
	sortFindings := func(rows []bundleFinding) {
		sort.SliceStable(rows, func(i, j int) bool {
			if sevRank(rows[i].Severity) != sevRank(rows[j].Severity) {
				return sevRank(rows[i].Severity) < sevRank(rows[j].Severity)
			}
			if confRank(rows[i].Confidence) != confRank(rows[j].Confidence) {
				return confRank(rows[i].Confidence) < confRank(rows[j].Confidence)
			}
			return rows[i].Fingerprint < rows[j].Fingerprint
		})
	}
	sortFindings(m.Findings)
	sortFindings(m.Candidates)
	sortFindings(m.Rejected)
	sortFindings(m.NeedsReview)

	// Coverage line. Counts are distinct fingerprints, stated
	// with their dedup; the old line labelled
	// len(candidates)+len(findings) as "candidates distinct",
	// double-counting confirmed rows (audit: "102 distinct
	// (66 rows)", real distinct 66).
	// Lane B: confirmed headline is pattern-level distinct with
	// copies stated (25 inj_hpp copies = 1 pattern), never a bare
	// row count. Needs-review stays its own count.
	m.Patterns = confirmedPatternsFromFindings(m.Findings)
	m.GateAudit = gateAuditFindings(m.Findings)
	// Lane H1 P4: the coverage line is built AFTER
	// reconcileVerdictPartitions below. It used to be built
	// here, before the journal verdicts moved info-advisory
	// rows out of candidates into rejected -- so one bundle
	// said coverage unconfirmed 32 / rejected 4 while the
	// counts section said unconfirmed 0 / rejected 36. One
	// partition, built once, after reconciliation.

	// Run journal first: scorecard, registry accounting and the
	// bundle artifacts are all generated from it (run_journal.go).
	m.Journal = loadRunJournal(runDir)

	// Display log excerpt for logs.pdf/timeline. The FULL logs
	// ship untruncated as journal/*.jsonl artifacts (manifest-
	// hashed); only the PDF rendering is excerpted, and it says
	// so with the true total. The old code truncated the only
	// copy at 2,000 lines, so the bundle could not prove its
	// own claims (audit: 14,591 earlier lines dropped).
	for _, name := range []string{"checkpoints.jsonl", "events.jsonl", "toolruns.jsonl"} {
		data, err := os.ReadFile(filepath.Join(runDir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			m.LogTotal++
			if len(m.LogLines) < 2000 {
				m.LogLines = append(m.LogLines, redactBundleText("["+name+"] "+line))
			}
		}
	}
	reconcileVerdictPartitions(m)
	// Coverage line from the RECONCILED partition (P4 above):
	// rejected total with the hard / info-advisory split named,
	// the same numbers bundleCounts and report.md print.
	{
		hard, info := rejectedSplit(m.Rejected)
		// Universe from the RECONCILED partitions (distinct
		// IDs, fingerprint when ID-less): the pre-reconcile
		// count included rows reconciliation removed.
		universe := map[string]bool{}
		for _, rows := range [][]bundleFinding{m.Findings, m.Candidates, m.Rejected, m.NeedsReview} {
			for _, r := range rows {
				key := r.ID
				if key == "" {
					key = r.Fingerprint
				}
				universe[key] = true
			}
		}
		m.Coverage = fmt.Sprintf("endpoints found: %d distinct host+path (%d inventory rows; paths %s) | candidate universe: %d distinct (%d candidate rows, %d finding rows) | confirmed: %s | unconfirmed candidates: %d distinct | rejected: %d (%d hard + %d info-advisory demoted) | needs-review: %d | dedup: module+CWE+normalised-URL(no query)+param+title fingerprint; patterns: module+CWE+normalised-title+host",
			m.Endpoints, m.EndpointsRaw, strings.Join(m.EndpointPaths, ","), len(universe), m.RawCands, m.RawFindings, confirmedPatternHeadline(m.Patterns), len(m.Candidates), len(m.Rejected), hard, info, len(m.NeedsReview))
	}
	// Next-wave A: stage-ledger truth rides the coverage line --
	// a stage with no records says not-tested here too, so the
	// bundle cover can never imply full-flow coverage.
	if records, _, _, err := core.ReadCoverageLedger(runDir); err == nil {
		var parts []string
		for _, s := range core.SummarizeCoverage(records) {
			parts = append(parts, s.Stage+"="+s.State)
		}
		m.Coverage += " | stages: " + strings.Join(parts, " ")
	} else {
		m.Coverage += " | stages: ledger-unreadable"
	}
	m.Scorecard = buildScorecard(m, m.Journal)
	m.Registry = buildRegistryAccounting(m, m.Journal)
	registryTruthPass(m)
	reconcileScorecardFromRegistry(m)
	m.SurfaceChains = loadSurfaceChains(runDir)
	{ // NEXT143 section hisaab load
		var ci combinedImpactReport
		if readJSONFile(filepath.Join(runDir, "combined-impact.json"), &ci) {
			m.CombinedImpact = &ci
		}
		var chainsDoc struct {
			DistinctStarved int `json:"distinct_starved_hunters"`
			Hosts           []struct {
				Host           string   `json:"host"`
				StarvedHunters []string `json:"starved_hunters"`
				StarvedUnknown string   `json:"starved_unknown"`
			} `json:"hosts"`
		}
		if readJSONFile(filepath.Join(runDir, "chains.json"), &chainsDoc) {
			m.StarvedPresent = true
			m.DistinctStarved = chainsDoc.DistinctStarved
			seen := map[string]bool{}
			for _, h := range chainsDoc.Hosts {
				if h.StarvedUnknown != "" && m.StarvedUnknown == "" {
					m.StarvedUnknown = h.StarvedUnknown
				}
				for _, n := range h.StarvedHunters {
					key := h.Host + "|" + n
					if !seen[key] {
						seen[key] = true
						m.StarvedNames = append(m.StarvedNames, key)
					}
				}
			}
			sort.Strings(m.StarvedNames)
		}
	}
	jc := m.Journal.counts()
	rc := registryCounts(m.Registry)
	m.Coverage += fmt.Sprintf(" | journal: %d records, %d distinct (kind+name), %d distinct tools (canonical bare tool names from tool records, path/.exe variants folded) | registry: %d rows accounted (%s)",
		jc["journal_records"], jc["journal_distinct"], jc["journal_distinct_tools"],
		rc["registry_rows"], registryStatusHeadline(m.Registry))
	if m.Journal != nil && m.Journal.Epoch != nil {
		m.Coverage += " | " + m.Journal.Epoch.Note
	} else {
		m.Coverage += " | journal epoch: no boundary record in run dir (pre-NEXT122 run) -- journal cumulative fold hai, per-hunt hisaab alag sabit nahi"
	}
	m.Coverage += unmappedCandidateNote(m)
	m.Coverage += " | " + m.Health.headline()
	if warn := m.Subdomains.warnLine(); warn != "" {
		m.Coverage += " | " + warn
	}
	m.Coverage += m.SurfaceChains.coverageSuffix()
	m.Coverage += coverageTruthSuffix(runDir) // Lane D
	m.Ledgers = loadLedgerBundle(runDir)      // NEXT139 7 ledger epoch-sliced ek baar
	m.Cells = m.Ledgers.Cells
	m.Profiles = m.Ledgers.Profiles
	loadReportSections(m, runDir)
	m.Narrative = deterministicNarrative(m)
	m.AINarrative, m.AINote = aiNarrative(runDir, m, opts)
	return m, nil
}

func fixForReason(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "session") || strings.Contains(r, "login") || strings.Contains(r, "account"):
		return "Capture two distinct test-account sessions (shikari setup --only sessions) and re-run; never use real-user accounts."
	case strings.Contains(r, "oast") || strings.Contains(r, "callback") || strings.Contains(r, "interactsh"):
		return "Run shikari setup (managed OAST auto-restarts at tool start) and confirm doctor --probe OAST PASS, then re-run."
	case strings.Contains(r, "key") || strings.Contains(r, "credential") || strings.Contains(r, "token"):
		return "Add the missing API key with shikari keys add (no-echo paste, live test) and re-run."
	case strings.Contains(r, "approve") || strings.Contains(r, "gate") || strings.Contains(r, "denied"):
		return "Re-run with the explicit --approve flag for that class if the program scope allows it; exploitation stays approve-gated."
	case strings.Contains(r, "scope") || strings.Contains(r, "out-of-scope") || strings.Contains(r, "oos"):
		return "Check config/scope.yaml against the program scope verbatim; do not expand scope to make a check pass."
	case strings.Contains(r, "timeout") || strings.Contains(r, "timed out"):
		return "Re-run that hunter alone at a lower rate; check target responsiveness first."
	case strings.Contains(r, "missing") || strings.Contains(r, "not installed") || strings.Contains(r, "no such"):
		return "Install the missing tool with shikari tools install, or accept the gap and note it in the report limitations."
	case strings.Contains(r, "rate") || strings.Contains(r, "429"):
		return "Lower the rate cap in scope.yaml and re-run sequentially; a 429 is a hard stop for that provider."
	default:
		return "Read the log line for this hunter in logs.pdf, fix the named cause, and re-run only that module."
	}
}

// reconcileVerdictPartitions makes the journal verdicts the
// single partition source: a candidate ID with a validate
// verdict lives in exactly one partition. Info-advisory rows
// (verdict rejected, absent from rejected.json by design)
// move from candidates to rejected; confirmed IDs leave
// candidates even when the "(candidate)" title suffix made
// their fingerprint differ. CandidatesTotal = distinct IDs
// across all partitions (hunt candidate count).
func reconcileVerdictPartitions(m *bundleModel) {
	verdict := map[string]string{}
	reason := map[string]string{}
	if m.Journal != nil {
		for _, r := range m.Journal.Records {
			if r.Kind == "verdict" && r.Name != "" {
				verdict[r.Name] = r.Status
				reason[r.Name] = r.Reason
			}
		}
	}
	// Partition precedence (backend audit): one candidate ID
	// lives in exactly ONE partition. Stale verdict files can
	// name a now-confirmed ID (or both rejected and
	// needs-review); the old code only pruned Candidates, so
	// the bundle count assertion killed generation outright
	// (report hi nahi bani) and counts double-counted.
	// Precedence: confirmed > rejected > needs-review >
	// candidate. Within a partition, first row per ID (or
	// fingerprint when ID-less) wins.
	dedupRows := func(rows []bundleFinding) []bundleFinding {
		seen := map[string]bool{}
		var out []bundleFinding
		for _, r := range rows {
			key := r.ID
			if key == "" {
				key = "fp:" + r.Fingerprint
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, r)
		}
		return out
	}
	m.Findings = dedupRows(m.Findings)
	confirmedIDs := map[string]bool{}
	for _, f := range m.Findings {
		if f.ID != "" {
			confirmedIDs[f.ID] = true
		}
	}
	{
		var kept []bundleFinding
		for _, r := range dedupRows(m.Rejected) {
			if r.ID != "" && confirmedIDs[r.ID] {
				continue
			}
			kept = append(kept, r)
		}
		m.Rejected = kept
	}
	rejectedIDs := map[string]bool{}
	for _, r := range m.Rejected {
		if r.ID != "" {
			rejectedIDs[r.ID] = true
		}
	}
	{
		var kept []bundleFinding
		for _, r := range dedupRows(m.NeedsReview) {
			if r.ID != "" && (confirmedIDs[r.ID] || rejectedIDs[r.ID]) {
				continue
			}
			kept = append(kept, r)
		}
		m.NeedsReview = kept
	}
	needsIDs := map[string]bool{}
	for _, r := range m.NeedsReview {
		if r.ID != "" {
			needsIDs[r.ID] = true
		}
	}
	var kept []bundleFinding
	for _, c := range m.Candidates {
		switch {
		case confirmedIDs[c.ID] || verdict[c.ID] == "confirmed":
			// already a finding; never also a candidate
		case verdict[c.ID] == "rejected" && !rejectedIDs[c.ID]:
			c.Status = "rejected"
			if c.Reason == "" {
				c.Reason = reason[c.ID]
			}
			// Origin marking for rejectedSplit: only an Info
			// candidate moved here by journal verdict is the
			// info-advisory demoted bucket (validate's count).
			// A non-Info row absent from rejected.json stays
			// hard -- wording never reclassifies.
			c.InfoDemoted = c.Severity == "Info"
			m.Rejected = append(m.Rejected, c)
			rejectedIDs[c.ID] = true
		case verdict[c.ID] == "needs-review" && !needsIDs[c.ID]:
			c.Status = "needs-review"
			if c.Reason == "" {
				c.Reason = reason[c.ID]
			}
			m.NeedsReview = append(m.NeedsReview, c)
			needsIDs[c.ID] = true
		case rejectedIDs[c.ID] || needsIDs[c.ID]:
			// verdict partition already holds it
		default:
			kept = append(kept, c)
		}
	}
	m.Candidates = dedupRows(kept)
	// Distinct candidate total = the disjoint partitions
	// summed. Raw candidates.json rows include collapsed
	// duplicates (dalfox x11 = 1 distinct); using the raw
	// count invented unvalidated rows that never existed.
	// Gate-stop remainder rows sit in Candidates (the
	// unvalidated partition), so they are counted here.
	m.CandidatesTotal = len(m.Findings) + len(m.Candidates) +
		len(m.Rejected) + len(m.NeedsReview)
}

// bundleCounts is the ONE counts map for findings.json +
// manifest.json: candidates = distinct candidate IDs total,
// partitions named separately, source stated.
func bundleCounts(m *bundleModel) map[string]int {
	hard, info := rejectedSplit(m.Rejected)
	unmapped := 0
	for _, n := range m.UnmappedCandidateModules {
		unmapped += n
	}
	return map[string]int{
		// NEXT19: distinct candidates whose module maps to
		// no registry row; registry row candidate sums +
		// this = candidate universe (named, never dropped).
		"registry_unmapped_candidates": unmapped,
		"candidates":                   m.CandidatesTotal,
		"confirmed":                    len(m.Findings),
		"rejected":                     len(m.Rejected),
		"rejected_hard":                hard,
		"info_advisory_demoted":        info,
		"needs_review":                 len(m.NeedsReview),
		"unconfirmed_candidates":       len(m.Candidates),
		// Unvalidated = the candidate partition itself
		// (rows with no validate verdict yet); it is a
		// subset label of candidates, never an extra
		// partition to add on top.
		"unvalidated":        len(m.Candidates),
		"confirmed_patterns": len(m.Patterns),
		"confirmed_copies":   patternCopies(m.Patterns),
		"coverage_holes":     m.CoverageHoles,
	}
}

// buildScorecard is generated from the run journal plus the
// finding rows. A tool/hunter that ran clean with zero findings
// is a done row (silent success is still a report row); skipped/
// blocked/failed/timeout rows carry the exact journal reason.
// Verdict and phase records never become modules (the old parser
// turned 66 EV- candidate IDs into scorecard modules).
func buildScorecard(m *bundleModel, j *journalData) []hunterScore {
	byModule := map[string]*hunterScore{}
	get := func(mod string) *hunterScore {
		if mod == "" {
			mod = "unknown"
		}
		// Lane C: one identity per hunter/tool -- BC20 and
		// bc_http-parameter-pollution are the same row, path
		// gf.exe and tools_gf are the same row. Without this
		// BC20/BC38/BC41 read 0/0/0 "ran clean" while their
		// confirmed findings sat on the bc_<slug> row.
		mod = canonicalModuleIdentity(mod)
		if s, ok := byModule[mod]; ok {
			return s
		}
		s := &hunterScore{Module: mod, Status: "no-signal"}
		byModule[mod] = s
		return s
	}
	for _, f := range m.Findings {
		s := get(f.Module)
		s.Confirmed++
		s.Candidates++
	}
	for _, c := range m.Candidates {
		get(c.Module).Candidates++
	}
	for _, r := range m.Rejected {
		get(r.Module).Rejected++
	}
	// Journal rows: latest status per module wins, except a
	// completed run is never downgraded by a later skip note for
	// a different invocation of the same module.
	rank := map[string]int{"done": 6, "failed": 5, "timeout": 5, "degraded-empty": 4, "degraded:partial": 4, "blocked": 3, "blocked:approve": 3, "blocked:config": 3, "blocked:session": 3, "starved:no-surface": 3, "skipped": 2, "not-covered:other-command": 2, "not-applicable": 1}
	if j != nil {
		for _, r := range j.Records {
			if r.Kind != "tool" && r.Kind != "hunter" && r.Kind != "checkpoint" {
				continue
			}
			mod := r.Module
			if mod == "" {
				mod = r.Name
			}
			if candidateIDRe.MatchString(mod) || nonModuleJournalItem(mod) {
				continue
			}
			st := r.Status
			if r.Kind == "hunter" {
				// NEXT17: hunter journal status is the event
				// verdict (done/skipped), not the row state --
				// a done-but-starved primary (BC03/BC39/PSW14
				// no login surface) read done/ran-clean here,
				// and the registry fold then took this
				// scorecard row as ran-rank evidence and
				// re-starved the row over its degraded:partial
				// alternate. Derive the state from the reason,
				// same as the registry fold.
				st = normalizeHunterRowState(st, r.Reason)
				if st == "ran" {
					st = "done"
				}
			}
			s := get(mod)
			if rank[st] >= rank[s.Status] {
				s.Status = st
				if r.Reason != "" {
					s.Reason = r.Reason
				}
			}
		}
	}
	var out []hunterScore
	for _, s := range byModule {
		switch {
		case s.Confirmed > 0:
			s.Evaluation = fmt.Sprintf("Productive: %d confirmed finding(s) from %d distinct candidate(s); evidence held up under validation.", s.Confirmed, s.Candidates)
			if s.Status == "no-signal" {
				s.Status = "done"
			}
		case s.Candidates > 0:
			s.Evaluation = fmt.Sprintf("Candidates only: %d distinct candidate(s), none confirmed yet. Candidates are not findings; run shikari validate before filing anything.", s.Candidates)
			if s.Status == "no-signal" {
				s.Status = "done"
			}
		case s.Rejected > 0:
			s.Evaluation = fmt.Sprintf("Ran and rejected: %d candidate(s) did not survive validation. That is the filter working, not a miss.", s.Rejected)
			if s.Status == "no-signal" {
				s.Status = "done"
			}
		case s.Status == "degraded:partial":
			// NEXT17: alternate arm only -- never ran-clean.
			s.Evaluation = "Degraded partial: alternate arm consumed real input, primary flow not tested (see reason) -- not proof of a clean scan, coverage gap until the named action unblocks the primary."
			s.Fix = fixForReason(s.Reason)
		case s.Status == "degraded-empty":
			s.Evaluation = "Ran but delivered no answer on its declared channel (DEGRADED-EMPTY): not proof of a clean scan. Check the raw output / summary file in journal/artifacts before claiming coverage."
			s.Fix = "Re-run this tool alone and read its raw output; empty output usually means the target surface or input list was empty, or the tool failed silently."
		case s.Status == "done":
			s.Evaluation = "Ran clean: journal record present, no candidates on the tested surface. Clean means nothing found here, not proof of absence everywhere."
		case s.Status == "skipped" || s.Status == "blocked" || s.Status == "failed" || s.Status == "timeout" || s.Status == "not-applicable" || s.Status == "starved:no-surface" || s.Status == "not-covered:other-command" || strings.HasPrefix(s.Status, "blocked:"):
			s.Evaluation = "Did not complete: " + s.Status + ". Coverage gap until the fix below is applied and it re-runs."
			s.Fix = fixForReason(s.Reason)
		default:
			s.Evaluation = "No journal record for this module in this run (not scheduled, or its runner did not record). Treat as not covered."
			s.Fix = "Re-run with this module included, or record why it is out of scope for this target."
		}
		if strings.TrimSpace(s.Reason) == "" {
			s.Reason = rowReasonFor(s.Status, s.Reason)
		}
		if s.Reason != "" && s.Fix == "" && s.Status != "done" {
			s.Fix = fixForReason(s.Reason)
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Module < out[k].Module })
	return out
}

func sevCounts(rows []bundleFinding) map[string]int {
	out := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
	for _, r := range rows {
		sev := r.Severity
		if sev == "Informational" {
			sev = "Info"
		}
		if _, ok := out[sev]; ok {
			out[sev]++
		} else {
			out["Info"]++
		}
	}
	return out
}

func deterministicNarrative(m *bundleModel) string {
	sev := sevCounts(m.Findings)
	var b strings.Builder
	fmt.Fprintf(&b, "On %s SHIKARI tested %s (%d inventoried endpoint(s)) inside the authorised scope only. ",
		m.GeneratedAt.Format("2 Jan 2006 15:04 MST"), m.Target, m.Endpoints)
	if len(m.Findings) == 0 {
		b.WriteString("No candidate survived validation as a confirmed finding in this run, so this report claims no vulnerability. ")
	} else {
		fmt.Fprintf(&b, "Validation confirmed %s: Critical %d, High %d, Medium %d, Low %d, Info %d (dedup: module+CWE+normalised-URL(no query)+param+title fingerprint; patterns: module+CWE+normalised-title+host; %d raw finding row(s)). ",
			confirmedPatternHeadline(m.Patterns), sev["Critical"], sev["High"], sev["Medium"], sev["Low"], sev["Info"], m.RawFindings)
		top := m.Findings[0]
		fmt.Fprintf(&b, "The most severe is %s (%s, %s) at %s. ", top.Title, top.Severity, top.Module, top.URL)
	}
	if len(m.Candidates) > 0 {
		fmt.Fprintf(&b, "%d distinct candidate(s) remain unconfirmed and are listed separately; candidates are not findings and must not be filed without validation. ", len(m.Candidates))
	}
	if len(m.Rejected) > 0 {
		fmt.Fprintf(&b, "%d candidate(s) were rejected during validation, which is recorded so the filter itself can be audited. ", len(m.Rejected))
	}
	if len(m.NeedsReview) > 0 {
		fmt.Fprintf(&b, "%d candidate(s) need review (not confirmed, not rejected; counted separately from confirmed patterns). ", len(m.NeedsReview))
	}
	if !m.Freshness.Final {
		b.WriteString("This is an INTERIM bundle generated at hunt end, before validate/report; it is not the final record. ")
	}
	skipped := 0
	for _, s := range m.Scorecard {
		// fix20261221: exec said 35, asal non-done 46 (degraded-
		// empty + timeout were excluded here but listed in
		// how-it-worked). One definition everywhere.
		if s.Status != "done" && s.Status != "ran" {
			skipped++
		}
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "%d scorecard row(s) did not complete (scorecard is keyed by runner module, not hunter ID -- registry hunter counts are in the reconciliation); how-it-worked.pdf and the index Hunters tab name each one with the reason and the exact fix, so the coverage gap is explicit rather than hidden. ", skipped)
	} else {
		b.WriteString("Every scorecard row that reported a signal completed; the per-module scorecard is in how-it-worked.pdf and the index Hunters tab. ")
	}
	b.WriteString("Severity is set by deterministic rules from validated evidence, never by AI. Re-run shikari validate to re-confirm before filing, and file only through the program channel with a human-written report.")
	return b.String()
}

var numberRe = regexp.MustCompile(`\d+`)

// aiNarrative returns a verified AI-assisted block or "" with the
// reason. AI text comes only from an existing ai-draft.md /
// correlation.txt in the run dir (advisory artefacts), is redacted,
// and must pass the verification gate: every number it cites must
// exist in the deterministic model and it must not introduce URLs
// that are not in the findings. Fail closed to the template.
func aiNarrative(runDir string, m *bundleModel, opts bundleOptions) (string, string) {
	if !opts.AIEnabled {
		return "", "AI OFF: deterministic template narrative used; the report is complete without AI."
	}
	var draft string
	for _, name := range []string{"ai-draft.md", "correlation.txt"} {
		if data, err := os.ReadFile(filepath.Join(runDir, name)); err == nil && len(strings.TrimSpace(string(data))) > 0 {
			draft = string(data)
			break
		}
	}
	if draft == "" {
		return "", "AI ON but no ai-draft.md/correlation.txt in the run dir: deterministic template narrative used."
	}
	draft = redactBundleText(strings.TrimSpace(draft))
	if len(draft) > 4000 {
		draft = draft[:4000] + "\n[truncated]"
	}
	allowed := map[string]bool{}
	for _, n := range []int{len(m.Findings), len(m.Candidates), len(m.Rejected), len(m.NeedsReview), len(m.Patterns), patternCopies(m.Patterns), m.Endpoints, m.RawFindings, m.RawCands} {
		allowed[strconv.Itoa(n)] = true
	}
	for _, v := range sevCounts(m.Findings) {
		allowed[strconv.Itoa(v)] = true
	}
	for _, f := range append(append([]bundleFinding{}, m.Findings...), m.Candidates...) {
		for _, n := range numberRe.FindAllString(f.ID+" "+f.CWE+" "+f.Module, -1) {
			allowed[n] = true
		}
	}
	for _, n := range numberRe.FindAllString(draft, -1) {
		if !allowed[n] {
			return "", fmt.Sprintf("AI-assisted draft discarded by the verification gate: it cites number %s which is not in the deterministic model. Template narrative used.", n)
		}
	}
	knownURLs := map[string]bool{}
	for _, f := range append(append([]bundleFinding{}, m.Findings...), m.Candidates...) {
		knownURLs[f.URL] = true
	}
	for _, u := range regexp.MustCompile(`https?://[^\s"'<>]+`).FindAllString(draft, -1) {
		if !knownURLs[u] {
			return "", "AI-assisted draft discarded by the verification gate: it introduces a URL not present in the findings. Template narrative used."
		}
	}
	model := opts.AIModel
	if model == "" {
		model = "configured model"
	}
	return draft, fmt.Sprintf("AI-assisted summary (%s) - verify against the findings below. Counts, severities and locations come from the deterministic model; AI never sets severity or confirms a finding.", model)
}

// generateReportBundle writes the bundle and returns its dir.
func generateReportBundle(opts bundleOptions) (string, error) {
	// One snapshot: when the report command already loaded
	// the model for its coverage line + session sections,
	// the bundle renders from that same model -- never a
	// second load after journal records landed mid-report.
	m := opts.Snapshot
	if m == nil {
		var err error
		m, err = loadBundleModel(opts)
		if err != nil {
			return "", err
		}
	}
	// Lane B: stale final is impossible -- assert, not a warning.
	if err := assertBundleFreshness(m.Freshness, m.GeneratedAt); err != nil {
		return "", err
	}
	root := opts.OutRoot
	if root == "" {
		dl, src := resolveDownloadsDir(opts.RunDir)
		m.DownloadsSrc = src
		root = filepath.Join(dl, "SHIKARI")
	} else {
		m.DownloadsSrc = "explicit --bundle-out/--out root"
	}
	// Band-verify fix (NEXT139 C-A11/D6) fail-closed: regen
	// ka out root source bundle ke andar ho to naya bundle
	// source ko mutate karega aur uska manifest files-2
	// tootega -- named error, aadha bundle nahi.
	if isReportBundleDir(opts.RunDir) && pathInsideDir(opts.RunDir, root) {
		return "", fmt.Errorf("report bundle: out root %s source bundle %s ke andar hai -- regen source bundle ko mutate nahi karega; --bundle-out source ke bahar do", root, opts.RunDir)
	}
	stamp := m.GeneratedAt.Format("20060102-150405")
	dirName := fmt.Sprintf("%s-%s-%s", slugify(m.Target), m.RunID, stamp)
	if !m.Freshness.Final {
		// INTERIM label in the directory name itself: a hunt-end
		// snapshot can never be mistaken for the final bundle.
		dirName += "-interim"
	}
	dir := filepath.Join(root, dirName)
	for i := 2; ; i++ {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			break
		}
		dir = filepath.Join(root, fmt.Sprintf("%s-%d", dirName, i))
	}
	// Random temp dir: the old deterministic dir+".tmp" with
	// MkdirAll + defer RemoveAll meant a pre-planted junction
	// at that path received bundle writes and then a recursive
	// delete of whatever it pointed at. MkdirTemp creates a
	// fresh owner-only dir or fails.
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(root, dirName+".tmp-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	renderer := stdlibPDFRenderer{}
	files := map[string][]byte{}
	mainPDF, err := renderer.Render(mainReportDoc(m))
	if err != nil {
		return "", err
	}
	files["main-report.pdf"] = mainPDF
	logsPDF, err := renderer.Render(logsDoc(m))
	if err != nil {
		return "", err
	}
	files["logs.pdf"] = logsPDF
	howPDF, err := renderer.Render(howItWorkedDoc(m))
	if err != nil {
		return "", err
	}
	files["how-it-worked.pdf"] = howPDF
	htmlBytes, err := renderBundleHTML(m)
	if err != nil {
		return "", err
	}
	files["index.html"] = htmlBytes
	// Lane G: report.md -- markdown everywhere, full data.
	// Same model as HTML/PDF; manifest/SHA256/canary scan cover
	// it like every bundle file; assertBundleCounts pins it.
	files["report.md"] = []byte(professionalReportMD(m))
	// Session book: full-verbose chapters/shards/raw/evidence
	// inside the same bundle; index.html becomes the book shell
	// (confirmed cards preserved for count assertion). Book
	// failure fails the bundle -- never a silent half-book.
	var bookSt bookStats
	if !opts.NoBook {
		bookFiles, shell, st, berr := buildSessionBookFiles(m, opts.RunDir)
		if berr != nil {
			return "", fmt.Errorf("session book: %w", berr)
		}
		bookSt = st
		for name, data := range bookFiles {
			files[name] = data
		}
		files["index.html"] = shell
		if opts.SingleFile {
			sf, skipped, serr := buildSingleFileBook(m, files, shell, bookSt)
			if serr != nil {
				return "", fmt.Errorf("session book single-file export: %w", serr)
			}
			bookSt.SingleFileSkipped = skipped
			if sf != nil {
				files["session-book-single.html"] = sf
				bookSt.SingleFileBytes = len(sf)
			}
		}
	}
	// Run journal artifacts: full logs + raw tool output +
	// unified journal + 374-row registry accounting. These are
	// bundle files like any other: canary-scanned below and
	// covered by manifest/SHA256SUMS.
	if m.Journal != nil {
		for name, data := range m.Journal.ArtifactFiles {
			files[name] = data
		}
		files["journal/run-journal.jsonl"] = journalJSONL(m.Journal.Records)
		epochBlock := map[string]any{"recorded": false, "note": "no hunt-epochs.jsonl boundary in run dir (pre-NEXT122 run): journal cumulative fold, per-hunt hisaab alag sabit nahi"}
		if m.Journal.Epoch != nil {
			epochBlock = map[string]any{
				"recorded": true, "epoch_id": m.Journal.Epoch.Epoch.EpochID,
				"cycle_start":         m.Journal.Epoch.CycleStart,
				"started_at":          m.Journal.Epoch.Epoch.StartedAt,
				"previous_hunt_lines": m.Journal.Epoch.Previous,
				"note":                m.Journal.Epoch.Note,
			}
		}
		regJSON, rerr := json.MarshalIndent(map[string]any{
			"schema_version": 1, "rows": m.Registry,
			"counts": registryCounts(m.Registry),
			"epoch":  epochBlock,
			"note":   "every registry row accounted: ran/degraded-empty/skipped/blocked/failed/timeout/starved:no-surface/blocked:approve/not-applicable/no-record with reason; headline categories sum to registry_rows; zero silent absence; ran row runs>=1 (candidate-attributed runs=1 named in reason)",
		}, "", "  ")
		if rerr != nil {
			return "", rerr
		}
		files["journal/registry-accounting.json"] = append(regJSON, '\n')
	}
	if m.SurfaceChains == nil {
		m.SurfaceChains = &surfaceChainsData{}
	}
	for name, data := range m.SurfaceChains.bundleFiles() {
		files[name] = data
	}
	journalCounts := map[string]int{}
	registryCountMap := map[string]int{}
	surfaceChainsCounts := m.SurfaceChains.counts()
	if m.Journal != nil {
		journalCounts = m.Journal.counts()
		registryCountMap = registryCounts(m.Registry)
	}
	// Lane C bundle ledger: routing decisions (594 flows)
	// and coverage holes ship in EVERY bundle, asserted
	// below. Missing source files become named not-recorded
	// records, never silent absence.
	ledgerFiles, ledgerCounts, holes := bundleLedgerFiles(m, opts.RunDir)
	for name, data := range ledgerFiles {
		files[name] = data
	}
	m.RoutingLedger = ledgerCounts
	m.CoverageHoles = holes
	findingsJSON, err := json.MarshalIndent(map[string]any{
		"schema_version": 1, "tool": "SHIKARI", "version": m.Version,
		"target": m.Target, "run_id": m.RunID,
		"generated_at": m.GeneratedAt.Format(time.RFC3339),
		"coverage":     m.Coverage, "ai_enabled": m.AIEnabled, "ai_model": m.AIModel,
		"ai_note": m.AINote, "narrative": m.Narrative,
		"auto_approve": m.AutoApprove, "auto_approved_count": m.AutoApprovedCount,
		"auto_approved_gates": nonNilSlice(m.AutoApprovedGates),
		"ai_decisions":        m.AISummary.Decisions, "ai_cards": m.AISummary.Cards,
		"multiflow_rows": m.Multiflow.Rows, "multiflow_distinct_jobs": m.Multiflow.DistinctJobs,
		"multiflow_distinct_flows": m.Multiflow.DistinctFlows, "multiflow_distinct_tools": m.Multiflow.DistinctTools,
		"multiflow_states": m.Multiflow.States,
		"manual_flows":     m.Manual.Flows, "manual_tools": m.Manual.Tools,
		"manual_runnable": m.Manual.Runnable, "manual_task_card": m.Manual.TaskCard,
		"manual_done": m.Manual.Done, "manual_skipped": m.Manual.Skipped, "manual_pending": m.Manual.Pending,
		"payable_claimed": 0,
		"target_health":   m.Health.headline(), "target_unreachable": m.Health.unreachable(),
		"endpoints_distinct": m.Endpoints, "endpoints_raw_rows": m.EndpointsRaw, "endpoint_paths": nonNilSlice(m.EndpointPaths),
		"keys_lines": nonNilSlice(m.Keys.Lines), "keys_affected": nonNilSlice(m.Keys.Affected),
		"luna_ai_reason": lunaReasonLine(m), "subdomain_warn": m.Subdomains.warnLine(),
		"counts":             bundleCounts(m),
		"counts_source":      "journal validate_verdict records + distinct candidate IDs (one source; partitions disjoint by ID)",
		"routing_counts":     m.RoutingLedger,
		"confirmed_headline": confirmedPatternHeadline(m.Patterns),
		"patterns":           nonNilSlice(m.Patterns), "gate_audit": nonNilSlice(m.GateAudit),
		"freshness": m.Freshness, "run_base": m.RunBase,
		"journal_counts": journalCounts, "registry_counts": registryCountMap,
		"surface_chains_counts": surfaceChainsCounts,
		"surface_coverage":      m.SurfaceChains.Surface,
		"chains":                m.SurfaceChains.Chains,
		"chains_ready_hops":     nonNilSlice(m.SurfaceChains.Ready),
		"chains_blocked_hops":   nonNilSlice(m.SurfaceChains.Blocked),
		"findings":              nonNilSlice(m.Findings), "candidates": nonNilSlice(m.Candidates), "rejected": nonNilSlice(m.Rejected),
		"needs_review": nonNilSlice(m.NeedsReview),
		"scorecard":    nonNilSlice(m.Scorecard), "registry": nonNilSlice(m.Registry),
	}, "", "  ")
	if err != nil {
		return "", err
	}
	files["findings.json"] = append(findingsJSON, '\n')
	sarifBytes, err := json.MarshalIndent(bundleSARIF(m), "", "  ")
	if err != nil {
		return "", err
	}
	files["findings.sarif"] = append(sarifBytes, '\n')
	files["README.txt"] = []byte(bundleReadme(m))

	// Cross-format count assertion + redaction canary scan.
	if err := assertBundleCounts(m, files); err != nil {
		return "", err
	}
	for name, data := range files {
		if err := secretScanSurface(name, string(data)); err != nil {
			return "", err
		}
	}
	// Manifest + SHA256SUMS (hashes over every other file).
	// NEXT139 A11: entries files map se, manifest/SHA256SUMS
	// baad me judte hain isliye entries = kul file - 2;
	// assertManifestShape disk write se pehle band karega.
	entries, sums := manifestEntries139(files)
	manifest, err := json.MarshalIndent(map[string]any{
		"schema_version": 1, "tool": "SHIKARI", "version": m.Version,
		"target": m.Target, "run_id": m.RunID,
		"generated_at":         m.GeneratedAt.Format(time.RFC3339),
		"downloads_resolution": m.DownloadsSrc,
		"counts":               func() map[string]int { c := bundleCounts(m); c["endpoints"] = m.Endpoints; return c }(),
		"counts_source":        "journal validate_verdict records + distinct candidate IDs (one source; partitions disjoint by ID)",
		"routing_counts":       m.RoutingLedger,
		"confirmed_headline":   confirmedPatternHeadline(m.Patterns),
		"patterns":             nonNilSlice(m.Patterns), "gate_audit": nonNilSlice(m.GateAudit),
		"freshness": m.Freshness, "run_base": m.RunBase,
		"journal_counts":        journalCounts,
		"registry_counts":       registryCountMap,
		"surface_chains_counts": surfaceChainsCounts,
		"journal_notes":         journalNotes(m),
		"dedup":                 "module+CWE+normalised-URL(no query)+param+title fingerprint (distinct counts; raw rows in findings.json coverage); journal dedup: tool_done event matching a toolruns.jsonl record is the same invocation, counted once",
		"ai_enabled":            m.AIEnabled, "ai_model": m.AIModel, "ai_note": m.AINote,
		"auto_approve": m.AutoApprove, "auto_approved_count": m.AutoApprovedCount,
		"auto_approved_gates": nonNilSlice(m.AutoApprovedGates),
		"ai_decisions":        m.AISummary.Decisions, "ai_cards": m.AISummary.Cards,
		"multiflow_rows": m.Multiflow.Rows, "multiflow_distinct_jobs": m.Multiflow.DistinctJobs,
		"multiflow_distinct_flows": m.Multiflow.DistinctFlows, "multiflow_distinct_tools": m.Multiflow.DistinctTools,
		"multiflow_states": m.Multiflow.States,
		"manual_flows":     m.Manual.Flows, "manual_tools": m.Manual.Tools,
		"manual_runnable": m.Manual.Runnable, "manual_task_card": m.Manual.TaskCard,
		"manual_done": m.Manual.Done, "manual_skipped": m.Manual.Skipped, "manual_pending": m.Manual.Pending,
		"payable_claimed": 0,
		"target_health":   m.Health.headline(), "target_unreachable": m.Health.unreachable(),
		"endpoints_distinct": m.Endpoints, "endpoints_raw_rows": m.EndpointsRaw,
		"keys_lines": nonNilSlice(m.Keys.Lines), "luna_ai_reason": lunaReasonLine(m),
		"redaction":    "redact-before-render; canary scan passed; OAST full URLs reduced to host",
		"pdf_renderer": "stdlib PDF writer behind Renderer interface (maroto v2 deferred: offline dependency/licence audit)",
		"book_version": bookVersion,
		"book":         bookSt,
		// NEXT139 ledger counts + snapshot + stale/legacy.
		"ledger_counts":            ledgerManifestCounts(m),
		"resolution_snapshot":      resolutionSnapshotManifest(m),
		"chains_stale":             chainsStale(m),
		"ledger_legacy_cumulative": ledgerLegacyNames(m),
		"files":                    entries,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	files["manifest.json"] = append(manifest, '\n')
	files["SHA256SUMS"] = []byte(sums)
	// A11 manifest shape: aadha bundle disk par nahi.
	if err := assertManifestShape(entries, files, sums); err != nil {
		return "", err
	}

	for name, data := range files {
		// Bundle file names derive partly from run-dir data
		// (exchange IDs, tool names): refuse any name that
		// escapes the bundle tmp dir (../, absolute, drive).
		clean := filepath.Clean(filepath.FromSlash(name))
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("bundle: unsafe file name %q refused", name)
		}
		dest := filepath.Join(tmp, clean)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	if m.Freshness.Final {
		// Lane B: no orphan stale bundle -- same-run interim
		// bundles are removed once the final lands, and the
		// LATEST pointer names the final dir. Best-effort: the
		// final bundle itself already landed.
		for _, removed := range cleanupInterimBundles(root, m.RunBase, dir) {
			fmt.Printf("report bundle: removed superseded interim bundle %s\n", removed)
		}
		if err := writeLatestBundlePointer(root, m.Target, dir); err != nil {
			fmt.Printf("report bundle: LATEST pointer write failed: %s\n", core.Redact(err.Error()))
		}
	}
	return dir, nil
}

func journalNotes(m *bundleModel) []string {
	if m.Journal == nil {
		return []string{"no run journal in run dir"}
	}
	notes := append([]string{}, m.Journal.ArtifactNotes...)
	if m.Journal.Epoch != nil {
		notes = append(notes, m.Journal.Epoch.Note)
	} else {
		notes = append(notes, "journal epoch: no boundary record (pre-NEXT122 run) -- cumulative fold, per-hunt hisaab named-unavailable")
	}
	notes = append(notes, "report generated from run journal: journal/run-journal.jsonl is the record set; full logs in journal/*.jsonl, raw tool output in journal/artifacts/")
	return notes
}

// bundleLedgerFiles builds journal/routing-ledger.jsonl,
// coverage-holes.json (+ journal copy) and copies
// missing-tools/deferred-discover when present. Holes are
// registry rows that did not run (skipped/blocked/failed/
// timeout/degraded-empty), distinct, one user action each.
func bundleLedgerFiles(m *bundleModel, runDir string) (map[string][]byte, map[string]int, int) {
	files := map[string][]byte{}
	counts := map[string]int{"ledger_lines": 0, "distinct_flow_ids": 0, "selected": 0, "selected_distinct_flows": 0, "reselect_rows": 0, "not_recorded": 0}
	var ledger []byte
	for _, cand := range []string{"flow-decisions.jsonl", filepath.Join("discovery", "flow-decisions.jsonl")} {
		if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
			// NEXT122: routing ledger current cycle sliced.
			if cand == "flow-decisions.jsonl" {
				data = epochSliceLines(data, resolveEpochWindow(runDir).epochSkipLines(runDir, cand))
			}
			ledger = []byte(redactArtifactText("journal/routing-ledger.jsonl", data))
			break
		}
	}
	if ledger == nil {
		ledger = []byte("{\"status\":\"not-recorded\",\"reason\":\"flow-decisions.jsonl missing in run dir (routing off or pre-ledger run); flow decision proof unavailable for this run\",\"flows_decided\":0}\n")
		counts["not_recorded"] = 1
	}
	flowIDs := map[string]bool{}
	selectedIDs := map[string]bool{}
	for _, line := range strings.Split(string(ledger), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		counts["ledger_lines"]++
		var rec struct {
			FlowID         string `json:"flow_id"`
			Selected       bool   `json:"selected"`
			DecisionReason string `json:"decision_reason"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.FlowID != "" {
			flowIDs[rec.FlowID] = true
			if rec.Selected {
				counts["selected"]++
				selectedIDs[rec.FlowID] = true
			}
			// Lane H1 P7: reselect rows are a second decision
			// for the same flow (post-modules re-selection),
			// not duplicates: 598 lines / 594 distinct flows
			// = 4 reselect phase-rows. Name them in counts so
			// lines vs distinct never reads as a mismatch.
			if strings.HasPrefix(rec.DecisionReason, "reselect:") {
				counts["reselect_rows"]++
			}
		}
	}
	counts["distinct_flow_ids"] = len(flowIDs)
	counts["selected_distinct_flows"] = len(selectedIDs)
	files["journal/routing-ledger.jsonl"] = ledger

	type hole struct {
		Item       string `json:"item"`
		Kind       string `json:"kind"`
		Class      string `json:"class"`
		State      string `json:"state"`
		NamedState string `json:"named_state"`
		Reason     string `json:"reason"`
		UserAction string `json:"user_action"`
	}
	var holes []hole
	for _, r := range m.Registry {
		if isCoverageHoleStatus(r.Status) {
			namedState, userAction := rowStateAction(r)
			holes = append(holes, hole{r.ID, r.Kind, rowClassLabel(r), r.Status, namedState, redactBundleText(r.Reason), userAction})
		}
	}
	if holes == nil {
		holes = []hole{}
	}
	holeJSON, _ := json.MarshalIndent(holes, "", "  ")
	files["coverage-holes.json"] = append(holeJSON, '\n')
	files["journal/coverage-holes.json"] = append(holeJSON, '\n')
	// NEXT122: resolution snapshot + epoch boundaries bundle me,
	// taaki regeneration wahi hunt-time verdict + per-hunt
	// window padhe. Absent = named not-recorded.
	for _, name := range []string{resolutionSnapshotFile, huntEpochsFile} {
		copied := false
		for _, cand := range []string{name, filepath.Join("journal", name)} {
			if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
				files["journal/"+name] = []byte(redactArtifactText("journal/"+name, data))
				copied = true
				break
			}
		}
		if !copied {
			files["journal/"+name] = []byte("{\"status\":\"not-recorded\",\"reason\":\"" + name + " missing in run dir (pre-NEXT122 run); hunt-time snapshot/epoch proof unavailable, registry rows keep named fallback\"}\n")
		}
	}
	for _, name := range []string{"missing-tools.json", "deferred-discover.json", "install-consent.json"} {
		for _, cand := range []string{name, filepath.Join("discovery", name)} {
			if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
				files["journal/"+name] = []byte(redactArtifactText("journal/"+name, data))
				break
			}
		}
	}
	// Lane B: multiflow-jobs.jsonl bhi bundle me -- pehle job
	// records run dir me reh jate the, bundle reader ko pata hi
	// nahi chalta tha kaun sa flow job-driven chala/block hua.
	// Absent = named not-recorded, kabhi silent absence nahi.
	{
		copied := false
		for _, cand := range []string{"multiflow-jobs.jsonl", filepath.Join("discovery", "multiflow-jobs.jsonl")} {
			if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
				files["journal/multiflow-jobs.jsonl"] = []byte(redactArtifactText("journal/multiflow-jobs.jsonl", data))
				copied = true
				break
			}
		}
		if !copied {
			files["journal/multiflow-jobs.jsonl"] = []byte("{\"status\":\"not-recorded\",\"reason\":\"multiflow-jobs.jsonl missing in run dir (multiflow off, no signal triggered a job, or pre-Lane-B run); job proof unavailable for this run -- seeded flows ka decision journal/routing-ledger.jsonl me hai\"}\n")
		}
	}
	// NEXT16B: multiflow-accounting.jsonl bhi bundle me --
	// registry rows ab is ledger ke recorded scheduling
	// verdict cite karti hain, to bundle reader/regeneration
	// ke paas wahi saboot hona chahiye (pehle ledger run dir
	// me reh jata tha, bundle me sirf multiflow-jobs tha).
	// Absent = named not-recorded, kabhi silent absence nahi.
	{
		copied := false
		for _, cand := range []string{"multiflow-accounting.jsonl", filepath.Join("journal", "multiflow-accounting.jsonl"), filepath.Join("discovery", "multiflow-accounting.jsonl")} {
			if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
				// NEXT122: multiflow ledger current cycle sliced.
				if cand == "multiflow-accounting.jsonl" {
					data = epochSliceLines(data, resolveEpochWindow(runDir).epochSkipLines(runDir, cand))
				}
				files["journal/multiflow-accounting.jsonl"] = []byte(redactArtifactText("journal/multiflow-accounting.jsonl", data))
				copied = true
				break
			}
		}
		if !copied {
			files["journal/multiflow-accounting.jsonl"] = []byte("{\"status\":\"not-recorded\",\"reason\":\"multiflow-accounting.jsonl missing in run dir (multiflow off or pre-lane4 run); recorded scheduling verdict unavailable for this run, signal/not-scheduled rows keep the honest-unknown reason\"}\n")
		}
	}
	// Lane J1: altflow.json + budget-tail.json ship in every
	// bundle (manifest-covered via files map). Absent source
	// = named not-recorded record, never silent absence
	// (0.144: altflow 43/43 in session root, bundle-absent).
	for _, name := range []string{"altflow.json", "budget-tail.json"} {
		copied := false
		for _, cand := range []string{name, filepath.Join("discovery", name)} {
			if data, err := os.ReadFile(filepath.Join(runDir, cand)); err == nil && len(data) > 0 {
				files["journal/"+name] = []byte(redactArtifactText("journal/"+name, data))
				copied = true
				break
			}
		}
		if !copied {
			files["journal/"+name] = []byte("{\"status\":\"not-recorded\",\"reason\":\"" + name + " missing in run dir (phase did not run or pre-laneJ1 run); proof unavailable for this run\"}\n")
		}
	}
	// Lane A manual panel: operator manual-task journal ships
	// in every bundle (redacted), counts are distinct flows by
	// latest status. Absent = named not-recorded, never silent.
	counts["manual_task_rows"] = 0
	counts["manual_task_distinct_flows"] = 0
	counts["manual_task_done"] = 0
	counts["manual_task_skipped"] = 0
	if data, err := os.ReadFile(filepath.Join(runDir, "manual-tasks.jsonl")); err == nil && len(data) > 0 {
		files["journal/manual-tasks.jsonl"] = []byte(redactArtifactText("journal/manual-tasks.jsonl", data))
		latest := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			counts["manual_task_rows"]++
			var rec struct {
				FlowID string `json:"flow_id"`
				Status string `json:"status"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.FlowID != "" {
				latest[rec.FlowID] = rec.Status
			}
		}
		counts["manual_task_distinct_flows"] = len(latest)
		for _, st := range latest {
			switch st {
			case "done":
				counts["manual_task_done"]++
			case "skipped":
				counts["manual_task_skipped"]++
			}
		}
	} else {
		files["journal/manual-tasks.jsonl"] = []byte("{\"status\":\"not-recorded\",\"reason\":\"manual-tasks.jsonl missing in run dir (manual panel not used this run); manual task proof unavailable\"}\n")
	}
	// NEXT139: 7 report-main ledger + attestation ship.
	// Epoch-sliced, redacted, absent named not-recorded;
	// manifest hash files map se apne aap lagega.
	for name, data := range shipLedgerBundleFiles(m) {
		files[name] = data
	}
	return files, counts, len(holes)
}

// assertRegistryAccounting is the NEXT122 registry gate:
// headline categories sum to the row count, duplicate id 0,
// har row par reason/named_state/next_action non-empty, koi
// row ran+runs=0 nahi, aur full-catalog snapshot maujud ho to
// report-time inference row 0. Bundle inme se kuch bhi tode to
// generation fail -- kagaz par 274 judna kaafi nahi.
func assertRegistryAccounting(rows []registryRow, snap *resolutionSnapshot) error {
	if len(rows) == 0 {
		return fmt.Errorf("bundle registry assertion: registry rows 0")
	}
	seen := map[string]bool{}
	byStatus := map[string]int{}
	tools, hunters := 0, 0
	var inferenceRows []string
	for _, r := range rows {
		key := r.Kind + "|" + strings.ToLower(r.ID)
		if seen[key] {
			return fmt.Errorf("bundle registry assertion: duplicate registry row %s (%s)", r.ID, r.Kind)
		}
		seen[key] = true
		byStatus[r.Status]++
		switch r.Kind {
		case "tool":
			tools++
		case "hunter":
			hunters++
		default:
			return fmt.Errorf("bundle registry assertion: row %s kind %q unknown", r.ID, r.Kind)
		}
		if strings.TrimSpace(r.Reason) == "" || strings.TrimSpace(r.NamedState) == "" || strings.TrimSpace(r.NextAction) == "" {
			return fmt.Errorf("bundle registry assertion: row %s khali reason/named_state/next_action (status %s)", r.ID, r.Status)
		}
		if r.Status == "ran" && r.Runs == 0 {
			return fmt.Errorf("bundle registry assertion: row %s status=ran runs=0 (candidate-attribution bina runs)", r.ID)
		}
		if strings.Contains(r.Reason, "no hunt-time resolution snapshot") {
			inferenceRows = append(inferenceRows, r.ID)
		}
	}
	if snap != nil && tools > 0 && snap.CatalogTotal >= tools && len(inferenceRows) > 0 {
		return fmt.Errorf("bundle registry assertion: %d row report-time PATH inference se bani (%s) jabki full hunt-time snapshot (catalog %d) maujud hai",
			len(inferenceRows), strings.Join(inferenceRows, ","), snap.CatalogTotal)
	}
	sum := 0
	for _, n := range byStatus {
		sum += n
	}
	if sum != len(rows) || tools+hunters != len(rows) {
		return fmt.Errorf("bundle registry assertion: status sum %d / tools+hunters %d != rows %d", sum, tools+hunters, len(rows))
	}
	return nil
}

func assertBundleCounts(m *bundleModel, files map[string][]byte) error {
	// NEXT122 registry gate pehle: sum/reason/ran-runs/snapshot.
	if err := assertRegistryAccounting(m.Registry, m.Resolution); err != nil {
		return err
	}
	// NEXT124 cell gate: distinct-cell sum judna chahiye,
	// khaali wajah 0, chain verified (absent ledger = named
	// gap in section, purana bundle fail nahi).
	if err := assertCellBundle(m); err != nil {
		return err
	}
	// NEXT126 profile gate: distinct sum judna, khaali
	// provenance 0, chain verified (absent = named gap).
	if err := assertProfileBundle(m); err != nil {
		return err
	}
	// NEXT139 ledger gate A1-A10+A12: ladder/budget
	// fail-closed, section gin-ti = bundle journal gin-ti.
	if err := assertLedgerBundle(m, files); err != nil {
		return err
	}
	// JSON count
	var fj struct {
		Counts struct {
			Confirmed         int `json:"confirmed"`
			ConfirmedPatterns int `json:"confirmed_patterns"`
			ConfirmedCopies   int `json:"confirmed_copies"`
		} `json:"counts"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(files["findings.json"], &fj); err != nil {
		return fmt.Errorf("bundle count assertion: findings.json unparseable: %w", err)
	}
	if fj.Counts.Confirmed != len(m.Findings) || len(fj.Findings) != len(m.Findings) {
		return fmt.Errorf("bundle count assertion: JSON confirmed %d/%d != model %d", fj.Counts.Confirmed, len(fj.Findings), len(m.Findings))
	}
	// Lane B: candidate != confirmed, asserted. Pattern copies
	// must sum to the confirmed rows, JSON pattern counts must
	// match the model, and no fingerprint may sit in both the
	// confirmed and candidate partitions.
	if patternCopies(m.Patterns) != len(m.Findings) {
		return fmt.Errorf("bundle count assertion: pattern copies %d != confirmed rows %d", patternCopies(m.Patterns), len(m.Findings))
	}
	if fj.Counts.ConfirmedPatterns != len(m.Patterns) || fj.Counts.ConfirmedCopies != len(m.Findings) {
		return fmt.Errorf("bundle count assertion: JSON confirmed_patterns/copies %d/%d != model %d/%d",
			fj.Counts.ConfirmedPatterns, fj.Counts.ConfirmedCopies, len(m.Patterns), len(m.Findings))
	}
	{
		confirmedFP := map[string]bool{}
		for _, f := range m.Findings {
			confirmedFP[f.Fingerprint] = true
		}
		for _, c := range m.Candidates {
			if confirmedFP[c.Fingerprint] {
				return fmt.Errorf("bundle count assertion: fingerprint %s in both confirmed and candidate partitions (candidate != confirmed)", c.Fingerprint)
			}
		}
	}
	var sarif struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(files["findings.sarif"], &sarif); err != nil || len(sarif.Runs) == 0 {
		return fmt.Errorf("bundle count assertion: SARIF unparseable")
	}
	if len(sarif.Runs[0].Results) != len(m.Findings) {
		return fmt.Errorf("bundle count assertion: SARIF results %d != model %d", len(sarif.Runs[0].Results), len(m.Findings))
	}
	htmlCount := strings.Count(string(files["index.html"]), `data-status="confirmed"`)
	if htmlCount != len(m.Findings) {
		return fmt.Errorf("bundle count assertion: HTML confirmed cards %d != model %d", htmlCount, len(m.Findings))
	}
	// Lane G: report.md present, one registry-row line per
	// registry row, auth banner present iff the coverage line
	// carries the hole. A bundle whose markdown disagrees with
	// its model fails generation, same as the journal asserts.
	md, ok := files["report.md"]
	if !ok || len(md) == 0 {
		return fmt.Errorf("bundle count assertion: report.md missing")
	}
	if n := strings.Count(string(md), "- registry-row "); n != len(m.Registry) {
		return fmt.Errorf("bundle count assertion: report.md registry rows %d != model %d", n, len(m.Registry))
	}
	// Lane C: routing ledger + coverage holes present in
	// every bundle; partitions disjoint by candidate ID;
	// counts sum to the distinct candidate total.
	for _, name := range []string{"journal/routing-ledger.jsonl", "journal/multiflow-jobs.jsonl", "coverage-holes.json", "journal/coverage-holes.json", "journal/altflow.json", "journal/budget-tail.json"} {
		if len(files[name]) == 0 {
			return fmt.Errorf("bundle count assertion: %s missing", name)
		}
	}
	{
		var holes []json.RawMessage
		if err := json.Unmarshal(files["coverage-holes.json"], &holes); err != nil {
			return fmt.Errorf("bundle count assertion: coverage-holes.json unparseable: %w", err)
		}
		// Lane J1: altflow + budget-tail copies must parse.
		for _, name := range []string{"journal/altflow.json", "journal/budget-tail.json"} {
			var v any
			if json.Unmarshal(files[name], &v) != nil {
				return fmt.Errorf("bundle count assertion: %s unparseable", name)
			}
		}
		if len(holes) != m.CoverageHoles {
			return fmt.Errorf("bundle count assertion: coverage holes %d != model %d", len(holes), m.CoverageHoles)
		}
		seen := map[string]string{}
		for part, rows := range map[string][]bundleFinding{"confirmed": m.Findings, "candidates": m.Candidates, "rejected": m.Rejected, "needs-review": m.NeedsReview} {
			for _, r := range rows {
				if r.ID == "" {
					continue
				}
				if prev, dup := seen[r.ID]; dup {
					return fmt.Errorf("bundle count assertion: candidate %s in both %s and %s partitions", r.ID, prev, part)
				}
				seen[r.ID] = part
			}
		}
		if m.CandidatesTotal > 0 && len(seen) > m.CandidatesTotal {
			return fmt.Errorf("bundle count assertion: partition IDs %d > candidates total %d", len(seen), m.CandidatesTotal)
		}
		// Every journal JSONL artifact line must parse.
		for name, data := range files {
			if !strings.HasSuffix(name, ".jsonl") {
				continue
			}
			for i, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var v any
				if json.Unmarshal([]byte(line), &v) != nil {
					return fmt.Errorf("bundle count assertion: %s line %d is not valid JSON (redaction must be JSON-safe)", name, i+1)
				}
			}
		}
	}
	// Tool-output parity: report.md har registry row par
	// excerpt + direct raw/chapter link; book files exist.
	if _, hasBook := files["chapters/coverage.html"]; hasBook {
		if n := strings.Count(string(md), "output excerpt:"); n < len(m.Registry) {
			return fmt.Errorf("bundle count assertion: report.md output excerpt rows %d < registry %d", n, len(m.Registry))
		}
		for _, r := range m.Registry {
			slug := slugify(canonicalToolName(r.ID))
			for _, name := range []string{"raw/" + slug + "/stdout.txt", "raw/" + slug + "/status.txt"} {
				if len(files[name]) == 0 {
					return fmt.Errorf("bundle count assertion: %s missing for registry row %s", name, r.ID)
				}
			}
			chapter := "chapters/tool-" + slug + ".html"
			if r.Kind == "hunter" {
				chapter = "chapters/hunter-" + slug + ".html"
			}
			if len(files[chapter]) == 0 {
				return fmt.Errorf("bundle count assertion: %s missing for registry row %s", chapter, r.ID)
			}
		}
	}
	// HTML parity: the book must carry the same mode sections
	// as report.md (OFF included), never silent absence.
	if idx, ok := files["index.html"]; ok {
		for _, section := range []string{"Multiflow", "Auto-approve", "AI pipeline", "Manual tasks", "Payable: 0 claimed"} {
			if !strings.Contains(string(idx), section) {
				return fmt.Errorf("bundle count assertion: index.html missing section %q", section)
			}
		}
	}
	for _, key := range []string{"findings", "candidates", "rejected", "needs_review", "patterns", "gate_audit", "auto_approved_gates", "chains_ready_hops", "chains_blocked_hops"} {
		if strings.Contains(string(files["findings.json"]), "\""+key+"\": null") {
			return fmt.Errorf("bundle count assertion: findings.json %s is null, want []", key)
		}
	}
	for _, section := range []string{"## Multiflow", "## Auto-approve", "## AI pipeline", "## Manual tasks", "## Payable", "Payable: 0 claimed", "## API keys", "Luna/AI:", "## Auth readiness", "## Budgets and checkpoints", "## WSL and tool errors", "## Secret-output proof", "## Validation and chains", "## Cell ledger", "## Hypotheses", "## Endpoint profiles", "## Adaptive ladder", "## Budget allocator", "## Chains -- live", "## Patterns"} {
		if !strings.Contains(string(md), section) {
			return fmt.Errorf("bundle count assertion: report.md missing section %q", section)
		}
	}
	if n := scorecardRegistryMismatches(m); n != 0 {
		return fmt.Errorf("bundle count assertion: scorecard vs registry status mismatches %d distinct rows (one source of truth violated)", n)
	}
	if banner := m.Health.banner(); banner != "" && !strings.Contains(string(md), "TARGET UNREACHABLE") {
		return fmt.Errorf("bundle count assertion: report.md missing target-unreachable health banner")
	}
	if warn := m.Subdomains.warnLine(); warn != "" && !strings.Contains(string(md), "discovered-not-routed") {
		return fmt.Errorf("bundle count assertion: report.md missing subdomain discovered-not-routed WARN")
	}
	// main-report.pdf parity: the doc model behind the PDF
	// must carry the same five sections + keys + health
	// (0.160 main PDF had none). Assert on doc text, the
	// exact strings the PDF renderer lays out.
	{
		docText := mainReportDoc(m).text()
		for _, section := range []string{"Multiflow", "Auto-approve", "AI pipeline", "Manual tasks", "Payable: 0 claimed", "API keys", "Luna/AI:"} {
			if !strings.Contains(docText, section) {
				return fmt.Errorf("bundle count assertion: main-report.pdf missing section %q", section)
			}
		}
		if m.Health.unreachable() && !strings.Contains(docText, "TARGET UNREACHABLE") {
			return fmt.Errorf("bundle count assertion: main-report.pdf missing target-unreachable health verdict")
		}
	}
	if banner := authHoleBanner(m); banner != "" && !strings.Contains(string(md), "COVERAGE HOLE") {
		return fmt.Errorf("bundle count assertion: report.md missing auth coverage-hole banner")
	}
	for _, name := range []string{"main-report.pdf", "logs.pdf", "how-it-worked.pdf"} {
		if !bytesHasPrefix(files[name], []byte("%PDF-")) {
			return fmt.Errorf("bundle count assertion: %s is not a PDF", name)
		}
	}
	// Journal truth assertions: the journal file in the bundle
	// must carry exactly the model's records, the registry
	// accounting must carry every registry row, and rejected /
	// needs-review counts must match the model. A bundle that
	// disagrees with its own journal fails generation.
	if m.Journal != nil {
		jl, ok := files["journal/run-journal.jsonl"]
		if !ok {
			return fmt.Errorf("bundle count assertion: journal/run-journal.jsonl missing")
		}
		n := 0
		for _, line := range strings.Split(string(jl), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		if n != len(m.Journal.Records) {
			return fmt.Errorf("bundle count assertion: journal file %d records != model %d", n, len(m.Journal.Records))
		}
		var reg struct {
			Rows []json.RawMessage `json:"rows"`
		}
		if err := json.Unmarshal(files["journal/registry-accounting.json"], &reg); err != nil {
			return fmt.Errorf("bundle count assertion: registry-accounting.json unparseable: %w", err)
		}
		if len(reg.Rows) != len(m.Registry) {
			return fmt.Errorf("bundle count assertion: registry rows %d != model %d", len(reg.Rows), len(m.Registry))
		}
		var fj2 struct {
			Rejected    []json.RawMessage `json:"rejected"`
			NeedsReview []json.RawMessage `json:"needs_review"`
			Registry    []json.RawMessage `json:"registry"`
		}
		if err := json.Unmarshal(files["findings.json"], &fj2); err != nil {
			return fmt.Errorf("bundle count assertion: findings.json verdict rows unparseable: %w", err)
		}
		if len(fj2.Rejected) != len(m.Rejected) || len(fj2.NeedsReview) != len(m.NeedsReview) || len(fj2.Registry) != len(m.Registry) {
			return fmt.Errorf("bundle count assertion: findings.json rejected/needs-review/registry %d/%d/%d != model %d/%d/%d",
				len(fj2.Rejected), len(fj2.NeedsReview), len(fj2.Registry), len(m.Rejected), len(m.NeedsReview), len(m.Registry))
		}
	}
	return nil
}

func bytesHasPrefix(b, prefix []byte) bool {
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == string(prefix)
}

func bundleSARIF(m *bundleModel) map[string]any {
	rulesSeen := map[string]bool{}
	var rules []any
	var results []any
	for _, f := range m.Findings {
		if !rulesSeen[f.Module] {
			rulesSeen[f.Module] = true
			rules = append(rules, map[string]any{
				"id": f.Module, "name": f.Module,
				"shortDescription": map[string]any{"text": "SHIKARI hunter " + f.Module},
				"properties":       map[string]any{"cwe": f.CWE, "owasp": f.OWASP},
			})
		}
		level := "note"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "medium":
			level = "warning"
		}
		results = append(results, map[string]any{
			"ruleId": f.Module, "level": level,
			"message":             map[string]any{"text": f.Title + " - " + f.URL},
			"partialFingerprints": map[string]any{"shikari/v1": f.Fingerprint},
			"locations": []any{map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": f.URL},
				},
			}},
			"properties": map[string]any{
				"id": f.ID, "severity": f.Severity, "confidence": f.Confidence,
				"status": f.Status, "cwe": f.CWE, "owasp": f.OWASP,
			},
		})
	}
	if results == nil {
		results = []any{}
	}
	if rules == nil {
		rules = []any{}
	}
	return map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "SHIKARI", "version": m.Version, "rules": rules,
			}},
			"results":    results,
			"properties": map[string]any{"target": m.Target, "run_id": m.RunID},
		}},
	}
}

func bundleReadme(m *bundleModel) string {
	freshLine := "FINAL bundle (report phase; covers validate=" +
		strconv.FormatBool(m.Freshness.CoversValidate) + ", report=" +
		strconv.FormatBool(m.Freshness.CoversReport) + ")"
	if !m.Freshness.Final {
		freshLine = "INTERIM bundle -- generated at hunt end BEFORE validate/report; NOT the final record. " + m.Freshness.StaleReason
	}
	return fmt.Sprintf(`SHIKARI report bundle
Target: %s
Run: %s
Generated: %s
Version: %s
Freshness: %s
Confirmed: %s
Needs-review: %d (separate from confirmed)

Files:
  report.md         professional markdown report: every tool/hunter
                    row with state, reason, evidence link, next action
  main-report.pdf   executive summary + confirmed findings
  how-it-worked.pdf hunter scorecard, skipped/blocked + fix, method
  logs.pdf          checkpoint/event log (redacted)
  index.html        full-data book: tabs for confirmed/candidates/
                    needs-review/rejected/endpoints/tools (all registry
                    rows)/hunters/phases/exchanges/chapters, each row
                    drills down to argv/output/proof/request/response;
                    search + status/severity filters + sort, offline
  chapters/         per-tool/hunter chapters, findings, next-steps, appendix
  data/             JS shards (URLs/exchanges/search/funnel, file:// safe)
  raw/ evidence/    redacted tool output + retained request/response
  session-book-single.html  single-file export (only with --book-single-file)
  journal/          run journal: run-journal.jsonl (every tool/hunter record),
                    registry-accounting.json (all registry rows accounted; count in findings.json registry_counts),
                    full *.jsonl logs + artifacts/ raw tool output
  findings.json     machine-readable findings/candidates/rejected/scorecard/registry
  findings.sarif    SARIF 2.1.0 for GitHub code scanning / DefectDojo
  manifest.json     run metadata + per-file SHA-256
  SHA256SUMS        verify with: sha256sum -c SHA256SUMS

Classification: authorised-scope testing record. Evidence was
redacted before rendering; secret-shaped values are canary-scanned
out of every artefact. Candidates are not findings. File only
through the program channel, with a human-written report.
`, m.Target, m.RunID, m.GeneratedAt.Format(time.RFC3339), m.Version,
		freshLine, confirmedPatternHeadline(m.Patterns), len(m.NeedsReview))
}

func docHeader(m *bundleModel, title string) *pdfDoc {
	return &pdfDoc{
		title: title,
		subtitle: fmt.Sprintf("%s | run %s | %s | SHIKARI %s | authorised scope only",
			m.Target, m.RunID, m.GeneratedAt.Format("2 Jan 2006 15:04 MST"), m.Version),
		runID: m.RunID,
	}
}

func mainReportDoc(m *bundleModel) *pdfDoc {
	d := docHeader(m, "Security report - "+m.Target)
	sev := sevCounts(m.Findings)
	d.h1("1. Executive summary")
	if banner := m.Health.banner(); banner != "" {
		d.h2("TARGET UNREACHABLE -- health verdict")
		d.para(banner)
	} else {
		d.para(m.Health.headline() + ".")
	}
	if warn := m.Subdomains.warnLine(); warn != "" {
		d.para(warn)
	}
	d.para(m.Narrative)
	if m.AINarrative != "" {
		d.h2("AI-assisted summary - verify against findings")
		d.muted(m.AINote)
		d.para(m.AINarrative)
	} else {
		d.muted(m.AINote)
	}
	d.table([]string{"Severity", "Confirmed"}, [][]string{
		{"Critical", strconv.Itoa(sev["Critical"])},
		{"High", strconv.Itoa(sev["High"])},
		{"Medium", strconv.Itoa(sev["Medium"])},
		{"Low", strconv.Itoa(sev["Low"])},
		{"Info", strconv.Itoa(sev["Info"])},
		{"Candidates (unconfirmed)", strconv.Itoa(len(m.Candidates))},
		{"Needs-review (not findings)", strconv.Itoa(len(m.NeedsReview))},
		{"Rejected in validation", strconv.Itoa(len(m.Rejected))},
	}, []float64{3, 1})
	d.h1("2. Scope and methodology")
	d.para("Target: " + m.Target + ". Testing stayed inside the authorised scope (scope.yaml); out-of-scope hosts were not tested. Hunters produced candidates, validation confirmed or rejected them, and only confirmed distinct findings are claimed in section 4. " + m.Coverage + ".")
	d.para("Method: discover inventory, per-endpoint tailored hunters, out-of-band callback checks where configured, then validation re-probes. Exploitation beyond detection probes is approve-gated and was not run by the report step. No real-user data was accessed; authenticated checks use the operator's own test accounts only.")
	d.h1("3. Findings summary")
	if len(m.Findings) == 0 {
		d.para("No confirmed findings in this run.")
	} else {
		var rows [][]string
		for _, f := range m.Findings {
			rows = append(rows, []string{f.ID, f.Severity, f.Confidence, f.Module, f.Title, f.URL})
		}
		d.table([]string{"ID", "Severity", "Conf.", "Module", "Finding", "Location"}, rows, []float64{1.2, 1, 0.8, 1.2, 3, 3})
	}
	d.h1("4. Detailed findings")
	if len(m.Findings) == 0 {
		d.para("Nothing to detail. Unconfirmed candidates, if any, are in section 5 and in findings.json; they are not findings.")
	}
	for _, f := range m.Findings {
		d.h2(f.ID + " - " + f.Title)
		d.severityLine(f.Severity, fmt.Sprintf("Confidence %s | status confirmed | module %s | %s | %s | fingerprint %s",
			f.Confidence, f.Module, f.OWASP, f.CWE, f.Fingerprint))
		d.para("Location: " + f.URL)
		if f.Proof != "" {
			d.h3("Evidence (redacted)")
			d.para(f.Proof)
		}
		d.h3("Reproduction")
		d.para("Send the request described in the evidence to the location above with your own test accounts; the confirmed effect is the one named in the evidence. Re-run shikari validate to re-confirm before filing.")
		d.h3("Remediation")
		d.para(remediationFor(f))
	}
	d.h1("5. Unconfirmed candidates (not findings)")
	// fix20261221: needs-review rows were invisible in the main
	// PDF (section 5 said none remain while exec counted 7).
	if len(m.NeedsReview) > 0 {
		d.h2(fmt.Sprintf("Needs-review (%d) - not confirmed, not rejected", len(m.NeedsReview)))
		var nrows [][]string
		for _, c := range m.NeedsReview {
			nrows = append(nrows, []string{c.ID, c.Severity, c.Module, c.Title, c.URL})
		}
		d.table([]string{"ID", "Severity", "Module", "Needs-review", "Location"}, nrows, []float64{1.2, 1, 1.2, 3, 3})
	}
	if len(m.Candidates) == 0 && len(m.NeedsReview) == 0 {
		d.para("No unconfirmed candidates remain.")
	} else if len(m.Candidates) > 0 {
		var rows [][]string
		for _, c := range m.Candidates {
			rows = append(rows, []string{c.ID, c.Severity, c.Module, c.Title, c.URL})
		}
		d.table([]string{"ID", "Severity", "Module", "Candidate", "Location"}, rows, []float64{1.2, 1, 1.2, 3, 3})
		d.para("Run shikari validate, then shikari report --dir <run> to regenerate this bundle with confirmed results.")
	}
	d.h1("6. Remediation roadmap")
	if len(m.Findings) == 0 {
		d.para("No remediation owed from this run. Keep the coverage gaps in how-it-worked.pdf on the retest list.")
	} else {
		for _, f := range m.Findings {
			d.bullet(fmt.Sprintf("%s (%s): %s Verify: re-run shikari validate after the fix and confirm %s no longer confirms.", f.ID, f.Severity, remediationFor(f), f.ID))
		}
	}
	d.h1("7. Modes - multiflow, auto-approve, AI pipeline, manual tasks, payable, API keys")
	for _, line := range strings.Split(reportSectionsMD(m)+payableSectionMD(m)+m.Keys.sectionMD(), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			d.h2(strings.TrimPrefix(line, "## "))
			continue
		}
		d.para(redactBundleText(line))
	}
	d.para(lunaReasonLine(m))
	d.h1("Appendix A. Verification")
	d.para("Counts agree across main-report.pdf, index.html, findings.json and findings.sarif (asserted at generation). Verify file hashes with manifest.json / SHA256SUMS. Evidence was redacted before rendering and canary-scanned; OAST collaborator URLs are reduced to host only.")
	return d
}

func remediationFor(f bundleFinding) string {
	t := strings.ToLower(f.Title + " " + f.Module + " " + f.CWE)
	switch {
	case strings.Contains(t, "idor") || strings.Contains(t, "bola") || strings.Contains(t, "access control") || strings.Contains(t, "862") || strings.Contains(t, "863"):
		return "Enforce per-object authorisation on the server for every request: verify the authenticated principal owns (or is granted) the object before returning or mutating it. Do not rely on unguessable IDs."
	case strings.Contains(t, "xss") || strings.Contains(t, "79"):
		return "Context-encode all user-controlled output and add a strict Content-Security-Policy as defence in depth. Validate input by allowlist where the format is known."
	case strings.Contains(t, "sql") || strings.Contains(t, "89"):
		return "Use parameterised queries/prepared statements everywhere; never concatenate input into SQL. Apply least-privilege DB accounts."
	case strings.Contains(t, "ssrf") || strings.Contains(t, "918"):
		return "Allowlist outbound destinations, block private/link-local ranges, disable redirects to internal hosts, and fetch through an egress proxy."
	case strings.Contains(t, "redirect") || strings.Contains(t, "601"):
		return "Allowlist redirect targets to relative paths or trusted hosts; never reflect an unchecked URL parameter into Location."
	case strings.Contains(t, "xxe") || strings.Contains(t, "611"):
		return "Disable DTDs/external entities in the XML parser and prefer JSON where possible."
	default:
		return "Fix the root cause named in the evidence at the server boundary, add a regression test with two test accounts, and retest with shikari validate."
	}
}

func logsDoc(m *bundleModel) *pdfDoc {
	d := docHeader(m, "Run logs - "+m.Target)
	d.h1("Checkpoint and event log (redacted)")
	d.para(fmt.Sprintf("%d log line(s) total in checkpoints.jsonl/events.jsonl/toolruns.jsonl. The FULL logs ship untruncated in journal/*.jsonl (manifest-hashed); this PDF renders the first %d line(s) as a readable excerpt only. Secret-shaped values were redacted before rendering.", m.LogTotal, len(m.LogLines)))
	if m.LogTotal == 0 {
		d.para("No checkpoint/event log was present in the run dir for this bundle.")
	}
	for _, l := range m.LogLines {
		d.mono(l)
	}
	// fix20261221 truncation marker at the END too: the excerpt
	// used to stop mid-hunt with no note (validate/report lines
	// absent, reader could not tell).
	if m.LogTotal > len(m.LogLines) {
		d.para(fmt.Sprintf("[EXCERPT ENDS - truncated: showing first %d of %d log lines; %d line(s) omitted, including later phases. Full untruncated logs: journal/checkpoints.jsonl, journal/events.jsonl, journal/toolruns.jsonl in this bundle.]", len(m.LogLines), m.LogTotal, m.LogTotal-len(m.LogLines)))
	}
	return d
}

func howItWorkedDoc(m *bundleModel) *pdfDoc {
	d := docHeader(m, "How it worked - "+m.Target)
	d.h1("1. Flow")
	d.para("setup/scope -> discover (inventory) -> plan -> hunters + external tools -> candidates.json -> validate -> findings.json/rejected.json -> report bundle. AI, when on, is advisory only: it may propose queue items through a deterministic compiler, but it never sets severity, never confirms a finding, and never runs tools on the target.")
	d.para(m.AINote)
	d.h1("2. Hunter scorecard")
	var rows [][]string
	for _, s := range m.Scorecard {
		rows = append(rows, []string{s.Module, s.Status, strconv.Itoa(s.Candidates), strconv.Itoa(s.Confirmed), strconv.Itoa(s.Rejected), s.Evaluation})
	}
	if len(rows) == 0 {
		d.para("No hunter signal was recorded in this run.")
	} else {
		d.table([]string{"Hunter", "Status", "Cand.", "Conf.", "Rej.", "Evaluation"}, rows, []float64{1.6, 1, 0.6, 0.6, 0.6, 4.5})
	}
	d.h1("2b. Run journal - every tool invocation")
	if m.Journal == nil || len(m.Journal.Records) == 0 {
		d.para("No journal records in this run dir: no tool/hunter invocation was recorded. That is a coverage gap, not proof nothing ran.")
	} else {
		var jrows [][]string
		for _, r := range m.Journal.Records {
			if r.Kind != "tool" {
				continue
			}
			exit := ""
			if r.ExitCode != nil {
				exit = strconv.Itoa(*r.ExitCode)
			}
			jrows = append(jrows, []string{r.Name, r.Status, exit, strconv.FormatInt(r.DurationMS, 10), strconv.Itoa(r.StdoutBytes), r.Source, r.Reason})
		}
		if len(jrows) == 0 {
			d.para("No external tool invocation in the journal for this run.")
		} else {
			d.table([]string{"Tool", "Status", "Exit", "ms", "Stdout bytes", "Source", "Reason"}, jrows, []float64{1.4, 1, 0.6, 0.7, 1, 1.2, 3})
		}
		d.para("Full journal: journal/run-journal.jsonl. Full logs: journal/*.jsonl. Raw tool output: journal/artifacts/. A tool that ran clean with zero findings is a done row here; absence from this table means no journal record exists.")
	}
	d.h1(fmt.Sprintf("2c. Registry accounting - all %d rows", len(m.Registry))) // fix20261221: was hard-coded 374, asal 365
	{
		rc := registryCounts(m.Registry)
		d.para(fmt.Sprintf("%d registry rows accounted (%d tools + %d hunters): %s. Full per-row accounting with class, reasons and next action: journal/registry-accounting.json and findings.json registry.",
			rc["registry_rows"], rc["registry_tools"], rc["registry_hunters"], registryStatusHeadline(m.Registry)))
		for _, line := range toolClassCensusLines(m.Registry) {
			d.bullet(line)
		}
		if pb, ptotal := partialBreakdown(m.Registry); ptotal > 0 {
			var parts []string
			for _, k := range []string{"session-blocked", "approve-blocked", "config-blocked", "alternate-arm-only", "input-blocked", "other"} {
				if pb[k] > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", k, pb[k]))
				}
			}
			d.para(fmt.Sprintf("degraded:partial %d hunter(s), disjoint cause breakup (sums to the total): %s.", ptotal, strings.Join(parts, ", ")))
		}
		var noRec []string
		for _, r := range m.Registry {
			if r.Status == "no-record" {
				noRec = append(noRec, r.ID)
			}
		}
		if len(noRec) > 0 {
			d.para("No-record rows (not covered, named so absence is never silent): " + strings.Join(noRec, ", "))
		}
	}
	d.h1("2d. Surface coverage - cells and root-cause groups")
	for _, l := range m.SurfaceChains.surfaceLines() {
		d.bullet(l)
	}
	d.h1("2e. Chains - ready and blocked hops")
	for _, l := range m.SurfaceChains.chainLines() {
		d.bullet(l)
	}
	d.h1("2f. Tool output - excerpt + raw/chapter rasta (har registry tool)")
	d.para("Har tool ka capped output excerpt yahan hai; full output bundle ke raw/<tool>/stdout.txt me, status raw/<tool>/status.txt me aur chapter chapters/tool-<tool>.html me hai. Bina run record wale tool ka excerpt named no-output wajah hai, blank nahi.")
	for _, r := range m.Registry {
		if r.Kind != "tool" {
			continue
		}
		excerpt, _ := toolOutputExcerpt(m, r)
		slug := slugify(canonicalToolName(r.ID))
		d.bullet(fmt.Sprintf("%s [%s] output excerpt: %s | raw/%s/stdout.txt | raw/%s/status.txt | chapters/tool-%s.html",
			r.ID, r.Status, excerpt, slug, slug, slug))
	}
	d.h1("3. Skipped, blocked and failed - reason and fix")
	anyGap := false
	for _, s := range m.Scorecard {
		if s.Status == "skipped" || s.Status == "blocked" || s.Status == "failed" || s.Status == "timeout" || s.Status == "not-applicable" || s.Status == "no-signal" || s.Status == "degraded-empty" || s.Status == "degraded:partial" {
			anyGap = true
			d.h2(s.Module + " - " + s.Status)
			if s.Reason != "" {
				d.para("Reason: " + s.Reason)
			} else {
				d.para("Reason: no completion signal recorded for this hunter in this run.")
			}
			d.para("Fix: " + s.Fix)
		}
	}
	if !anyGap {
		d.para("No hunter was skipped, blocked or failed in this run.")
	}
	d.h1("3b. Modes - multiflow, auto-approve, AI, manual, payable")
	for _, line := range strings.Split(reportSectionsMD(m), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		if line == "" || strings.HasPrefix(line, "## ") {
			continue
		}
		d.para(redactBundleText(line))
	}
	d.para(fmt.Sprintf("Payable: 0 claimed. Candidate (%d unconfirmed, %d needs-review) != confirmed (%d pattern(s)) != payable (0); bounty exists only when the program triages/resolves and states an amount.", len(m.Candidates), len(m.NeedsReview), len(m.Patterns)))
	d.h1("4. Coverage and limitations")
	d.para(m.Coverage + ".")
	d.bullet("Clean hunters mean nothing was found on the tested surface, not proof that no bug exists anywhere.")
	d.bullet("Authenticated coverage depends on the operator's own test-account sessions; guest-only runs cannot prove or disprove IDOR/BOLA.")
	d.bullet("Blind checks depend on the OAST collaborator being live; delayed callbacks are late-polled on the next run.")
	d.bullet("Candidates are not findings. Only validate-confirmed distinct rows are claimed.")
	d.h1("5. Reproduce this bundle")
	d.mono("shikari report --dir <run-dir>")
	d.para("Regeneration re-reads the run dir and writes a fresh timestamped bundle under Downloads/SHIKARI (or --bundle-out <root>). Existing bundles are never overwritten.")
	return d
}

// --- HTML (html/template, auto-escaped, self-contained) ---

type htmlModel struct {
	*bundleModel
	Sev       map[string]int
	Generated string
}

func renderBundleHTML(m *bundleModel) ([]byte, error) {
	tpl, err := template.New("bundle").Funcs(template.FuncMap{
		"sevClass": func(s string) string {
			s = strings.ToLower(s)
			if s == "informational" {
				return "info"
			}
			return s
		},
		"shape":       severityShape,
		"remediation": remediationFor,
	}).Parse(bundleHTMLTemplate)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	err = tpl.Execute(&b, htmlModel{bundleModel: m, Sev: sevCounts(m.Findings),
		Generated: m.GeneratedAt.Format("2 Jan 2006 15:04 MST")})
	if err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// maybeGenerateReportBundle is the hunt/report-end hook. Bundle
// failure is an ERROR (wave8): callers return it so the process
// exits nonzero -- a bundle that did not land must never hide
// behind rc0. Opt out explicitly with --no-report-bundle or
// SHIKARI_REPORT_BUNDLE=0. Test binaries skip the auto-bundle
// (explicit --bundle forces it) so the full suite never writes
// into the user's Downloads.
// phase is "hunt" (INTERIM) or "report" (FINAL) -- Lane B.
func maybeGenerateReportBundle(args []string, runDir, target, phase string) (string, error) {
	return maybeGenerateReportBundleSnapshot(args, runDir, target, phase, nil)
}

// maybeGenerateReportBundleSnapshot is maybeGenerateReportBundle
// rendering from a pre-loaded snapshot model (cmdReport's one
// load) instead of loading again after report-time journal
// writes changed the counts.
func maybeGenerateReportBundleSnapshot(args []string, runDir, target, phase string, snapshot *bundleModel) (string, error) {
	if hasFlag(args, "--no-report-bundle") || os.Getenv("SHIKARI_REPORT_BUNDLE") == "0" {
		fmt.Println("report bundle: skipped (--no-report-bundle / SHIKARI_REPORT_BUNDLE=0)")
		return "", nil
	}
	if strings.Contains(filepath.Base(os.Args[0]), ".test") && !hasFlag(args, "--bundle") {
		return "", nil
	}
	enabled, _ := aiConfigState()
	model := strings.TrimSpace(os.Getenv("SHIKARI_AI_MODEL"))
	if model == "" && enabled {
		model = strings.TrimSpace(os.Getenv("SHIKARI_AI_PROVIDER"))
	}
	outRoot := flagVal(args, "--bundle-out", "")
	// Wave8: an explicit --run/--dir report stays in that dir
	// (scratch stays scratch) unless the user explicitly asks
	// for Downloads via --bundle-out or SHIKARI_DOWNLOADS_DIR.
	// Hunt-end and bare report (cwd run) keep the Downloads
	// bundle. See bundleOutRootFor.
	if outRoot == "" {
		outRoot = bundleOutRootFor(args, runDir)
	}
	// Band-verify fix (NEXT139 C-A11/D6): source bundle
	// read-only -- proof/error kagaz reports/ me source ke
	// andar nahi ghusega; wajah stdout + return error me
	// named rehti hai.
	fromBundle := isReportBundleDir(runDir)
	persistBundleError := func(wrapped error) {
		if fromBundle {
			fmt.Println("report bundle: source bundle read-only, error kagaz source me nahi likha")
			return
		}
		writeBundleError(runDir, phase, wrapped)
	}
	dir, err := generateReportBundle(bundleOptions{
		RunDir: runDir, OutRoot: outRoot, Phase: phase, Snapshot: snapshot,
		Target: target, AIEnabled: enabled, AIModel: model,
		NoBook:     hasFlag(args, "--no-session-book") || os.Getenv("SHIKARI_SESSION_BOOK") == "0",
		SingleFile: hasFlag(args, "--book-single-file") || hasFlag(args, "--single-file-book"),
	})
	if err != nil {
		fmt.Printf("ERROR report bundle failed: %s\n", core.Redact(err.Error()))
		wrapped := fmt.Errorf("report bundle failed: %w", err)
		// Report P0: wajah session me persist, stdout me nahi.
		persistBundleError(wrapped)
		return "", wrapped
	}
	// Report P0: bundle landed -- proof on disk (dir verified)
	// so TUI freshness can assert it instead of assuming.
	if _, serr := os.Stat(filepath.Join(dir, "report.md")); serr != nil {
		wrapped := fmt.Errorf("report bundle failed: bundle dir %s landed without report.md: %w", dir, serr)
		persistBundleError(wrapped)
		return "", wrapped
	}
	// Lane C ALLRUN: on-disk verify -- har registry row ka excerpt
	// non-empty + raw/chapter link targets exist non-empty, checked
	// on what landed, not only the in-memory pre-write assertion.
	if verr := verifyReportToolExcerpts(dir); verr != nil {
		wrapped := fmt.Errorf("report bundle failed: %w", verr)
		persistBundleError(wrapped)
		return "", wrapped
	}
	if fromBundle {
		fmt.Println("report bundle: source bundle read-only, proof kagaz source me nahi likha")
	} else {
		writeBundleProof(runDir, dir, phase)
	}
	if _, final := normaliseBundlePhase(phase); !final {
		fmt.Printf("report bundle INTERIM (hunt end, before validate/report -- not final): %s\n", dir)
	} else {
		fmt.Printf("report bundle FINAL: %s\n", dir)
	}
	fmt.Printf("  open: %s\n", filepath.Join(dir, "index.html"))
	if _, err := os.Stat(filepath.Join(dir, "session-book-single.html")); err == nil {
		fmt.Printf("  single-file book: %s\n", filepath.Join(dir, "session-book-single.html"))
	}
	return dir, nil
}

// bundleOutRootFor resolves the bundle root for an explicit
// report dir: <runDir>/reports-bundle, so `report --dir
// <scratch>` never writes into the real Downloads. Returns ""
// (Downloads resolution) when no explicit dir was given or the
// user set SHIKARI_DOWNLOADS_DIR.
func bundleOutRootFor(args []string, runDir string) string {
	if os.Getenv("SHIKARI_DOWNLOADS_DIR") != "" {
		return ""
	}
	// Band-verify fix (NEXT139 C-A11/D6): source bundle ke
	// andar reports-bundle/ nest karna source mutation hai --
	// regen bundle Downloads resolution se bahar banega.
	if isReportBundleDir(runDir) {
		return ""
	}
	if flagVal(args, "--run", "") == "" && flagVal(args, "--dir", "") == "" {
		return ""
	}
	return filepath.Join(runDir, "reports-bundle")
}
