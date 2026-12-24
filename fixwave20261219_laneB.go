package main

// Fix wave 19 Dec 2026, Lane B: bundle freshness, discover phase
// checkpoints, checkpoint-history preservation helpers, inventory
// generation stamps (discovery package) and confirmed pattern-level
// dedup. Evidence: muse.ai live run 0.139.0 -- the Downloads
// bundle was a hunt-end snapshot (newest file 19:14) while validate
// finished 19:15:38 and report 19:18:29; checkpoints stuck at seq6
// through discover; hunt start rewrote checkpoint history with
// fresh timestamps; "26 confirmed" was 25 copies of one inj_hpp
// pattern + 1 a05 headers Low (2 distinct patterns, payable 0).
//
// Counts here are always distinct-with-dedup-stated: the headline
// names distinct patterns AND confirmed rows (copies), never a bare
// row count.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/checkpoint"
)

// ---- Discover phase table (one source of truth) ----

// discoverPhase is one checkpointed discover sub-phase. Step keeps
// the legacy step names (discover/live/endpoints/fingerprint) so
// discoverDoneEvents and the TUI step logic keep working; Item is
// the phase name from the acceptance table.
type discoverPhase struct {
	Name     string // acceptance name, e.g. "inventory-seed"
	Step     string // checkpoint step (legacy names kept)
	Item     string // checkpoint item
	DeepOnly bool   // skipped with a named reason on non-deep discover
}

var discoverPhases = []discoverPhase{
	{Name: "ports", Step: "discover", Item: "ports"},
	{Name: "subdomains", Step: "live", Item: "subdomains"},
	{Name: "inventory-seed", Step: "endpoints", Item: "inventory-seed"},
	{Name: "recon-osint", Step: "discover", Item: "recon-osint"},
	{Name: "crawl", Step: "discover", Item: "crawl", DeepOnly: true},
	{Name: "js-extract", Step: "discover", Item: "js-extract", DeepOnly: true},
	{Name: "endpoint-probe", Step: "discover", Item: "endpoint-probe", DeepOnly: true},
	{Name: "fingerprint", Step: "fingerprint", Item: "fingerprint", DeepOnly: true},
	{Name: "schema", Step: "discover", Item: "schema", DeepOnly: true},
	{Name: "content-discovery", Step: "discover", Item: "content-discovery", DeepOnly: true},
	{Name: "inventory-final", Step: "endpoints", Item: "inventory-final"},
}

func discoverPhaseByName(name string) (discoverPhase, bool) {
	for _, p := range discoverPhases {
		if p.Name == name {
			return p, true
		}
	}
	return discoverPhase{}, false
}

// nextDiscoverPhase derives the resume position from checkpoint
// events: the first table phase with no done/skipped event is where
// a resume continues. "" means every phase is accounted for.
// Honest limit: this derives the position only; cmdDiscover does
// not yet skip re-executing completed sub-phases (their in-memory
// state is not reconstructable from checkpoints alone).
func nextDiscoverPhase(evs []checkpoint.Event) string {
	settled := map[string]bool{}
	for _, ev := range evs {
		if ev.Status == "done" || ev.Status == "skipped" {
			settled[ev.Step+"\x00"+ev.Item] = true
		}
	}
	for _, p := range discoverPhases {
		if !settled[p.Step+"\x00"+p.Item] {
			return p.Name
		}
	}
	return ""
}

// ---- Confirmed pattern dedup ----

// confirmedPattern is one distinct confirmed bug pattern: copies of
// the same module+class+root signature on one host collapse into
// one pattern with the copy count stated.
type confirmedPattern struct {
	Key    string   `json:"key"`
	Module string   `json:"module"`
	CWE    string   `json:"cwe,omitempty"`
	Title  string   `json:"title"`
	Host   string   `json:"host,omitempty"`
	Copies int      `json:"copies"`
	IDs    []string `json:"ids,omitempty"`
}

// normalisePatternTitle lower-cases, collapses digit runs and
// punctuation so per-URL/per-param title variants of one root bug
// share a signature.
func normalisePatternTitle(title string) string {
	var b strings.Builder
	lastSpace := false
	inDigits := false
	for _, r := range strings.ToLower(strings.TrimSpace(title)) {
		switch {
		case r >= '0' && r <= '9':
			if !inDigits {
				b.WriteByte('#')
				inDigits = true
				lastSpace = false
			}
		case (r >= 'a' && r <= 'z') || r == '+' || r == '-':
			b.WriteRune(r)
			inDigits = false
			lastSpace = false
		default:
			inDigits = false
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func patternHost(rawURL string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// confirmedPatternKey = hunter/module + class (CWE) + root
// signature (normalised title + host). URL path and param are
// deliberately NOT in the key: 25 inj_hpp rows on distinct
// URLs/params are copies of one pattern, not 25 bugs.
func confirmedPatternKey(module, cwe, title, rawURL string) string {
	return strings.ToLower(strings.TrimSpace(module)) + "|" +
		strings.ToUpper(strings.TrimSpace(cwe)) + "|" +
		normalisePatternTitle(title) + "|" + patternHost(rawURL)
}

type patternInput struct {
	ID, Module, CWE, Title, URL, Proof string
}

func groupConfirmedPatterns(rows []patternInput) []confirmedPattern {
	byKey := map[string]*confirmedPattern{}
	var order []string
	for _, r := range rows {
		key := confirmedPatternKey(r.Module, r.CWE, r.Title, r.URL)
		p, ok := byKey[key]
		if !ok {
			p = &confirmedPattern{
				Key: key, Module: r.Module, CWE: r.CWE,
				Title: r.Title, Host: patternHost(r.URL),
			}
			byKey[key] = p
			order = append(order, key)
		}
		p.Copies++
		if r.ID != "" {
			p.IDs = append(p.IDs, r.ID)
		}
	}
	out := make([]confirmedPattern, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Copies != out[j].Copies {
			return out[i].Copies > out[j].Copies
		}
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func confirmedPatternsFromCandidates(rows []core.Candidate) []confirmedPattern {
	in := make([]patternInput, 0, len(rows))
	for _, r := range rows {
		in = append(in, patternInput{ID: r.ID, Module: r.Module, CWE: r.CWE, Title: r.Title, URL: r.URL, Proof: r.Proof})
	}
	return groupConfirmedPatterns(in)
}

func confirmedPatternsFromFindings(rows []bundleFinding) []confirmedPattern {
	in := make([]patternInput, 0, len(rows))
	for _, r := range rows {
		in = append(in, patternInput{ID: r.ID, Module: r.Module, CWE: r.CWE, Title: r.Title, URL: r.URL, Proof: r.Proof})
	}
	return groupConfirmedPatterns(in)
}

func patternCopies(patterns []confirmedPattern) int {
	n := 0
	for _, p := range patterns {
		n += p.Copies
	}
	return n
}

// confirmedPatternHeadline is THE confirmed headline everywhere:
// distinct patterns first, confirmed rows (copies) stated, largest
// copy group named. Never a bare "26 confirmed".
func confirmedPatternHeadline(patterns []confirmedPattern) string {
	copies := patternCopies(patterns)
	head := fmt.Sprintf("%d distinct confirmed pattern(s), %d confirmed row(s)", len(patterns), copies)
	if len(patterns) > 0 && patterns[0].Copies > 1 {
		head += fmt.Sprintf(" (%d copies of %s: %s)", patterns[0].Copies, patterns[0].Module, patterns[0].Title)
	}
	return head
}

func confirmedHeadlineForCandidates(rows []core.Candidate) string {
	return confirmedPatternHeadline(confirmedPatternsFromCandidates(rows))
}

// ---- Two-signal + benign-control gate audit ----

// registryGateApplies reports whether a confirmed row from this
// module must carry the "[registry: ...]" two-signal proof marker
// validate appends on the registry-gated branches (main.go
// gateReconfirm call sites). A confirmed row without the marker
// means the gate was bypassed or the row predates it -- named in
// the bundle manifest gate_audit, never hidden.
func registryGateApplies(module string) bool {
	switch module {
	case "inj_hpp", "a05_config", "h07_ssrf", "h13_cache",
		"inj_sqli", "inj_ldap", "inj_nosql", "inj_ssti",
		"xss_deep", "tools_nuclei", "tools_dalfox",
		"tools_trufflehog", "tools_jsluice", "tools_jsleak",
		"tools_jsubfinder", "tools_gitleaks":
		return true
	}
	if strings.HasPrefix(module, "psw_") || strings.HasPrefix(module, "bc_") {
		return true
	}
	if isPayloadModule(module) &&
		module != "h16_payload" && module != "post_h16_payload" && module != "ws_h16_payload" {
		return true
	}
	return false
}

// gateAuditFindings names confirmed rows from registry-gated
// branches that lack the [registry: ...] proof marker.
func gateAuditFindings(rows []bundleFinding) []string {
	var out []string
	for _, r := range rows {
		if registryGateApplies(r.Module) && !strings.Contains(r.Proof, "[registry:") {
			out = append(out, fmt.Sprintf("%s (%s): confirmed without [registry:] two-signal proof marker", r.ID, r.Module))
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// ---- Bundle freshness ----

// bundleFreshness is the manifest/findings.json freshness block:
// which phase generated the bundle, whether it is final, and
// whether it covers the validate/report done checkpoints.
type bundleFreshness struct {
	GeneratedAt      string `json:"generated_at"`
	Phase            string `json:"phase"`
	Final            bool   `json:"final"`
	StaleReason      string `json:"stale_reason,omitempty"`
	SessionEvents    int    `json:"session_events"`
	CheckpointEvents int    `json:"checkpoint_events"`
	ValidateDoneAt   string `json:"validate_done_at,omitempty"`
	ReportDoneAt     string `json:"report_done_at,omitempty"`
	CoversValidate   bool   `json:"covers_validate"`
	CoversReport     bool   `json:"covers_report"`
	RunBase          string `json:"run_base"`
}

// normaliseBundlePhase maps the caller phase to (phase, final).
// Hunt-end bundles are INTERIM by construction -- validate/report
// have not run yet, so the bundle can never be the final record.
// Empty phase = direct/report generation = final (the stale assert
// still refuses a final bundle that predates validate/report).
func normaliseBundlePhase(phase string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case "hunt", "interim":
		return "hunt", false
	case "report", "final":
		return "report", true
	case "":
		return "report", true
	default:
		return strings.ToLower(strings.TrimSpace(phase)), true
	}
}

func countJSONLLines(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// loadBundleFreshness reads the run dir's checkpoint/event logs and
// states exactly what a bundle generated at generatedAt covers.
func loadBundleFreshness(runDir, phase string, generatedAt time.Time) bundleFreshness {
	ph, final := normaliseBundlePhase(phase)
	base := filepath.Base(filepath.Clean(runDir))
	if base == "." || base == string(filepath.Separator) || base == "" {
		base = "run"
	}
	f := bundleFreshness{
		GeneratedAt:      generatedAt.Format(time.RFC3339),
		Phase:            ph,
		Final:            final,
		SessionEvents:    countJSONLLines(filepath.Join(runDir, "events.jsonl")),
		CheckpointEvents: countJSONLLines(filepath.Join(runDir, checkpoint.FileName)),
		RunBase:          base,
	}
	if !final {
		f.StaleReason = "INTERIM bundle generated at hunt end, before validate/report; not the final record -- the report-phase bundle supersedes it"
	}
	// Latest validate/report done checkpoint timestamps.
	if data, err := os.ReadFile(filepath.Join(runDir, checkpoint.FileName)); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ev checkpoint.Event
			if json.Unmarshal([]byte(line), &ev) != nil || ev.Status != "done" {
				continue
			}
			switch ev.Step {
			case "validate":
				if ev.TS > f.ValidateDoneAt {
					f.ValidateDoneAt = ev.TS
				}
			case "report":
				if ev.TS > f.ReportDoneAt {
					f.ReportDoneAt = ev.TS
				}
			}
		}
	}
	covers := func(doneAt string) bool {
		if doneAt == "" {
			return false
		}
		ts, err := time.Parse(time.RFC3339, doneAt)
		if err != nil {
			return false
		}
		return !generatedAt.Before(ts)
	}
	f.CoversValidate = covers(f.ValidateDoneAt)
	f.CoversReport = covers(f.ReportDoneAt)
	return f
}

// assertBundleFreshness makes a stale FINAL bundle impossible: a
// final bundle whose generated_at predates the run dir's
// validate/report done checkpoint is refused with a named stale
// error (assert, not a warning). Interim bundles are labelled,
// never asserted final.
func assertBundleFreshness(f bundleFreshness, generatedAt time.Time) error {
	if !f.Final {
		return nil
	}
	for _, done := range []struct{ name, at string }{
		{"validate", f.ValidateDoneAt},
		{"report", f.ReportDoneAt},
	} {
		if done.at == "" {
			continue
		}
		ts, err := time.Parse(time.RFC3339, done.at)
		if err != nil {
			continue
		}
		if generatedAt.Before(ts) {
			return fmt.Errorf("bundle freshness: stale final bundle refused: generated_at %s predates %s done checkpoint %s -- regenerate after %s, or label the bundle interim (phase hunt)",
				f.GeneratedAt, done.name, done.at, done.name)
		}
	}
	return nil
}

// cleanupInterimBundles removes same-run interim bundle dirs from
// the bundle root after a final bundle lands, so no orphan stale
// bundle survives. A dir counts as same-run interim only when its
// name ends in -interim AND its manifest run_base matches (name
// contains the run-base slug as fallback for unreadable manifests).
// Returns the removed dir names.
func cleanupInterimBundles(root, runBase, keepDir string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var removed []string
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), "-interim") {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if dir == keepDir {
			continue
		}
		sameRun := strings.Contains(e.Name(), "-"+slugify(runBase)+"-")
		if data, rerr := os.ReadFile(filepath.Join(dir, "manifest.json")); rerr == nil {
			var man struct {
				RunBase   string          `json:"run_base"`
				Freshness bundleFreshness `json:"freshness"`
			}
			if json.Unmarshal(data, &man) == nil {
				rb := man.RunBase
				if rb == "" {
					rb = man.Freshness.RunBase
				}
				if rb != "" {
					sameRun = rb == runBase
				}
			}
		}
		if !sameRun {
			continue
		}
		if os.RemoveAll(dir) == nil {
			removed = append(removed, e.Name())
		}
	}
	return removed
}

// writeLatestBundlePointer writes LATEST-<target-slug>.txt in the
// bundle root naming the final bundle dir.
func writeLatestBundlePointer(root, target, finalDir string) error {
	name := "LATEST-" + slugify(target) + ".txt"
	return os.WriteFile(filepath.Join(root, name),
		[]byte(filepath.Base(finalDir)+"\n"), 0o644)
}
