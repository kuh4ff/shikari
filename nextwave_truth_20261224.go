package main

// Nextwave truth wave (24 Dec 2026, 0.160 muse.ai bundle
// audit, 20 distinct issues). The bundle's own numbers were
// arithmetically consistent and still lied in labels:
//   - 131/133 exchanges DNS-dead, report headline said nothing
//     (confirmed 0 read as "clean");
//   - scorecard said 35 starved hunters "done (ran) / Ran
//     clean" while the registry in the SAME report said
//     starved:no-surface (42 distinct mismatches);
//   - inconclusive / auth-blocked / version-probe-only rows
//     counted as ran; getJS claimed a JS corpus subjs never
//     supplied; favirecon error-outcome counted ran;
//   - bundle report.md had no ## Payable heading and
//     main-report.pdf had none of the five sections;
//   - keys 0/19 and the Luna/AI-off reason never reached the
//     report; endpoints 4 was 3 distinct paths; 300+ parsed
//     subdomains routed 0 with no headline WARN; manual
//     34 vs 38 unreconciled; coverage_holes excluded the 35
//     starved; registry candidate attribution summed 1 of 6.
//
// One source of truth: registry (after the truth pass below)
// drives scorecard, coverage holes and every renderer.
// Health/keys/subdomain/manual facts are loaded from the run
// dir's own records, never inferred.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"shikari/core/keys"
	"shikari/tools"
)

// ---------------------------------------------------------------------------
// Target health (DNS / unreachable verdict)

type targetHealth struct {
	Recorded  bool
	Total     int
	OK        int // status > 0 (any HTTP answer)
	Errors    int // status 0 / verdict error (transport failure)
	DNSErrors int
	FirstOK   string
	LastOK    string
	FirstErr  string
	LastErr   string
	SampleErr string
}

func loadTargetHealth(runDir string) targetHealth {
	var h targetHealth
	data, ok := readRunOrJournalBytes(runDir, "exchanges.jsonl")
	if !ok {
		return h
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ex struct {
			TS      string `json:"ts"`
			Status  int    `json:"status"`
			Verdict string `json:"verdict"`
			Error   string `json:"error"`
		}
		if json.Unmarshal([]byte(line), &ex) != nil {
			continue
		}
		h.Recorded = true
		h.Total++
		if ex.Status > 0 && ex.Verdict != "error" {
			h.OK++
			if h.FirstOK == "" {
				h.FirstOK = ex.TS
			}
			h.LastOK = ex.TS
			continue
		}
		h.Errors++
		low := strings.ToLower(ex.Error)
		if strings.Contains(low, "no such host") || strings.Contains(low, "dns") ||
			strings.Contains(low, "name resolution") || strings.Contains(low, "lookup ") {
			h.DNSErrors++
		}
		if h.FirstErr == "" {
			h.FirstErr = ex.TS
			h.SampleErr = ex.Error
		}
		h.LastErr = ex.TS
	}
	return h
}

// unreachable: the hunt phase effectively had no target. A
// majority transport-error exchange set (or zero answers at
// all) means confirmed 0 is NOT a clean verdict.
func (h targetHealth) unreachable() bool {
	if !h.Recorded || h.Total == 0 || h.Errors == 0 {
		return false
	}
	return h.OK == 0 || (h.Errors >= 3 && h.Errors*2 >= h.Total)
}

func (h targetHealth) headline() string {
	if !h.Recorded {
		return "target health: not-recorded (no exchanges.jsonl in run dir; reachability unproven, not assumed clean)"
	}
	s := fmt.Sprintf("target health: %d exchange(s), %d answered, %d transport error(s) (%d DNS)",
		h.Total, h.OK, h.Errors, h.DNSErrors)
	if h.FirstErr != "" {
		s += fmt.Sprintf("; errors %s..%s", h.FirstErr, h.LastErr)
	}
	if h.unreachable() {
		s += " -- TARGET UNREACHABLE during the hunt phase: confirmed 0 does NOT mean clean, it means the surface could not be probed"
	}
	return s
}

func (h targetHealth) banner() string {
	if !h.unreachable() {
		return ""
	}
	s := fmt.Sprintf("TARGET UNREACHABLE -- %d of %d recorded exchange(s) failed at transport level (%d DNS failure(s)); only %d exchange(s) ever answered. Confirmed 0 / payable 0 in this report means NOT PROBED, not clean. Starved/inconclusive hunters below are coverage holes, not ran-clean rows. Re-run when the target resolves and answers before claiming any coverage.",
		h.Errors, h.Total, h.DNSErrors, h.OK)
	if h.SampleErr != "" {
		s += " Sample error: " + redactBundleText(h.SampleErr)
	}
	return s
}

// ---------------------------------------------------------------------------
// API keys (preflight record) + Luna/AI reason

type keysSummary struct {
	Recorded bool
	Lines    []string // one per preflight command, keys ok/total named
	Affected []string // distinct tool (mode, credential) rows not ok
}

func loadKeysSummary(runDir string) keysSummary {
	var ks keysSummary
	seenCmd := map[string]bool{}
	affected := map[string]bool{}
	// Merged manifest first, then per-command files; a later
	// phase (validate, empty rows) must never erase the
	// discover 0/19 record (the 0.160 bug).
	names := []string{"preflight-credentials.json"}
	if ents, err := os.ReadDir(runDir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "preflight-credentials-") && strings.HasSuffix(e.Name(), ".json") {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names[1:])
	for _, name := range names {
		var rep struct {
			Command string `json:"command"`
			Rows    []struct {
				Tool       string `json:"tool"`
				Identity   string `json:"identity"`
				Credential string `json:"credential"`
				Status     string `json:"status"`
				Mode       string `json:"mode"`
			} `json:"rows"`
			Commands []struct {
				Command string `json:"command"`
				Rows    []struct {
					Tool       string `json:"tool"`
					Identity   string `json:"identity"`
					Credential string `json:"credential"`
					Status     string `json:"status"`
					Mode       string `json:"mode"`
				} `json:"rows"`
			} `json:"commands"`
		}
		if !readJSONFile(filepath.Join(runDir, name), &rep) {
			continue
		}
		type cmdRows struct {
			cmd  string
			rows []struct {
				Tool       string `json:"tool"`
				Identity   string `json:"identity"`
				Credential string `json:"credential"`
				Status     string `json:"status"`
				Mode       string `json:"mode"`
			}
		}
		var cmds []cmdRows
		if len(rep.Commands) > 0 {
			for _, c := range rep.Commands {
				cmds = append(cmds, cmdRows{c.Command, c.Rows})
			}
		} else if rep.Command != "" {
			cmds = append(cmds, cmdRows{rep.Command, rep.Rows})
		}
		for _, c := range cmds {
			if len(c.rows) == 0 || seenCmd[c.cmd] {
				continue
			}
			seenCmd[c.cmd] = true
			ks.Recorded = true
			ok, missing := 0, 0
			for _, r := range c.rows {
				if r.Status == "ok" || r.Status == "valid" {
					ok++
				} else {
					missing++
					key := fmt.Sprintf("%s (%s, %s %s)", r.Tool, r.Mode, r.Credential, r.Status)
					if !affected[key] {
						affected[key] = true
						ks.Affected = append(ks.Affected, key)
					}
				}
			}
			ks.Lines = append(ks.Lines, fmt.Sprintf("keys %d/%d ok (%s preflight), %d missing/not-ok", ok, len(c.rows), c.cmd, missing))
		}
	}
	sort.Strings(ks.Affected)
	return ks
}

func (ks keysSummary) sectionMD() string {
	var b strings.Builder
	b.WriteString("## API keys\n\n")
	if !ks.Recorded {
		fmt.Fprintf(&b, "- API keys: not-recorded -- no preflight-credentials record with rows in the run dir; key-blocked/degraded tools cannot be accounted from this bundle (named gap, not assumed keyed). Registry total: %d identities (doctor/setup stored-count denominator; `shikari keys list` shows every identity). Re-run so preflight records keys ok/total per phase.\n\n", len(keys.Registry))
		return b.String()
	}
	for _, l := range ks.Lines {
		b.WriteString("- " + l + ".\n")
	}
	// NEXT150 pin: fresh keys 0 par degraded naam report me
	// har baar (preflight line ke saath, uski jagah nahi).
	for _, l := range ks.Lines {
		if strings.HasPrefix(l, "keys 0/") {
			fmt.Fprintf(&b, "- degraded: keys 0/%d ok — key-dependent tools degraded/keyless named per row above; add keys in your own terminal with `shikari keys add <id>` (masked TTY, live validate, last-4 only), never in chat.\n", len(keys.Registry))
			break
		}
	}
	// NEXT24: preflight rows are the subset this phase needed
	// (e.g. hunt 0/2), while doctor/setup count stored keys
	// against the full registry (0 of 14). Name both
	// denominators so the two true numbers do not read as a
	// contradiction.
	fmt.Fprintf(&b, "- Registry total: %d identities -- doctor/setup report the stored count against this total; the preflight rows above are only the credentials this phase needed (a subset). `shikari keys list` shows every identity and its status.\n", len(keys.Registry))
	if len(ks.Affected) > 0 {
		fmt.Fprintf(&b, "- cannot-run:api-key / key-degraded rows (%d distinct tool+credential): %s. Add keys with `shikari keys add <id>` (live-tested) and re-run; until then those tools ran degraded/keyless or not at all, named per registry row.\n",
			len(ks.Affected), strings.Join(ks.Affected, "; "))
	}
	b.WriteString("\n")
	return b.String()
}

// lunaReasonLine names WHY Luna/AI is off (or on with zero
// decisions), from config state + env presence (name only,
// never a value). "AI OFF" alone was the 0.160 gap.
func lunaReasonLine(m *bundleModel) string {
	enabled, state := aiConfigState()
	if m.RunDir != "" {
		if e2, s2 := aiConfigStateAt(filepath.Join(m.RunDir, "config", "ai.yaml")); e2 || !strings.Contains(s2, "not found") {
			enabled, state = e2, s2
		}
	}
	keyPresent := strings.TrimSpace(os.Getenv("SHIKARI_AI_API_KEY")) != ""
	keyWord := "SHIKARI_AI_API_KEY absent"
	if keyPresent {
		keyWord = "SHIKARI_AI_API_KEY present (value never recorded)"
	}
	model := m.AIModel
	if model == "" {
		model = strings.TrimSpace(os.Getenv("SHIKARI_AI_MODEL"))
	}
	if model == "" {
		model = "no model configured"
	}
	if m.AIEnabled || enabled {
		return fmt.Sprintf("Luna/AI: ON per config (%s; %s; model %s); AI decisions %d, AI cards %d -- zero decisions means the advisory lane produced nothing this run, deterministic engine results stand alone.",
			state, keyWord, model, m.AISummary.Decisions, m.AISummary.Cards)
	}
	return fmt.Sprintf("%s -- Luna/AI: OFF -- %s; %s; model %s. Luna advisory rows are cannot-run:luna until AI is enabled in config/ai.yaml with a key; the deterministic engine ran without it and nothing here is AI-claimed.",
		lunaOffLine(), state, keyWord, model)
}

// ---------------------------------------------------------------------------
// Subdomain discovered-not-routed + endpoint distinct paths

type subdomainSummary struct {
	Recorded bool
	Parsed   map[string]int // tool -> parsed names
	Routed   int
	InScope  int
	Scope    string // scope.yaml in_scope entries, verbatim-ish
}

var subdomainTools = map[string]bool{
	"subfinder": true, "alterx": true, "gotator": true,
	"github-subdomains": true, "gitlab-subdomains": true,
	"amass": true, "chaos": true, "cloudlist": true,
	"sublist3r": true, "assetfinder": true, "findomain": true,
}

func loadSubdomainSummary(runDir string) subdomainSummary {
	s := subdomainSummary{Parsed: map[string]int{}}
	var assets struct {
		Funnels map[string]struct {
			Parsed  int `json:"parsed"`
			InScope int `json:"in_scope"`
			Routed  int `json:"routed"`
		} `json:"funnels"`
	}
	for _, cand := range []string{
		filepath.Join(runDir, "discovery", "assets.json"),
		filepath.Join(runDir, "assets.json"),
	} {
		if readJSONFile(cand, &assets) {
			break
		}
	}
	for tool, f := range assets.Funnels {
		if !subdomainTools[strings.ToLower(tool)] || f.Parsed == 0 {
			continue
		}
		s.Recorded = true
		s.Parsed[tool] = f.Parsed
		s.Routed += f.Routed
		s.InScope += f.InScope
	}
	// Scope entries verbatim (exact-apex vs wildcard decides
	// whether discovered names were ever huntable).
	if data, err := os.ReadFile(filepath.Join(runDir, "config", "scope.yaml")); err == nil {
		inScope := false
		var entries []string
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "in_scope:") {
				inScope = true
				rest := strings.TrimSpace(strings.TrimPrefix(t, "in_scope:"))
				if rest != "" && rest != "[]" {
					entries = append(entries, strings.Trim(rest, "[]"))
				}
				continue
			}
			if inScope {
				if strings.HasPrefix(t, "- ") {
					entries = append(entries, strings.TrimSpace(strings.TrimPrefix(t, "- ")))
					continue
				}
				if t != "" && !strings.HasPrefix(t, "#") {
					break
				}
			}
		}
		s.Scope = strings.Join(entries, ", ")
	}
	return s
}

func (s subdomainSummary) parsedTotal() int {
	n := 0
	for _, v := range s.Parsed {
		n += v
	}
	return n
}

// warnLine is the headline WARN when names were discovered
// but none routed (exact-apex scope). "" when routed or none.
func (s subdomainSummary) warnLine() string {
	if !s.Recorded || s.parsedTotal() == 0 || s.Routed > 0 {
		return ""
	}
	tools := make([]string, 0, len(s.Parsed))
	for t := range s.Parsed {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	var parts []string
	for _, t := range tools {
		parts = append(parts, fmt.Sprintf("%s %d", t, s.Parsed[t]))
	}
	scope := s.Scope
	if scope == "" {
		scope = "not-recorded"
	}
	return fmt.Sprintf("WARN subdomain surface discovered-not-routed: %s parsed name(s) (%s; per-tool counts overlap, not a distinct-host total), in-scope %d, routed %d -- scope in_scope=[%s] is exact-host, so discovered subdomains were NOT tested. Widen scope.yaml only if the program scope really covers them; until then subdomain coverage is 0, named here, not hidden in host-queue counts.",
		fmt.Sprint(s.parsedTotal()), strings.Join(parts, ", "), s.InScope, s.Routed, scope)
}

// distinctEndpointPaths folds inventory rows to distinct
// host+path ("" path == "/", trailing-colon artefact paths
// folded to the real path and named). Returns distinct
// count, sorted distinct paths, raw row count.
func distinctEndpointPaths(raw []json.RawMessage) (int, []string) {
	seen := map[string]bool{}
	paths := map[string]bool{}
	for idx, r := range raw {
		var ep struct {
			URL       string `json:"url"`
			Path      string `json:"path"`
			Subdomain string `json:"subdomain"`
			Method    string `json:"method"`
		}
		if json.Unmarshal(r, &ep) != nil {
			continue
		}
		host, path := ep.Subdomain, ep.Path
		if ep.URL != "" {
			if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
				host = u.Host
				path = u.Path
			}
		}
		path = strings.TrimSuffix(path, ":") // H42 colon artefact
		if host == "" && path == "" && ep.URL == "" {
			// Unknown row: cannot dedup what has no identity.
			seen[fmt.Sprintf("unknown-row-%d", idx)] = true
			continue
		}
		if path == "" {
			path = "/"
		}
		key := strings.ToLower(host) + path
		if !seen[key] {
			seen[key] = true
			paths[path] = true
		}
	}
	var out []string
	for p := range paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return len(seen), out
}

// ---------------------------------------------------------------------------
// Manual 34 vs 38 reconciliation

// manualAccountingCounts reads multiflow-accounting.jsonl:
// distinct flows whose accounting state is manual, plus the
// census flows classified under another state (named), so
// census 38 vs accounting 34 reconciles in the report.
func manualAccountingCounts(runDir string) (manualDistinct int, otherStates map[string]int, recorded bool) {
	otherStates = map[string]int{}
	data, ok := readRunOrJournalBytes(runDir, "multiflow-accounting.jsonl")
	if !ok {
		return 0, otherStates, false
	}
	latest := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r struct {
			FlowID string `json:"flow_id"`
			State  string `json:"state"`
		}
		if json.Unmarshal([]byte(line), &r) == nil && r.FlowID != "" {
			latest[r.FlowID] = r.State
		}
	}
	if len(latest) == 0 {
		return 0, otherStates, false
	}
	// Census manual flow IDs from the seed registry.
	census := map[string]bool{}
	for _, e := range manualCensusEntries() {
		census[e] = true
	}
	for id, st := range latest {
		if st == "manual" {
			manualDistinct++
		} else if census[id] {
			otherStates[st]++
		}
	}
	return manualDistinct, otherStates, true
}

func manualReconcileLine(m *bundleModel) string {
	man := m.Manual
	if man.Flows == 0 {
		man = manualCensus()
	}
	if m.RunDir == "" {
		return ""
	}
	acct, other, recorded := manualAccountingCounts(m.RunDir)
	if !recorded {
		return "- Manual reconcile: multiflow-accounting.jsonl not-recorded; census count above is the seed census only, accounting-state split unproven.\n"
	}
	otherN := 0
	for _, n := range other {
		otherN += n
	}
	return fmt.Sprintf("- Manual reconcile: seed census %d distinct manual flow(s) = multiflow-accounting state=manual %d distinct + %d census flow(s) classified under another accounting state (%s). Both numbers are the same flows; the census is the denominator, accounting state is per-checkpoint classification.\n",
		man.Flows, acct, otherN, sortedCountPairs(other))
}

// ---------------------------------------------------------------------------
// Registry truth pass + scorecard reconciliation (one source)

var hunterIDPrefixRe = regexp.MustCompile(`(?i)^(h\d+|bc\d+|psw\d+)[_-]`)

// injClassRow is the registry row owning each payload-step
// injection class module (inj_<class> / post_inj_<class> /
// ws_inj_<class>). The deep payload runners are not hunters
// themselves; their candidates belong to the bug-class row
// the same way bc_<slug>/psw_<slug> candidates do. NEXT19:
// without this, baseline lab findings inj_sqli/inj_nosql/
// inj_ldap/inj_ssi/inj_xpath (5 confirmed rows) attributed
// to NO registry row and registry confirmed summed 10
// against 17 finding rows in the same bundle.
var injClassRow = map[string]string{
	"sqli":  "PSW01", // only SQLi row (sql-injection-blind)
	"ssti":  "PSW10", // ssti-variants
	"ldap":  "BC28",  // ldap-injection
	"nosql": "BC31",  // nosql-injection
	"ssi":   "BC37",  // server-side-include-injection
	"xpath": "BC42",  // xpath-injection
	"hpp":   "BC20",  // http-parameter-pollution
}

// candidateRowKey maps a candidate module to its registry row
// ID: h42_specdrift -> H42, bc_<slug> -> BCxx, tools_x -> x.
// NEXT19 aliases (each proven unattributed in the NEXT18 lab
// bundle): transport prefixes post_/ws_ strip first
// (post_inj_sqli, ws_h16_payload), a01_access -> H01 (the
// BOLA module's candidate name; registry slug is a01),
// inj_<class> -> class row above, psw_<slug> -> PSWxx via
// canonical slug lookup (psw_information-disclosure never
// matched, so PSW rows kept pre-truth counts whose
// candidates semantics differed from truth-pass rows).
// A module with no row (a05_config: no hunter row exists)
// returns itself; registryTruthPass names it unmapped
// instead of silently dropping its candidates.
func candidateRowKey(module string) string {
	mod := strings.TrimSpace(module)
	low := strings.ToLower(mod)
	for strings.HasPrefix(low, "post_") || strings.HasPrefix(low, "ws_") {
		mod = mod[strings.Index(mod, "_")+1:]
		low = strings.ToLower(mod)
	}
	if low == "a01_access" {
		return "H01"
	}
	if strings.HasPrefix(low, "inj_") {
		if row, ok := injClassRow[strings.TrimPrefix(low, "inj_")]; ok {
			return row
		}
		return mod
	}
	if m := hunterIDPrefixRe.FindStringSubmatch(mod); m != nil {
		return strings.ToUpper(m[1])
	}
	canon := canonicalModuleIdentity(mod)
	if strings.HasPrefix(canon, "tools_") {
		return strings.TrimPrefix(canon, "tools_")
	}
	return canon
}

// unmappedCandidateNote renders the NEXT19 unattributed
// candidate modules (distinct candidate IDs per module,
// deduped in registryTruthPass) for the coverage line.
// Empty when every candidate module maps to a registry row.
func unmappedCandidateNote(m *bundleModel) string {
	if m == nil || len(m.UnmappedCandidateModules) == 0 {
		return ""
	}
	mods := make([]string, 0, len(m.UnmappedCandidateModules))
	total := 0
	for mod, n := range m.UnmappedCandidateModules {
		mods = append(mods, mod)
		total += n
	}
	sort.Strings(mods)
	parts := make([]string, 0, len(mods))
	for _, mod := range mods {
		parts = append(parts, fmt.Sprintf("%s %d", mod, m.UnmappedCandidateModules[mod]))
	}
	return fmt.Sprintf(" | registry-unmapped candidates: %d distinct candidate(s) from module(s) with no registry row (%s) -- counted in candidate universe, attributed to no row, not coverage for any hunter/tool", total, strings.Join(parts, ", "))
}

// registryTruthPass fixes row labels the journal rank system
// got wrong, using run-dir records. Runs before scorecard
// reconciliation, coverage holes and every renderer.
func registryTruthPass(m *bundleModel) {
	if m == nil {
		return
	}
	// Candidate attribution: total produced per row across ALL
	// partitions (rejected/needs-review included), distinct
	// by candidate ID. Sum over rows == candidate universe
	// for mapped modules (0.160 summed 1 of 6).
	type counts struct{ total, confirmed, rejected int }
	byKey := map[string]*counts{}
	seen := map[string]bool{}
	// NEXT19: candidate modules mapping to no registry row
	// (a05_config has no hunter row) were silently dropped
	// from every row count. Name them on the model so the
	// coverage line + counts carry the unattributed total;
	// inventing an owner row would be a fake attribution.
	rowIDs := map[string]bool{}
	for _, r := range m.Registry {
		rowIDs[strings.ToLower(r.ID)] = true
	}
	unmapped := map[string]int{}
	add := func(rows []bundleFinding, kind string) {
		for _, r := range rows {
			key := strings.ToLower(candidateRowKey(r.Module))
			idKey := key + "|" + r.ID
			if r.ID != "" && seen[idKey] {
				continue
			}
			seen[idKey] = true
			if !rowIDs[key] {
				unmapped[r.Module]++
				continue
			}
			c := byKey[key]
			if c == nil {
				c = &counts{}
				byKey[key] = c
			}
			c.total++
			if kind == "confirmed" {
				c.confirmed++
			}
			if kind == "rejected" {
				c.rejected++
			}
		}
	}
	add(m.Findings, "confirmed")
	add(m.Candidates, "candidate")
	add(m.NeedsReview, "needs-review")
	add(m.Rejected, "rejected")
	m.UnmappedCandidateModules = unmapped

	// Auth truth: live sessions 0 => auth-dependent hunters
	// with runs=0 / generic reason are blocked:session, never
	// ran-clean (H01 BOLA, H16 client-side in 0.160).
	liveSessions := -1
	if m.RunDir != "" {
		var auth struct {
			LiveSessions int `json:"live_sessions"`
		}
		if readJSONFile(filepath.Join(m.RunDir, "auth-surface.json"), &auth) {
			liveSessions = auth.LiveSessions
		}
	}
	// JS corpus truth for getJS/subjs.
	jsChunks := -1
	if m.RunDir != "" {
		var corpus struct {
			Total int `json:"total"`
		}
		if readJSONFile(filepath.Join(m.RunDir, "js-corpus.json"), &corpus) {
			jsChunks = corpus.Total
		}
	}
	subjsDegraded := false
	for _, r := range m.Registry {
		if strings.EqualFold(r.ID, "subjs") && r.Status != "ran" {
			subjsDegraded = true
		}
	}

	for i := range m.Registry {
		r := &m.Registry[i]
		if c := byKey[strings.ToLower(r.ID)]; c != nil {
			r.Candidates = c.total
			r.Confirmed = c.confirmed
			r.Rejected = c.rejected
			if r.Status != "ran" && c.total > 0 && r.Kind == "tool" {
				// A tool that produced a candidate demonstrably
				// ran (nikto DNS-error candidate): never
				// "version probe only / skipped" (0.160 label).
				r.Status = "ran"
				r.Reason = fmt.Sprintf("ran and produced %d candidate(s) (candidate-attributed, see candidate rows); %s", c.total, r.Reason)
				if r.Runs < 1 {
					// NEXT122: candidate row hi producing
					// invocation ka saboot, runs wahi 1.
					r.Runs = 1
				}
			}
		}
		// Inconclusive hunters: reason says no verdict, status
		// must not say ran (also normalised at journal fold;
		// this catches scorecard-evidence rows).
		if r.Kind == "hunter" && r.Status == "ran" {
			if st := normalizeHunterRowState(r.Status, r.Reason); st != r.Status {
				r.Status = st
			}
		}
		if liveSessions == 0 && (r.ID == "H01" || r.ID == "H16") && r.Candidates == 0 {
			r.Status = "blocked:session"
			r.Reason = "blocked:session -- no live test-account session (auth-surface.json live_sessions=0); authenticated/IDOR surface NOT tested, 0 candidates here is not a clean verdict. " + r.Reason
		}
		if strings.EqualFold(r.ID, "getJS") && strings.Contains(strings.ToLower(r.Reason), "already supplied") &&
			(jsChunks == 0 || subjsDegraded) {
			r.Status = "skipped"
			r.Reason = fmt.Sprintf("skipped: subjs supplied NO JS corpus (js-corpus total %d, subjs not ran-clean), so getJS fallback was wrongly skipped and JS surface is NOT covered -- corpus-supplied claim was false", jsChunks)
		}
		// Generic journal-present reason on a ran tool: name
		// the evidence gap instead of implying a clean scan.
		if r.Status == "ran" && strings.HasPrefix(r.Reason, "journal record present") {
			r.Reason = "ran: journal record present but no parsed/output summary recorded for this row (evidence gap named; read journal/artifacts raw output before claiming coverage)"
		}
		// H09-class mislabel: DNS/transport failure is not
		// tool-missing. Named state derives from reason in
		// stamp below; fix the reason prefix so keyword
		// classification cannot pick tool-missing.
		low := strings.ToLower(r.Reason)
		if strings.Contains(low, "no such host") || strings.Contains(low, "dns resolve") {
			if !strings.Contains(low, "target-unreachable") {
				r.Reason = "target-unreachable (DNS): " + r.Reason
			}
			if r.Status == "ran" && r.Candidates == 0 {
				r.Status = "degraded-empty"
			}
		}
		if r.Status == "ran" && r.Runs == 0 {
			// NEXT122 antim guard: scorecard/candidate
			// evidence se ran bani row bina journal
			// invocation record ke runs=0 nahi padhegi --
			// producing invocation ka saboot candidate/
			// scorecard record hai, runs wahi 1 gin-ta hai
			// aur wajah me named hai. Bundle assertion
			// ran+runs=0 par fail karta hai.
			r.Runs = 1
			r.Reason += " (runs=1 attributed: producing invocation ka saboot candidate/scorecard record hai, alag journal invocation record nahi mila)"
		}
		stampRegistryRowClass(r, r.Class)
		if strings.Contains(strings.ToLower(r.Reason), "target-unreachable") {
			r.NamedState = "cannot-run:target-unreachable"
			r.NextAction = "Target did not resolve/answer during this run -- re-run when DNS/target is up; this row measured nothing and is not clean."
		}
		if strings.EqualFold(r.ID, "getJS") && strings.Contains(r.Reason, "wrongly skipped") {
			r.NamedState = "cannot-run:no-surface"
			r.NextAction = "Re-run discover so getJS fallback actually runs when subjs yields 0 JS URLs; JS corpus coverage is 0 until then."
		}
	}
}

// reconcileScorecardFromRegistry makes the registry the ONE
// source: every scorecard row that maps to a registry row
// takes its status/reason/counts/evaluation from there, and
// every registry hunter gets a scorecard row. Mismatch after
// this pass is asserted 0 at bundle generation.
func reconcileScorecardFromRegistry(m *bundleModel) {
	if m == nil {
		return
	}
	byID := map[string]*registryRow{}
	for i := range m.Registry {
		byID[strings.ToLower(m.Registry[i].ID)] = &m.Registry[i]
	}
	seen := map[string]bool{}
	for i := range m.Scorecard {
		s := &m.Scorecard[i]
		key := strings.ToLower(candidateRowKey(s.Module))
		r := byID[key]
		if r == nil {
			continue
		}
		seen[key] = true
		applyRegistryToScore(s, r)
	}
	for i := range m.Registry {
		r := &m.Registry[i]
		if r.Kind != "hunter" || seen[strings.ToLower(r.ID)] {
			continue
		}
		s := hunterScore{Module: r.ID}
		applyRegistryToScore(&s, r)
		m.Scorecard = append(m.Scorecard, s)
	}
	sort.Slice(m.Scorecard, func(i, j int) bool { return m.Scorecard[i].Module < m.Scorecard[j].Module })
}

func applyRegistryToScore(s *hunterScore, r *registryRow) {
	// Scorecard vocabulary: ran renders done (state column
	// shows done (ran)); every other registry status verbatim
	// so starved/blocked can never read done.
	s.Status = r.Status
	if s.Status == "ran" {
		s.Status = "done"
	}
	s.Reason = r.Reason
	s.Candidates = r.Candidates
	s.Confirmed = r.Confirmed
	s.Rejected = r.Rejected
	switch {
	case r.Confirmed > 0:
		s.Evaluation = fmt.Sprintf("Productive: %d confirmed finding(s) from %d distinct candidate(s); evidence held up under validation.", r.Confirmed, r.Candidates)
	case r.Status == "ran" && r.Candidates > 0:
		s.Evaluation = fmt.Sprintf("Ran and produced %d distinct candidate(s), none confirmed (rejected/needs-review partitions carry the verdicts). Candidates are not findings.", r.Candidates)
	case r.Status == "ran":
		s.Evaluation = "Ran clean: registry record present, no candidates on the tested surface. Clean means nothing found here, not proof of absence everywhere."
	case strings.HasPrefix(r.Status, "starved"):
		s.Evaluation = "Starved: no surface to probe in this run (see reason) -- NOT ran, NOT clean. Coverage hole until surface exists."
		s.Fix = r.NextAction
	case r.Status == "degraded:partial":
		// NEXT17: alternate arm only, primary not tested.
		s.Evaluation = "Degraded partial: alternate arm consumed real input, primary flow not tested (see reason) -- NOT ran-clean, coverage gap until the named action unblocks the primary."
		s.Fix = r.NextAction
	case r.Status == "degraded-empty" || strings.HasPrefix(r.Status, "degraded"):
		s.Evaluation = "Degraded: ran but delivered no usable answer / inconclusive (see reason) -- not proof of a clean scan."
		s.Fix = r.NextAction
	default:
		s.Evaluation = "Did not complete: " + r.Status + ". Coverage gap until the fix below is applied and it re-runs."
		s.Fix = r.NextAction
	}
	if s.Status == "ran" {
		s.Fix = ""
	}
}

// scorecardRegistryMismatches counts distinct scorecard rows
// whose status disagrees with the registry row of record.
func scorecardRegistryMismatches(m *bundleModel) int {
	byID := map[string]string{}
	for _, r := range m.Registry {
		byID[strings.ToLower(r.ID)] = r.Status
	}
	n := 0
	for _, s := range m.Scorecard {
		got := s.Status
		if got == "done" {
			got = "ran"
		}
		if st, ok := byID[strings.ToLower(candidateRowKey(s.Module))]; ok && st != got {
			n++
		}
	}
	return n
}

// coverageHoleStatuses: every non-ran, non-NA registry state
// is a coverage hole (starved + blocked:* included -- the
// 0.160 holes=95 excluded 35 starved).
func isCoverageHoleStatus(status string) bool {
	switch status {
	case "ran", "not-applicable":
		return false
	}
	return true
}

// manualCensusEntries returns census manual flow IDs.
func manualCensusEntries() []string {
	var out []string
	for _, e := range tools.ManualPanelEntries(tools.SeedFlowRegistry()) {
		out = append(out, e.Flow.ID)
	}
	return out
}

// ---------------------------------------------------------------------------
// Tool output visibility (TOOL-OUTPUT.md, 24 Dec 2026): output
// bundle me tha par report.md/PDF me saaf nahi -- generic
// run-journal link, excerpt nahi. Har tool row ab capped
// excerpt (ya named no-output wajah) + raw/chapter direct
// link deta hai; bina-toolrun tool ka status file banta hai.

func cappedOutputExcerpt(s string, cap int) string {
	s = strings.Join(strings.Fields(redactBundleText(s)), " ")
	if len(s) > cap {
		// Rune-safe cap: a byte slice split multi-byte
		// tool output into invalid UTF-8 in report.md/PDF.
		r := []rune(s)
		if len(r) > cap {
			r = r[:cap]
		}
		s = string(r) + "...[capped, full output in raw file]"
	}
	return s
}

// toolOutputExcerpt returns the latest captured output
// excerpt for a registry row, or a named no-output wajah.
// hasRun=false means no toolrun record exists at all.
func toolOutputExcerpt(m *bundleModel, r registryRow) (string, bool) {
	if m.Journal != nil {
		var best *journalRecord
		for i := range m.Journal.Records {
			rec := &m.Journal.Records[i]
			if rec.Kind != "tool" {
				continue
			}
			if strings.EqualFold(canonicalToolName(rec.Name), canonicalToolName(r.ID)) ||
				strings.EqualFold(rec.Name, r.ID) {
				best = rec
			}
		}
		if best != nil {
			if ex := cappedOutputExcerpt(best.StdoutExcerpt, 240); ex != "" {
				return ex, true
			}
			if ex := cappedOutputExcerpt(best.StderrExcerpt, 240); ex != "" {
				return "[stderr] " + ex, true
			}
			if ex := cappedOutputExcerpt(best.ScopeContext, 240); ex != "" {
				return "[summary] " + ex, true
			}
			return fmt.Sprintf("[no output captured: status=%s exit=%s stdout_bytes=%d reason=%s]",
				best.Status, exitStr(best), best.StdoutBytes,
				cappedOutputExcerpt(firstNonEmpty(best.Reason, r.Reason), 160)), true
		}
	}
	return fmt.Sprintf("[no run record: output nahi hai -- status=%s wajah=%s; status file raw/%s/status.txt]",
		r.Status, cappedOutputExcerpt(r.Reason, 160), slugify(canonicalToolName(r.ID))), false
}

func exitStr(r *journalRecord) string {
	if r.ExitCode == nil {
		return "n/a"
	}
	return fmt.Sprint(*r.ExitCode)
}

// toolOutputLinks is the direct raw + chapter link pair for
// a registry row (bundle-relative, asserted to exist).
func toolOutputLinks(r registryRow) string {
	slug := slugify(canonicalToolName(r.ID))
	if r.Kind == "hunter" {
		return fmt.Sprintf("[chapter](chapters/hunter-%s.html) [raw stdout](raw/%s/stdout.txt) [status](raw/%s/status.txt)",
			slug, slug, slug)
	}
	return fmt.Sprintf("[raw stdout](raw/%s/stdout.txt) [status](raw/%s/status.txt) [chapter](chapters/tool-%s.html)",
		slug, slug, slug)
}
