// Package tui is the SHIKARI Bubble Tea terminal UI (plan/40).
//
// It renders the scan outputs of a directory (inventory.json,
// candidates.json, findings.json, coverage.json, graph.json,
// auto-summary.json, checkpoints.jsonl) as an interactive dashboard,
// a live scan view, and an init wizard. Missing files mean "not
// scanned yet" — never a crash. The package never sends requests
// itself; it only reads files the CLI wrote.
package tui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/runlock"
	"shikari/discovery"
)

// CheckpointEvent is one line of checkpoints.jsonl.
type CheckpointEvent struct {
	Seq    int    `json:"seq"`
	TS     string `json:"ts"`
	Step   string `json:"step"`
	Item   string `json:"item"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// RejectedEntry is one row of rejected.json.
type RejectedEntry struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Summary is everything the dashboard shows for one scan dir.
type Summary struct {
	Dir            string
	Target         string
	Scanned        bool // inventory.json present and parsed
	Endpoints      int
	EndpointsTotal int // inventory rows incl. static assets (headline Endpoints excludes them)
	Candidates     int // candidate universe (candidates.json rows)
	// CandidatesUnconfirmed is the distinct partition:
	// universe minus confirmed minus rejected (NEXT27-FE).
	CandidatesUnconfirmed int
	Confirmed             int
	Rejected              int
	Params                int
	Forms                 int
	RolesMeasured         int
	ToolsRun              int
	ToolsMissing          int
	GraphNodes            int
	GraphEdges            int
	PerHunter             map[string]int // candidates per module
	Findings              []core.Candidate
	CandidatesArr         []core.Candidate
	RejectedArr           []RejectedEntry
	Checkpoints           []CheckpointEvent
	AutoTargets           int // auto-summary.json target count, -1 when absent
	AutoDone              int // auto targets done
	AutoFailed            int
	CoverageNote          string
	Strategy              StrategySummary // strategy.json, when present (Phase C C4)
	// Resilience Phase C (C2, §1.6): the proxy snapshot
	// from proxy-stats.json, when a pool ran. ProxyOK is
	// false when no pool was configured (quiet-when-zero).
	Proxy   proxySnapshot
	ProxyOK bool
	// NEXT24: the hunt process died mid-run (.running names a
	// dead pid). Phase/tool "running" checkpoint rows then
	// read "interrupted", never live. RunDeadPID names it.
	RunDead    bool
	RunDeadPID int
	// NEXT27-FE exchange truth from exchanges.jsonl: total
	// captured, answered (HTTP status > 0), transport-error.
	// Exchanges > 0 with 0 answered is NOT PROBED — the
	// target never answered, so confirmed 0 is not clean.
	Exchanges         int
	ExchangesAnswered int
	ExchangesError    int
}

// NotProbedLine is the unreachable truth banner, "" when the
// target answered at least once or no exchange was captured.
// Every finished/results surface shows it verbatim so a
// DNS-fail hunt can never read as a clean 0-bug result.
func (s Summary) NotProbedLine() string {
	if s.Exchanges == 0 || s.ExchangesAnswered > 0 {
		return ""
	}
	return fmt.Sprintf("NOT PROBED — target unreachable: %d exchange(s), 0 answered, %d transport error(s); confirmed 0 is NOT a clean result",
		s.Exchanges, s.ExchangesError)
}

// TargetNotAnsweringLine is the mid-run form: enough
// exchanges failed with zero answers that the user should
// know now, not at the finished screen. Threshold keeps a
// slow first response from crying wolf.
func (s Summary) TargetNotAnsweringLine() string {
	if s.Exchanges < 20 || s.ExchangesAnswered > 0 {
		return ""
	}
	return fmt.Sprintf("TARGET NOT ANSWERING — %d exchange(s) so far, 0 answered; this hunt is heading for NOT PROBED, not a clean result",
		s.Exchanges)
}

// strategyAuditEntry mirrors one record of strategy.json —
// the audit trail core/strategy writes (its record type is
// unexported, so the TUI reads the file, it does not import
// the writer). Only the fields the summary + live rebuild
// need are carried; unknown fields are ignored.
type strategyAuditEntry struct {
	Tool            string   `json:"tool"`
	Variants        []string `json:"variants"`
	Seed            string   `json:"seed"`
	HistoryUsed     bool     `json:"history_used"`
	HistorySource   string   `json:"history_source,omitempty"`
	Outcome         string   `json:"outcome,omitempty"`
	ValidateOutcome string   `json:"validate_outcome,omitempty"`
	BudgetUsed      int      `json:"budget_used,omitempty"`
	Budget          int      `json:"budget,omitempty"`
	RecordedUTC     string   `json:"recorded_utc,omitempty"`
	// Resilience Phase B/C: the WAF classification that
	// triggered this invocation's bypass and how many bypass
	// attempts the run had spent (strategy.json fields
	// waf_signal / bypass_attempts).
	WAFSignal      string `json:"waf_signal,omitempty"`
	BypassAttempts int    `json:"bypass_attempts,omitempty"`
}

// StrategyEntry is one tool's latest strategy record, for the
// finished summary: the strategy used, its final outcome (the
// validate verdict wins over the tool-time outcome), and how
// many of the tool's records used history.
type StrategyEntry struct {
	Tool             string
	Variants         []string
	Seed             string
	Outcome          string // final outcome: validate_outcome when set, else outcome
	HistoryUsed      bool   // the latest record used history
	HistorySource    string
	BudgetUsed       int
	Budget           int
	HistoryUsedCount int // records for this tool with history_used=true
}

// StrategySummary is the finished-run strategy section: one
// entry per tool (latest record each, sorted by tool) plus
// totals over every record in strategy.json.
type StrategySummary struct {
	Entries     []StrategyEntry
	Order       []string // tool names in first-seen (selection) order from strategy.json
	Selections  int      // records in strategy.json
	Confirmed   int      // final outcome confirmed
	Empty       int      // final outcome empty
	Rejected    int      // final outcome rejected
	HistoryUsed int      // records with history_used=true
}

// readStrategyAudit reads <dir>/strategy.json (nil when the
// file is absent or malformed — a missing audit trail means
// "no strategy ran", never a crash). Records keep file order:
// the audit trail is append-only, so the last record per tool
// is the latest selection.
func readStrategyAudit(dir string) []strategyAuditEntry {
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		return nil
	}
	var recs []strategyAuditEntry
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil
	}
	return recs
}

// loadStrategySummary builds the finished-summary strategy
// section from the audit trail: one entry per tool (latest
// record), totals over all records. The final outcome is the
// validate verdict when one exists, else the tool-time
// outcome.
func loadStrategySummary(dir string) StrategySummary {
	recs := readStrategyAudit(dir)
	if len(recs) == 0 {
		return StrategySummary{}
	}
	sum := StrategySummary{Selections: len(recs)}
	byTool := map[string]*StrategyEntry{}
	var order []string
	finalOutcome := func(r strategyAuditEntry) string {
		if r.ValidateOutcome != "" {
			return r.ValidateOutcome
		}
		return r.Outcome
	}
	for _, r := range recs {
		if r.HistoryUsed {
			sum.HistoryUsed++
		}
		switch finalOutcome(r) {
		case "confirmed":
			sum.Confirmed++
		case "empty":
			sum.Empty++
		case "rejected":
			sum.Rejected++
		}
		e, ok := byTool[r.Tool]
		if !ok {
			e = &StrategyEntry{Tool: r.Tool}
			byTool[r.Tool] = e
			order = append(order, r.Tool)
		}
		e.Variants = append([]string{}, r.Variants...)
		e.Seed = r.Seed
		e.Outcome = finalOutcome(r)
		e.HistoryUsed = r.HistoryUsed
		e.HistorySource = r.HistorySource
		e.BudgetUsed = r.BudgetUsed
		e.Budget = r.Budget
		if r.HistoryUsed {
			e.HistoryUsedCount++
		}
	}
	// Selection order is first-seen order: the audit trail
	// is append-only, so file order is the order tools were
	// picked. Entries stay sorted by tool; Order keeps the
	// plan order (flow_plan.go).
	sum.Order = append([]string{}, order...)
	sort.Strings(order)
	for _, tool := range order {
		sum.Entries = append(sum.Entries, *byTool[tool])
	}
	return sum
}

// LoadSummary reads the scan outputs under dir. Missing or
// unparsable files count as zero / "not scanned yet".
func LoadSummary(dir string) Summary {
	s := Summary{Dir: dir, PerHunter: map[string]int{}, AutoTargets: -1}
	if live, pid := runlock.Liveness(dir); live == "interrupted" {
		s.RunDead, s.RunDeadPID = true, pid
	}
	read := func(name string, v any) bool {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return false
		}
		return json.Unmarshal(data, v) == nil
	}
	var inv struct {
		Target    string `json:"target"`
		Endpoints []struct {
			Params []string `json:"params"`
			Forms  []any    `json:"forms"`
		} `json:"endpoints"`
	}
	if read("inventory.json", &inv) {
		s.Scanned = true
		s.Target = inv.Target
		// P0 (plan/82): the title is the session's declared
		// target from scope.yaml — the host the user confirmed —
		// not the inventory's target. A stale inventory from a
		// previous host must never make the title disagree with
		// the target this session is for.
		if sc, err := core.LoadScope(filepath.Join(dir, "config", "scope.yaml")); err == nil && strings.TrimSpace(sc.Target) != "" {
			s.Target = strings.ToLower(strings.TrimSpace(sc.Target))
		}
		s.Endpoints = len(inv.Endpoints)
		s.EndpointsTotal = len(inv.Endpoints)
		// Plan/82c: the headline endpoint count excludes static
		// assets (plan/50) — the report counts 30 on the twin
		// (33 inventory rows incl. 3 static .js). Use the same
		// EndpointCounts the report path uses; fall back to the
		// row count when the inventory cannot be loaded that way.
		if dinv, err := discovery.LoadInventory(dir); err == nil {
			if nonStatic, _, _ := dinv.EndpointCounts(); nonStatic > 0 {
				s.Endpoints = nonStatic
			}
		}
		for _, e := range inv.Endpoints {
			s.Params += len(e.Params)
			s.Forms += len(e.Forms)
		}
	}
	var cov struct {
		EndpointsFound int    `json:"endpoints_found"`
		ParamsFound    int    `json:"params_found"`
		FormsFound     int    `json:"forms_found"`
		RolesMeasured  int    `json:"roles_measured"`
		ToolsRun       int    `json:"tools_run"`
		ToolsMissing   int    `json:"tools_missing"`
		Skipped        string `json:"skipped,omitempty"`
	}
	coverageRead := read("coverage.json", &cov)
	if coverageRead {
		s.Params = cov.ParamsFound
		s.Forms = cov.FormsFound
		s.RolesMeasured = cov.RolesMeasured
		s.ToolsRun = cov.ToolsRun
		s.ToolsMissing = cov.ToolsMissing
		s.CoverageNote = cov.Skipped
		if s.Endpoints == 0 {
			s.Endpoints = cov.EndpointsFound
		}
	}
	if !coverageRead {
		// NEXT20-TUI: an error-finished hunt writes no
		// coverage.json, so results read "tools run 0,
		// missing 0" while tools clearly ran and others were
		// missing. Fall back to the run journal: distinct
		// tools that actually ran (done/failed) and the
		// named missing-tools list. Never invent counts.
		ran := map[string]bool{}
		if f, err := os.Open(filepath.Join(dir, "toolruns.jsonl")); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1024*1024), 1024*1024)
			for sc.Scan() {
				var row struct {
					Tool   string `json:"tool"`
					Status string `json:"status"`
				}
				if json.Unmarshal(sc.Bytes(), &row) == nil && row.Tool != "" &&
					(row.Status == "done" || row.Status == "failed") {
					ran[row.Tool] = true
				}
			}
			f.Close()
		}
		s.ToolsRun = len(ran)
		var missing []struct {
			Tool string `json:"tool"`
		}
		if data, err := os.ReadFile(filepath.Join(dir, "discovery", "missing-tools.json")); err == nil &&
			json.Unmarshal(data, &missing) == nil {
			seen := map[string]bool{}
			for _, m := range missing {
				if m.Tool != "" {
					seen[m.Tool] = true
				}
			}
			s.ToolsMissing = len(seen)
		}
	}
	var graph struct {
		Nodes []any `json:"nodes"`
		Edges []any `json:"edges"`
	}
	if read("graph.json", &graph) {
		s.GraphNodes = len(graph.Nodes)
		s.GraphEdges = len(graph.Edges)
	}
	var cands []core.Candidate
	if read("candidates.json", &cands) {
		s.CandidatesArr = cands
		s.Candidates = len(cands)
		for _, c := range cands {
			s.PerHunter[c.Module]++
		}
	}
	var findings []core.Candidate
	if read("findings.json", &findings) {
		// Plan/81: a findings file can hold stale rows that
		// label themselves "(candidate)" (the 14 EV-H16
		// reflected-input echoes). A labelled candidate is
		// NEVER a confirmed finding, whatever file it sits
		// in — demote it back to candidates here so no
		// surface (TUI, plain text, dashboard) can show it
		// as confirmed.
		confirmed, demoted := core.SplitConfirmed(findings)
		s.Findings = confirmed
		s.Confirmed = len(confirmed)
		if len(demoted) > 0 {
			seen := map[string]bool{}
			for _, c := range s.CandidatesArr {
				seen[c.ID] = true
			}
			for _, c := range demoted {
				if !seen[c.ID] {
					s.CandidatesArr = append(s.CandidatesArr, c)
					seen[c.ID] = true
				}
			}
			s.Candidates = len(s.CandidatesArr)
		}
	}
	var rejected []RejectedEntry
	if read("rejected.json", &rejected) {
		s.RejectedArr = rejected
		s.Rejected = len(rejected)
	}
	// NEXT27-FE distinct partitions: candidates.json is the
	// candidate UNIVERSE — confirmed and rejected rows are
	// subsets of it (lab twin: 28 universe = 2 confirmed +
	// 3 rejected + 23 unconfirmed). Results listed all three
	// files raw: 33 items, confirmed/rejected double-counted
	// as candidates too. Candidates/CandidatesArr keep
	// universe semantics (hunt-phase counts, validate/reject
	// actions); CandidatesUnconfirmed is the distinct
	// partition number every results surface shows.
	s.CandidatesUnconfirmed = s.Candidates
	if len(s.CandidatesArr) > 0 && (len(s.Findings) > 0 || len(s.RejectedArr) > 0) {
		decided := map[string]bool{}
		for _, f := range s.Findings {
			decided[f.ID] = true
		}
		for _, r := range s.RejectedArr {
			decided[r.ID] = true
		}
		n := 0
		for _, c := range s.CandidatesArr {
			if !decided[c.ID] {
				n++
			}
		}
		s.CandidatesUnconfirmed = n
	}
	var auto struct {
		Targets []struct {
			Status string `json:"status"`
		} `json:"targets"`
	}
	if read("auto-summary.json", &auto) {
		s.AutoTargets = len(auto.Targets)
		for _, t := range auto.Targets {
			switch t.Status {
			case "done":
				s.AutoDone++
			case "failed":
				s.AutoFailed++
			}
		}
	}
	// checkpoints.jsonl: read raw lines, skip corrupt ones.
	if f, err := os.Open(filepath.Join(dir, "checkpoints.jsonl")); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var ev CheckpointEvent
			if json.Unmarshal(line, &ev) == nil && ev.Step != "" {
				s.Checkpoints = append(s.Checkpoints, ev)
			}
		}
	}
	// NEXT27-FE: exchange truth (streamed, status/error only
	// — bodies never parsed here). Corrupt lines are skipped,
	// never invented into a count.
	if f, err := os.Open(filepath.Join(dir, "exchanges.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var ex struct {
				Status int    `json:"status"`
				Error  string `json:"error"`
			}
			if json.Unmarshal(line, &ex) != nil {
				continue
			}
			s.Exchanges++
			if ex.Status > 0 {
				s.ExchangesAnswered++
			}
			if ex.Error != "" {
				s.ExchangesError++
			}
		}
		f.Close()
	}
	// Brain v2 Phase C (C4, §7.3): the finished-summary
	// strategy section reads the audit trail, not the event
	// stream — strategy.json is the static record, and it
	// survives an events.jsonl reset.
	s.Strategy = loadStrategySummary(dir)
	// Resilience Phase C (C2, §1.6): the finished-summary
	// proxy section reads proxy-stats.json the same way —
	// absent when no pool ran (quiet-when-zero).
	s.Proxy, s.ProxyOK = proxySummary(dir)
	if s.Target == "" {
		// Fall back to scope.yaml target so the dashboard still
		// names the target before any discover run.
		if data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "target:") {
					s.Target = strings.TrimSpace(strings.TrimPrefix(line, "target:"))
				}
			}
		}
	}
	return s
}

// SortedHunterCounts returns "module: n" lines, most first.
func (s Summary) SortedHunterCounts() []string {
	type kv struct {
		k string
		v int
	}
	var rows []kv
	for k, v := range s.PerHunter {
		rows = append(rows, kv{k, v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].v != rows[j].v {
			return rows[i].v > rows[j].v
		}
		return rows[i].k < rows[j].k
	})
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, fmt.Sprintf("  %-22s %d", r.k, r.v))
	}
	return out
}

// PlainText renders the non-TTY dashboard summary: plain text,
// no escape codes, exit 0. Used when stdout is not a terminal.
func (s Summary) PlainText() string {
	var b strings.Builder
	b.WriteString("SHIKARI dashboard — " + s.Dir + "\n")
	if s.Target != "" {
		fmt.Fprintf(&b, "target: %s\n", s.Target)
	}
	if !s.Scanned {
		b.WriteString("status: not scanned yet (no inventory.json — run `shikari discover` first)\n")
	} else {
		fmt.Fprintf(&b, "status: scanned — %d endpoint(s)\n", s.Endpoints)
	}
	fmt.Fprintf(&b, "endpoints: %d  params: %d  forms: %d  roles measured: %d\n",
		s.Endpoints, s.Params, s.Forms, s.RolesMeasured)
	fmt.Fprintf(&b, "candidates: %d unconfirmed (%d universe)  confirmed findings: %d  rejected: %d\n",
		s.CandidatesUnconfirmed, s.Candidates, s.Confirmed, s.Rejected)
	if s.Exchanges > 0 {
		fmt.Fprintf(&b, "exchanges: %d  answered: %d  transport errors: %d\n",
			s.Exchanges, s.ExchangesAnswered, s.ExchangesError)
	}
	// NEXT27-FE: unreachable truth above every count reading.
	if line := s.NotProbedLine(); line != "" {
		b.WriteString("WARNING: " + line + "\n")
	}
	// Lane D: authenticated coverage hole, named in the summary
	// whenever the journal proves no live session ran.
	if banner := AuthCoverageBannerLine(s.Dir); banner != "" {
		b.WriteString("WARNING: " + banner + "\n")
	}
	fmt.Fprintf(&b, "graph: %d node(s), %d edge(s)  tools run: %d, missing: %d\n",
		s.GraphNodes, s.GraphEdges, s.ToolsRun, s.ToolsMissing)
	if s.AutoTargets >= 0 {
		fmt.Fprintf(&b, "auto: %d target(s), %d done, %d failed\n", s.AutoTargets, s.AutoDone, s.AutoFailed)
	}
	if len(s.PerHunter) > 0 {
		b.WriteString("per-hunter candidates:\n")
		for _, line := range s.SortedHunterCounts() {
			b.WriteString(line + "\n")
		}
	}
	if len(s.Checkpoints) > 0 {
		last := s.Checkpoints[len(s.Checkpoints)-1]
		fmt.Fprintf(&b, "checkpoints: %d event(s), last: %s/%s %s\n",
			len(s.Checkpoints), last.Step, last.Item, last.Status)
	}
	if len(s.Findings) > 0 {
		b.WriteString("confirmed findings:\n")
		for _, f := range s.Findings {
			fmt.Fprintf(&b, "  [%s] %s — %s (%s, %s)\n", f.Severity, f.ID, f.Title, f.Module, f.URL)
		}
	} else if len(s.CandidatesArr) > 0 {
		b.WriteString("candidates (not findings — run `shikari validate`):\n")
		for _, c := range s.CandidatesArr {
			fmt.Fprintf(&b, "  [%s] %s — %s (%s)\n", c.Severity, c.ID, c.Title, c.Module)
		}
	} else {
		b.WriteString("findings: none yet\n")
	}
	// Brain v2 Phase C (C4, §7.3): the finished-summary
	// strategy section — totals over every record in
	// strategy.json, then one line per tool (latest
	// selection). Absent when no strategy ran (a run
	// without an engine writes no strategy.json).
	if s.Strategy.Selections > 0 {
		fmt.Fprintf(&b, "strategy: %d selection(s) · %d confirmed · %d empty · %d rejected · history used: %d\n",
			s.Strategy.Selections, s.Strategy.Confirmed, s.Strategy.Empty, s.Strategy.Rejected, s.Strategy.HistoryUsed)
		for _, e := range s.Strategy.Entries {
			variants := strings.Join(e.Variants, "+")
			if variants == "" {
				variants = "baseline"
			}
			outcome := e.Outcome
			if outcome == "" {
				outcome = "pending"
			}
			fmt.Fprintf(&b, "  %s: %s (seed %s, %d/%d) — %s · history used %d\n",
				e.Tool, variants, e.Seed, e.BudgetUsed, e.Budget, outcome, e.HistoryUsedCount)
		}
	}
	// Resilience Phase C (C2, §1.6): the finished-summary
	// proxy section — totals plus one line per proxy.
	// Absent when no pool ran (a run without a proxy pool
	// writes no proxy-stats.json).
	if s.ProxyOK {
		p := s.Proxy
		active := p.Active
		if active == "" {
			active = "direct"
		}
		fmt.Fprintf(&b, "proxy: %d total · %d healthy · active %s · %d rotations · %d requests via proxy · %d direct\n",
			p.Total, p.Healthy, active, p.Rotations, p.Requests, p.Direct)
		for _, px := range p.Proxies {
			cool := "—"
			if !px.CoolUntil.IsZero() {
				cool = px.CoolUntil.Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "  %s: score %d · reqs %d · ok %d · 429s %d · fails %d · %s · cooling until %s\n",
				px.Host, px.Score, px.Requests, px.OK, px.Limited, px.Fails, px.Status, cool)
		}
	}
	return b.String()
}

// PlainSummary loads dir and returns its plain-text summary.
func PlainSummary(dir string) string {
	return LoadSummary(dir).PlainText()
}

// EvidenceNotes returns the redacted notes.md for a candidate's
// evidence dir, or "" when absent.
func EvidenceNotes(dir, id string) string {
	data, err := os.ReadFile(filepath.Join(dir, "evidence", id, "notes.md"))
	if err != nil {
		return ""
	}
	return string(data)
}
