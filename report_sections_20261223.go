package main

// Report system fix (23 Dec 2026, observer check): report.md
// ab multiflow / auto-approve / AI pipeline / manual hisaab
// bhi deta hai, sirf journal/manifest me dabaa nahi. Har
// section asal run-dir data se banta hai; data na ho to
// not-recorded wajah ke saath, fake number kabhi nahi.
// Auto-approve OFF run me bhi section aata hai (OFF, 0 gates)
// taaki absence aur OFF me farq saaf rahe.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/tools"
)

type multiflowSummary struct {
	Recorded      bool
	Rows          int
	DistinctJobs  int
	DistinctFlows int
	DistinctTools int
	States        map[string]int
	Modes         map[string]int
	JobDriven     int
	Legacy        int
}

type manualSummary struct {
	Flows    int
	Tools    int
	Runnable int
	TaskCard int
	Journal  bool
	Done     int
	Skipped  int
	Running  int
	Pending  int // census flows with no done/skipped journal row
	Touched  int // distinct flows with a journal row
}

type aiSummary struct {
	Decisions int
	Cards     int
}

// loadReportSections folds multiflow-jobs.jsonl,
// manual-tasks.jsonl, ai-decisions/ai-cards.jsonl and the
// manual seed census into the model.
func loadReportSections(m *bundleModel, runDir string) {
	m.Multiflow = loadMultiflowSummary(runDir)
	m.Manual = loadManualSummary(runDir)
	m.AISummary = aiSummary{
		Decisions: countJSONLLines(filepath.Join(runDir, "ai-decisions.jsonl")),
		Cards:     countJSONLLines(filepath.Join(runDir, "ai-cards.jsonl")),
	}
}

func loadMultiflowSummary(runDir string) multiflowSummary {
	s := multiflowSummary{States: map[string]int{}, Modes: map[string]int{}}
	var data []byte
	for _, cand := range []string{
		filepath.Join(runDir, "multiflow-jobs.jsonl"),
		filepath.Join(runDir, "discovery", "multiflow-jobs.jsonl"),
	} {
		if b, err := os.ReadFile(cand); err == nil && len(b) > 0 {
			data = b
			break
		}
	}
	if len(data) == 0 {
		return s
	}
	jobs, flows, toolset := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r multiflowJobRecord
		if json.Unmarshal([]byte(line), &r) != nil || r.State == "" {
			continue // not-recorded marker row, not a job
		}
		s.Rows++
		if r.JobID != "" {
			jobs[r.JobID] = true
		}
		if r.FlowID != "" {
			flows[r.FlowID] = true
		}
		if r.Tool != "" {
			toolset[r.Tool] = true
		}
		s.States[r.State]++
		if r.Mode != "" {
			s.Modes[r.Mode]++
		}
		// Legacy belongs to the row with the largest
		// job-driven table (latest checkpoint), not simply
		// the last line: appended old-run / old-format rows
		// after it must not rewrite the hisaab to 0.
		if r.JobDrivenVariants >= s.JobDriven {
			s.JobDriven = r.JobDrivenVariants
			s.Legacy = r.LegacyFlowsRemaining
		}
	}
	s.Recorded = s.Rows > 0
	s.DistinctJobs, s.DistinctFlows, s.DistinctTools = len(jobs), len(flows), len(toolset)
	return s
}

// manualCensus is the live seed census (post-delete:
// 38 flows / 26 tools, runnable 18, task-card 20). Derived,
// never hardcoded, so a future seed change recounts itself.
func manualCensus() manualSummary {
	entries := tools.ManualPanelEntries(tools.SeedFlowRegistry())
	s := manualSummary{Flows: len(entries)}
	toolset := map[string]bool{}
	for _, e := range entries {
		toolset[e.Tool] = true
		if e.Runnable {
			s.Runnable++
		} else {
			s.TaskCard++
		}
	}
	s.Tools = len(toolset)
	return s
}

func loadManualSummary(runDir string) manualSummary {
	s := manualCensus()
	states := tools.LoadManualTaskStates(runDir)
	if len(states) == 0 {
		s.Pending = s.Flows
		return s
	}
	// Census flows only (backend audit): stale journal rows
	// for flows no longer in the seed inflated touched/done
	// past the census and drove pending negative-clamped.
	// Pending = census flows not done/skipped/running
	// (pending-status rows included), so
	// done+skipped+running+pending == flows exactly.
	census := map[string]bool{}
	for _, e := range tools.ManualPanelEntries(tools.SeedFlowRegistry()) {
		census[e.Flow.ID] = true
	}
	s.Journal = true
	for id, rec := range states {
		if !census[id] {
			continue
		}
		s.Touched++
		switch rec.Status {
		case tools.ManualStatusDone:
			s.Done++
		case tools.ManualStatusSkipped:
			s.Skipped++
		case tools.ManualStatusRunning:
			s.Running++
		}
	}
	s.Pending = s.Flows - s.Done - s.Skipped - s.Running
	if s.Pending < 0 {
		s.Pending = 0
	}
	return s
}

func sortedCountPairs(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
	}
	return strings.Join(parts, ", ")
}

// reportSectionsMD renders Multiflow, Auto-approve, AI
// pipeline and Manual sections. Always present: OFF/0 and
// not-recorded are stated, never silent absence.
func reportSectionsMD(m *bundleModel) string {
	var b strings.Builder

	b.WriteString("## Multiflow\n\n")
	mf := m.Multiflow
	if !mf.Recorded {
		b.WriteString("- Multiflow: not-recorded -- multiflow-jobs.jsonl missing/empty in run dir (multiflow off, no signal triggered a job, or pre-multiflow run); job proof unavailable for this run, seeded-flow decisions are in journal/routing-ledger.jsonl. Jobs ran: 0 recorded.\n\n")
	} else {
		fmt.Fprintf(&b, "- Multiflow jobs: %d job record(s), %d distinct job(s), %d distinct flow(s), %d distinct tool(s) (dedup by job_id/flow_id/tool). States: %s. Modes: %s.\n",
			mf.Rows, mf.DistinctJobs, mf.DistinctFlows, mf.DistinctTools,
			sortedCountPairs(mf.States), sortedCountPairs(mf.Modes))
		fmt.Fprintf(&b, "- Job-driven variants: %d; legacy flows remaining: %d. Full ledger: journal/multiflow-jobs.jsonl (argv per ran job). Blocked/task-card rows are named in the ledger with their gate/reason; executed is claimed only on ran/failed proof.\n\n",
			mf.JobDriven, mf.Legacy)
	}

	b.WriteString("## Auto-approve\n\n")
	if m.AutoApprove {
		fmt.Fprintf(&b, "- Auto-approve: ON for this run (explicit per-run opt-in, never saved): %d distinct gate class(es) auto-approved [%s]. Payload mode was armed by the same opt-in. Every auto-approved gate is audited in auto-approve-audit.jsonl (source=auto-approve). Scope/OOS guard, destructive ban and rate cap were unchanged; out-of-scope and Banned operations stayed blocked.\n\n",
			m.AutoApprovedCount, strings.Join(m.AutoApprovedGates, ", "))
	} else {
		b.WriteString("- Auto-approve: OFF for this run. Gates auto-approved: 0. Approve-gated tools needed their exact --approve class (or stayed blocked, named in the registry/journal rows); nothing was auto-approved and no auto-approve-audit.jsonl is expected.\n\n")
	}

	b.WriteString("## AI pipeline\n\n")
	if m.AIEnabled {
		model := m.AIModel
		if model == "" {
			model = "configured model"
		}
		fmt.Fprintf(&b, "- AI pipeline: ON (%s). AI decisions recorded: %d (ai-decisions.jsonl); AI cards for the operator: %d (ai-cards.jsonl). AI plans/selects/prioritises only; the deterministic multiflow engine executes, gates stay at their chokepoints, and AI never sets severity or confirms a finding.\n",
			model, m.AISummary.Decisions, m.AISummary.Cards)
	} else {
		fmt.Fprintf(&b, "- AI pipeline: OFF. AI decisions: %d; AI cards: %d. Deterministic engine ran the hunt (multiflow worklist + hunters); no AI plan/select/interpret step was used, so nothing here is AI-claimed. Turn AI on in setup/config to get the plan loop with ai-decisions.jsonl audit.\n",
			m.AISummary.Decisions, m.AISummary.Cards)
	}
	fmt.Fprintf(&b, "- %s\n", lunaReasonLine(m))
	if m.AINote != "" {
		fmt.Fprintf(&b, "- AI note: %s\n", redactBundleText(m.AINote))
	}
	b.WriteString("\n")

	man := m.Manual
	if man.Flows == 0 {
		man = manualCensus()
		man.Pending = man.Flows
	}
	b.WriteString("## Manual tasks\n\n")
	fmt.Fprintf(&b, "- Manual flows: %d distinct flow(s) / %d distinct tool(s) in the seed census (gate=manual): %d runnable from the TUI manual panel (offline/diagnostic), %d task-card only (operator runs/imports evidence; SHIKARI never executes them).\n",
		man.Flows, man.Tools, man.Runnable, man.TaskCard)
	if man.Journal {
		fmt.Fprintf(&b, "- Manual journal: %d distinct flow(s) touched -- done %d, skipped %d (named reason required), running %d, pending %d. Audit: journal/manual-tasks.jsonl.\n\n",
			man.Touched, man.Done, man.Skipped, man.Running, man.Pending)
	} else {
		fmt.Fprintf(&b, "- Manual journal: not-recorded -- manual panel was not used this run, so all %d manual flow(s) are pending; that is named here, not hidden. Open the TUI manual panel during a run to run/import/skip each card with a reason.\n\n",
			man.Pending)
	}
	b.WriteString(manualReconcileLine(m))
	return b.String()
}

// rowReasonFor derives a truthful reason for rows whose
// journal record carries none. Done/ran rows are not
// bina-wajah: the journal record itself is the reason.
// Truly unknown rows keep the named bug marker so the
// acceptance accounting can still count them.
func rowReasonFor(status, reason string) string {
	if strings.TrimSpace(reason) != "" {
		return redactBundleText(reason)
	}
	switch status {
	case "done", "ran", "ok":
		return "ran: journal record present, exit/output recorded in evidence; no separate reason text was recorded for a completed run"
	case "degraded-empty", "degraded":
		return "degraded-empty: ran but delivered no answer on its declared channel; empty is not proof of a clean scan"
	case "failed", "error":
		return "failed: journal record present with exit/output in evidence; no separate reason text recorded"
	case "timeout":
		return "timeout: watchdog/deadline stopped this row; partial output, if any, is in evidence"
	case "no-signal":
		return "no-signal: no journal record for this module in this run (not scheduled, or its runner did not record); treat as not covered"
	}
	return rowReason(reason)
}
