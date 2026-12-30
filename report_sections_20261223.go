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

// oastSummary is the NEXT20 OAST hisaab: distinct correlation
// tokens by status (latest row per token), self-test canaries
// counted separately and never as findings, plus the hunt
// interactsh-client.json channel verdict when recorded.
type oastSummary struct {
	Recorded    bool
	Distinct    int
	Pending     int
	Hit         int
	LateHit     int
	SelfTest    int
	Rungs       map[string]int
	Protocols   map[string]int
	PendingRows []string
	Channel     string
	Degraded    bool
	ChannelNote string
	Callbacks   int
}

// authIDORSummary is the NEXT21 auth/IDOR hisaab: live
// session count + banner/blocked from auth-surface.json,
// extracted/tested/leaked + selection + expired roles from
// idor-report.json. Before, report.md had no auth/IDOR
// section at all -- a pair-live hunt and a dead-test-b hunt
// differed only in a coverage-line clause.
// uncertainRowSummary is one NEXT33 named uncertain pair
// from idor-report.json (method+URL, pair, control, reason).
type uncertainRowSummary struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	A       string `json:"a_role"`
	B       string `json:"b_role"`
	Control string `json:"control"`
	Reason  string `json:"reason"`
	// NEXT38: own object id on body-id rows — two uncertain
	// own objects on one URL are distinct named rows.
	ObjectID string `json:"object_id,omitempty"`
}

type authIDORSummary struct {
	Recorded       bool
	LiveSessions   int
	Banner         string
	Blocked        string
	RawUnauth      int
	DistinctPats   int
	IDORRecorded   bool
	Extracted      int
	Tested         int
	Leaked         int
	Uncertain      int
	UncertainRows  []uncertainRowSummary
	Selection      string
	Mode           string
	SkippedExpired []string
	LiveStates     []string // "role=state" hash-only safe
}

func loadAuthIDORSummary(runDir string) authIDORSummary {
	var s authIDORSummary
	if data, err := os.ReadFile(filepath.Join(runDir, "auth-surface.json")); err == nil {
		var rec struct {
			LiveSessions     int    `json:"live_sessions"`
			RawUnauth        int    `json:"raw_unauth_401_403"`
			DistinctPatterns int    `json:"distinct_patterns"`
			Banner           string `json:"banner"`
			Blocked          string `json:"blocked"`
		}
		if json.Unmarshal(data, &rec) == nil {
			s.Recorded = true
			s.LiveSessions = rec.LiveSessions
			s.RawUnauth = rec.RawUnauth
			s.DistinctPats = rec.DistinctPatterns
			s.Banner = rec.Banner
			s.Blocked = rec.Blocked
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "idor-report.json")); err == nil {
		var rep struct {
			Extracted      int                   `json:"extracted"`
			Tested         int                   `json:"tested"`
			Leaked         int                   `json:"leaked"`
			Uncertain      int                   `json:"uncertain_distinct"`
			UncertainRows  []uncertainRowSummary `json:"uncertain_rows"`
			Selection      string                `json:"selection"`
			Mode           string                `json:"mode"`
			SkippedExpired []string              `json:"skipped_expired"`
			Live           []struct {
				Role  string `json:"role"`
				State string `json:"state"`
			} `json:"live_check"`
		}
		if json.Unmarshal(data, &rep) == nil {
			s.IDORRecorded = true
			s.Extracted, s.Tested, s.Leaked = rep.Extracted, rep.Tested, rep.Leaked
			s.Uncertain, s.UncertainRows = rep.Uncertain, rep.UncertainRows
			s.Selection, s.Mode = rep.Selection, rep.Mode
			s.SkippedExpired = rep.SkippedExpired
			for _, l := range rep.Live {
				s.LiveStates = append(s.LiveStates, l.Role+"="+l.State)
			}
		}
	}
	return s
}

func loadOASTSummary(runDir string) oastSummary {
	s := oastSummary{Rungs: map[string]int{}, Protocols: map[string]int{}}
	// Correlation store lives in the home config; the run dir
	// may be the home, runs/<id> or sessions/<id>/runs/<id>.
	var data []byte
	for _, cand := range []string{
		filepath.Join(runDir, "config", "oast-correlations.jsonl"),
		filepath.Join(runDir, "..", "config", "oast-correlations.jsonl"),
		filepath.Join(runDir, "..", "..", "config", "oast-correlations.jsonl"),
		filepath.Join(runDir, "..", "..", "..", "config", "oast-correlations.jsonl"),
		filepath.Join(runDir, "oast-correlations.jsonl"),
	} {
		if b, err := os.ReadFile(cand); err == nil && len(b) > 0 {
			data = b
			break
		}
	}
	type rec struct {
		Token    string `json:"token"`
		Class    string `json:"class"`
		Hunter   string `json:"hunter"`
		Method   string `json:"method"`
		Endpoint string `json:"endpoint"`
		Param    string `json:"param"`
		Status   string `json:"status"`
		Rung     string `json:"rung"`
		Protocol string `json:"protocol"`
	}
	latest := map[string]rec{}
	var order []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rec
		if json.Unmarshal([]byte(line), &r) != nil || r.Token == "" {
			continue
		}
		if _, seen := latest[r.Token]; !seen {
			order = append(order, r.Token)
		}
		latest[r.Token] = r
	}
	for _, tok := range order {
		r := latest[tok]
		if r.Class == "self-test" || strings.HasPrefix(tok, "shikari-setup-") {
			s.SelfTest++
			continue
		}
		s.Distinct++
		switch r.Status {
		case "hit":
			s.Hit++
		case "late-hit":
			s.LateHit++
		default:
			s.Pending++
			if len(s.PendingRows) < 20 {
				s.PendingRows = append(s.PendingRows, fmt.Sprintf("%s %s param=%s hunter=%s class=%s (pending: no callback observed yet, late-poll on next run)", r.Method, r.Endpoint, r.Param, r.Hunter, r.Class))
			}
		}
		if r.Rung != "" {
			s.Rungs[r.Rung]++
		}
		if r.Protocol != "" {
			s.Protocols[strings.ToLower(r.Protocol)]++
		}
	}
	s.Recorded = s.Distinct > 0 || s.SelfTest > 0
	// Hunt channel verdict (interactsh-client.json).
	for _, cand := range []string{
		filepath.Join(runDir, "interactsh-client.json"),
		filepath.Join(runDir, "discovery", "interactsh-client.json"),
	} {
		b, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		var st struct {
			Channel   string   `json:"channel"`
			Degraded  bool     `json:"degraded"`
			Reason    string   `json:"reason"`
			Callbacks []string `json:"callbacks"`
		}
		if json.Unmarshal(b, &st) == nil {
			s.Channel, s.Degraded, s.ChannelNote = st.Channel, st.Degraded, st.Reason
			s.Callbacks = len(st.Callbacks)
			s.Recorded = true
		}
		break
	}
	return s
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
	m.OAST = loadOASTSummary(runDir)
	m.AuthIDOR = loadAuthIDORSummary(runDir)
}

func loadMultiflowSummary(runDir string) multiflowSummary {
	s := multiflowSummary{States: map[string]int{}, Modes: map[string]int{}}
	var data []byte
	for _, cand := range []string{
		filepath.Join(runDir, "multiflow-jobs.jsonl"),
		filepath.Join(runDir, "journal", "multiflow-jobs.jsonl"),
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
// 37 flows / 25 tools, runnable 17, task-card 20;
// NEXT124 re-gin). Derived,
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

	b.WriteString("## Auth / IDOR coverage\n\n")
	au := m.AuthIDOR
	if !au.Recorded && !au.IDORRecorded {
		b.WriteString("- Auth/IDOR: not-recorded -- no auth-surface.json / idor-report.json in run dir (hunt did not reach the auth lane or pre-dates it); authenticated coverage unproven, never read as tested. Capture test-a/test-b (`shikari auth capture --role test-a --target <host> --own-account`, then test-b), verify `shikari auth test`, re-run hunt.\n\n")
	} else {
		verdict := "pair live+distinct recorded - IDOR swap lane testable"
		if au.LiveSessions == 0 {
			verdict = "BLOCKED - no live session, authenticated surface NOT tested, IDOR coverage 0"
		} else if au.LiveSessions == 1 {
			verdict = "DEGRADED - only 1 live session, IDOR swap NOT tested (needs test-a AND test-b live+distinct)"
		}
		fmt.Fprintf(&b, "- Auth sessions: %d live (live-check at hunt start, expired excluded; states: %s). Verdict: %s. Unauthenticated 401/403: %d across %d distinct auth-surface pattern(s). Session values never recorded (roles/states/hashes only).\n",
			au.LiveSessions, strings.Join(au.LiveStates, ", "), verdict, au.RawUnauth, au.DistinctPats)
		if au.Banner != "" {
			fmt.Fprintf(&b, "- Coverage hole: %s\n", redactBundleText(au.Banner))
		}
		if au.Blocked != "" {
			fmt.Fprintf(&b, "- Blocked/degraded record: %s\n", redactBundleText(au.Blocked))
		}
		if au.IDORRecorded {
			fmt.Fprintf(&b, "- IDOR swap (hunt auto-use of stored sessions, own objects only): extracted %d candidate endpoint(s), tested %d, leaked %d distinct endpoint(s). Selection: %s. Leaked = candidate evidence for validate, payable 0 claimed until confirmed.\n",
				au.Extracted, au.Tested, au.Leaked, redactBundleText(au.Selection))
			if au.Uncertain > 0 || len(au.UncertainRows) > 0 {
				fmt.Fprintf(&b, "- IDOR uncertain: %d distinct method+URL(+own-object) row(s), %d named pair row(s) - uncertain is NOT a candidate and NOT clean; each row below carries its reason (204/empty-body status alone never leaks).\n",
					au.Uncertain, len(au.UncertainRows))
				for i, row := range au.UncertainRows {
					if i >= 20 {
						fmt.Fprintf(&b, "- IDOR uncertain: +%d more named row(s) in idor-report.json (uncertain_rows).\n", len(au.UncertainRows)-20)
						break
					}
					object := ""
					if row.ObjectID != "" {
						object = " object=" + row.ObjectID
					}
					fmt.Fprintf(&b, "- IDOR uncertain (named, not candidate): %s %s pair %s->%s control=%s%s reason: %s\n",
						row.Method, redactBundleText(row.URL), row.A, row.B, row.Control, object, redactBundleText(row.Reason))
				}
			}
			if len(au.SkippedExpired) > 0 {
				fmt.Fprintf(&b, "- Expired session(s) skipped: %s - re-capture each (`shikari auth capture --role <role> --target <host> --own-account`), verify `shikari auth test`, re-run.\n", strings.Join(au.SkippedExpired, ", "))
			}
		} else {
			b.WriteString("- IDOR swap: not-recorded -- idor-report.json missing (a01 module not scheduled this run); swap coverage unproven.\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## OAST callbacks\n\n")
	oa := m.OAST
	if !oa.Recorded {
		b.WriteString("- OAST: not-recorded -- no correlation store (config/oast-correlations.jsonl) and no interactsh-client.json for this run; blind-callback proof unavailable, which is not proof no callback happened. Enable with `shikari setup --only oast --oast-managed --probe`.\n\n")
	} else {
		fmt.Fprintf(&b, "- OAST correlation: %d distinct probe token(s) (latest row per token; self-test canaries %d counted separately, never findings): hit %d, late-hit %d, pending %d. Rungs: %s. Protocols: %s. A callback alone is one signal (candidate/needs-review), never a confirmed finding by itself; payable 0 claimed.\n",
			oa.Distinct, oa.SelfTest, oa.Hit, oa.LateHit, oa.Pending, sortedCountPairs(oa.Rungs), sortedCountPairs(oa.Protocols))
		if oa.Channel != "" || oa.ChannelNote != "" {
			fmt.Fprintf(&b, "- OAST channel: %s degraded=%v callbacks harvested %d. %s\n", oa.Channel, oa.Degraded, oa.Callbacks, redactBundleText(oa.ChannelNote))
		}
		for _, row := range oa.PendingRows {
			fmt.Fprintf(&b, "- OAST pending: %s\n", redactBundleText(row))
		}
		b.WriteString("\n")
	}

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
