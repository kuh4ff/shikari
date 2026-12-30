package main

// Mid-hunt flow re-selection wiring (lane D, 19 Dec 2026).
//
// Hunt-start selection (flow_routing_hunt.go) runs before the
// module loop, so facts the hunt itself discovers -- open
// ports, candidate classes, live hosts, tech -- never reached
// SelectFlows. Signal-pending tools could still execute, but
// the ledger kept saying "skipped:signal-absent:port.open"
// after ports were known, and no stamp was ever queued for a
// flow that became eligible mid-hunt.
//
// maybeReselectFlowRouting is called at two hunt checkpoints
// (after the module loop, before the external tail). It is a
// strict no-op when SHIKARI_ROUTING is unset: no file IO, no
// ledger, no plan change, no stamps -- byte-for-byte the old
// hunt. With the flag ON it:
//   - reads the previous decisions from the level-2 ledger
//     (last line per flow wins; the ledger is the state, so
//     a resumed hunt re-selects against its own history);
//   - derives signals from the current inventory plus the
//     canonical asset store (hosts/services/candidates the
//     hunt wrote), only from observed in-scope facts;
//   - diffs via tools.ReselectFlows: newly-selected flows get
//     stamps queued, already-selected flows are not
//     re-queued, already-ran flows are deduped by name;
//   - appends ONLY the changes to the ledger, each with
//     decision_reason "reselect:<trigger>;<reason>", and
//     reinstalls the execution plan from the full new
//     decision set (same asymmetric gate: only hard-gated
//     launches are withheld, approvals never inferred).
//
// Honest limits: oast.ready and file.staged:* are never
// asserted here (no readiness/staging proof at this layer),
// so flows needing them stay signal-pending by name.
// Executed flow ids are tracked by the execution wiring
// (flow_routing_exec.go) as flows journal, and merged into
// ranBefore here, so already-ran dedup is live, not only
// unit-proven. Hunter alternate decisions journal at the
// same checkpoints (flow_routing_hunter.go).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// flowRoutingStoreSignals derives signals from the canonical
// asset store: in-scope live hosts, open services (port.open,
// port.login-service for login-class services), host tech,
// and in-scope candidates by class. Out-of-scope rows never
// mint a signal.
func flowRoutingStoreSignals(runDir string) tools.FlowSignals {
	signals := tools.FlowSignals{}
	st, _, err := discovery.LoadAssetStore(runDir)
	if err != nil {
		return signals
	}
	if strings.TrimSpace(st.Target) != "" {
		signals["scope.root"] = 0.9
	}
	for _, h := range st.Hosts {
		if !h.InScope {
			continue
		}
		signals["host.candidate"] = 0.8
		if h.Live {
			signals["host.live"] = 0.9
			signals["host.resolved"] = 0.9
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.URL)), "https://") {
			signals["surface.tls"] = 0.9
		}
		for _, tech := range h.Tech {
			if t := strings.ToLower(strings.TrimSpace(tech)); t != "" {
				signals["tech:"+t] = 0.8
				// NEXT27: seeded kinds are normalised
				// (tech:nextjs); raw tech:next.js never
				// matched, and SPA tech never minted
				// surface.spa in the ledger.
				for _, kind := range lane3TechKinds(tech) {
					signals[kind] = 0.85
				}
				for _, spa := range multiflowSPATech {
					if strings.Contains(t, spa) {
						signals["surface.spa"] = 0.85
					}
				}
				// NEXT29 ledger parity: tech.known from
				// any named fingerprint.
				if _, ok := lane29TechKnown(tech); ok {
					signals["tech.known"] = 0.85
				}
			}
		}
		if _, ok := lane29WAFSurface(h.Tech); ok {
			signals["surface.waf"] = 0.9
		}
		if _, ok := lane3ProxySurface(h.CNAME, h.Tech); ok {
			signals["surface.proxy"] = 0.9
		}
		// NEXT30 ledger parity: store-derived kinds mint
		// here too. scope.wildcard / scope.multi-root /
		// asn.known cannot (no scope object / ASN fact at
		// this layer) and stay signal-absent by name.
		if lane30SubzoneOf(h.Name, st.Target) != "" {
			signals["dns.subzone"] = 0.9
		}
		if _, ok := lane30HostRedirect(h); ok {
			signals["host.redirect"] = 0.9
		}
		if _, ok := lane30PermutationCandidate(h); ok {
			signals["host.candidate:permutation"] = 0.85
		}
	}
	// NEXT31 ledger parity: estate-shape kinds mint from
	// the same store counters as the multiflow layer.
	if len(lane31ResolvedSubdomains(st.Hosts, st.Target)) >= 3 {
		signals["host.resolved:multi"] = 0.9
	}
	if len(lane31LiveHosts(st.Hosts)) >= 2 {
		signals["host.live:multi"] = 0.9
	}
	loginServices := map[string]bool{
		"ssh": true, "ftp": true, "telnet": true, "rdp": true,
		"smb": true, "mysql": true, "postgres": true,
		"postgresql": true, "mssql": true, "vnc": true,
		"ldap": true, "winrm": true,
	}
	for _, sv := range st.Services {
		if !sv.InScope {
			continue
		}
		signals["port.open"] = 0.95
		if loginServices[strings.ToLower(strings.TrimSpace(sv.Service))] {
			signals["port.login-service"] = 0.9
		}
		if lane3TLSSurface(sv.Service, sv.Port) {
			signals["surface.tls"] = 0.95
		}
		if lane3SMTPSurface(sv.Service) {
			signals["port.smtp"] = 0.95
		}
	}
	for _, cd := range st.Candidates {
		if !cd.InScope {
			continue
		}
		if class := strings.ToLower(strings.TrimSpace(cd.Class)); class != "" {
			signals["candidate:"+class] = 0.9
		}
	}
	// Store endpoints feed the same inventory signal derivation
	// as hunt start (params, api surface, js bundles).
	return tools.MergeFlowSignals(signals, flowRoutingSignals(st.Inventory(), 0))
}

// readFlowDecisionLedger returns the last decision per flow
// from <runDir>/flow-decisions.jsonl. Missing/empty ledger
// returns nil: the caller then runs initial selection.
func readFlowDecisionLedger(runDir string) []tools.FlowDecision {
	if runDir == "" {
		runDir = "."
	}
	f, err := os.Open(filepath.Join(runDir, "flow-decisions.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	last := map[string]tools.FlowDecision{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec flowDecisionRecord
		if json.Unmarshal([]byte(line), &rec) != nil || rec.FlowID == "" {
			continue
		}
		last[rec.FlowID] = tools.FlowDecision{
			Tool:     rec.Tool,
			Flow:     tools.ToolFlow{ID: rec.FlowID, Phase: rec.Phase, Gate: rec.Gate},
			Selected: rec.Selected,
			Reason:   rec.DecisionReason,
		}
	}
	if len(last) == 0 {
		return nil
	}
	out := make([]tools.FlowDecision, 0, len(last))
	for _, d := range last {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Flow.ID < out[j].Flow.ID })
	return out
}

// installFlowExecutionPlan converts decisions to the core
// execution plan (same conversion as hunt start; duplicated
// here so this lane does not rewrite flow_routing_hunt.go).
func installFlowExecutionPlan(decisions []tools.FlowDecision, approvals map[string]bool) {
	plan := make([]core.FlowExecutionEntry, 0, len(decisions))
	for _, d := range decisions {
		entry := core.FlowExecutionEntry{
			Tool: d.Tool, FlowID: d.Flow.ID, Gate: d.Flow.Gate,
			Selected: d.Selected, Reason: d.Reason,
		}
		if strings.HasPrefix(d.Flow.Gate, "approve:") {
			entry.ApproveGranted = approvals[strings.TrimPrefix(d.Flow.Gate, "approve:")]
		}
		plan = append(plan, entry)
	}
	core.SetFlowExecutionPlan(plan)
}

// maybeReselectFlowRouting is the mid-hunt checkpoint hook.
// Flag OFF (default) is a strict no-op. Flag ON re-selects
// against the grown surface and journals only the delta.
func maybeReselectFlowRouting(runDir, trigger string, inv discovery.Inventory, args []string, liveSessions int, ranBefore map[string]bool) []tools.FlowDecision {
	if !tools.RoutingEnabled() {
		return nil
	}
	prev := readFlowDecisionLedger(runDir)
	if prev == nil {
		// No hunt-start ledger (flag turned on mid-run or a
		// resumed hunt): initial selection is the honest
		// baseline, not a fabricated diff.
		return maybeJournalFlowRouting(runDir, inv, args, liveSessions)
	}
	signals := tools.MergeFlowSignals(
		tools.MergeFlowSignals(
			flowRoutingSignals(inv, liveSessions),
			flowRoutingStoreSignals(runDir),
		),
		flowRoutingKeySignals(),
	)
	approvals := flowRoutingApprovals(args)
	// Ran-flow dedup (integration lane): flows journalled this
	// hunt are already-ran even when the caller passed nil.
	if ran := flowRoutingRanBefore(); len(ran) > 0 {
		if ranBefore == nil {
			ranBefore = ran
		} else {
			for id := range ran {
				ranBefore[id] = true
			}
		}
	}
	decisions, newlySelected, changes := tools.ReselectFlows(
		tools.SeedFlowRegistry(), prev, signals,
		tools.SelectOptions{Approvals: approvals},
		ranBefore, trigger,
	)
	// Hunter alternates derive from coverage outcomes at the
	// same checkpoint, whether or not flows re-selected.
	maybeJournalHunterAlternates(runDir, trigger)
	if len(changes) == 0 {
		return decisions
	}
	byID := map[string]tools.FlowDecision{}
	for _, d := range decisions {
		byID[d.Flow.ID] = d
	}
	var ledgerRows []tools.FlowDecision
	for _, ch := range changes {
		row := byID[ch.FlowID]
		row.Selected = ch.NowSelected
		row.Reason = ch.DecisionReason
		ledgerRows = append(ledgerRows, row)
	}
	if err := appendFlowDecisionLedger(runDir, ledgerRows); err != nil {
		fmt.Println("hunt: flow-routing reselect ledger unavailable:", core.Redact(err.Error()))
	}
	installFlowExecutionPlan(decisions, approvals)
	updateFlowExecContext(approvals, newlySelected)
	stamps := map[string][]core.FlowStamp{}
	for _, d := range newlySelected {
		stamps[d.Tool] = append(stamps[d.Tool], core.FlowStamp{
			FlowID: d.Flow.ID, DecisionReason: d.Reason,
		})
	}
	toolNames := make([]string, 0, len(stamps))
	for tool := range stamps {
		toolNames = append(toolNames, tool)
	}
	sort.Strings(toolNames)
	for _, tool := range toolNames {
		core.QueueFlowStamps(tool, stamps[tool])
	}
	newly, deselected, deduped := 0, 0, 0
	for _, ch := range changes {
		switch ch.Kind {
		case "newly-selected":
			newly++
		case "deselected":
			deselected++
		case "already-ran-dedup":
			deduped++
		}
	}
	fmt.Printf("hunt: flow routing re-selection (%s): %d change(s), %d newly-selected, %d deselected, %d already-ran deduped; ledger flow-decisions.jsonl\n",
		trigger, len(changes), newly, deselected, deduped)
	return decisions
}
