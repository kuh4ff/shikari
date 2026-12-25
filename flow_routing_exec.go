package main

// Flow execution wiring (integration lane, 19 Dec 2026).
//
// Selection (flow_routing_hunt.go) decided which flows may run
// and the execution gate (core/flow_execution.go) withholds
// hard-gated launches, but the argv builder (lane D), parser
// (lane A) and hunter alternates (lane B) were not called by
// any hunt path. This file is that wiring, behind the same
// flow-routing flag (Lane E: observe default ON, =flows enforce, =off rollback):
//
//   - installFlowExecContext stores the hunt's decisions,
//     approvals and scope roots when selection runs. Flag OFF
//     clears it, and the core hook below no-ops without a
//     context for the active capture dir: byte-for-byte the
//     old hunt, no ledger, no stamps, no parse.
//   - Lease phase (core.AcquireArgvLease choke point, every
//     runner): claim the tool's next selected flow, derive
//     BuildFlowArgv inputs from the inventory + the runner's
//     actual argv, build the flow argv contract, and run
//     DangerousFlowArgvCheck on the actual argv. Dangerous /
//     manual / unapproved shapes DENY the launch. A named
//     argv gap (no-builder, missing-input, secret-input,
//     unverified template) allows the legacy runner argv and
//     is journalled by name -- the flow is wired, the gap is
//     honest, nothing is invented.
//   - Journal phase (core.journalToolRun, after exec): parse
//     the real stdout with ParseFlowOutput under the claimed
//     flow and stamp flow_id + decision_reason (selection +
//     argv contract + parse status/records) on the journal
//     row. Parse records are candidates for validate, never
//     confirmed findings; degraded-empty / no-records are
//     named, never read as a clean scan.
//   - Ran-flow ids are tracked as flows journal, so mid-hunt
//     re-selection dedups already-ran flows for real (lane D
//     left ranBefore nil; the reselect checkpoint now merges
//     this set).
//
// The runner's argv is never replaced by the built flow argv:
// runners own their output files/formats, and swapping argv
// under them would break parsing for a cosmetic claim. The
// built argv is the validated contract (rate/parallelism
// rewritten inside the derived budget, scope fail-closed);
// the aggregate per-host lease reserves the actual rate slice.

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

func init() {
	core.SetFlowRunHook(flowRunHook)
}

// flowClaim is one selected flow claimed by a tool launch,
// waiting for its journal row.
type flowClaim struct {
	tool           string
	flow           tools.ToolFlow
	decisionReason string // selection + argv contract
}

type flowExecContext struct {
	mu          sync.Mutex
	runDir      string
	target      string // bare host[:port] from inventory
	baseURL     string
	endpointURL string
	scopeHosts  []string
	approvals   map[string]bool
	// pending selected flows per tool, score order (decisions
	// arrive score-ordered from SelectFlows).
	pending map[string][]tools.FlowDecision
	// claimed flows per tool, FIFO, awaiting journal.
	claimed map[string][]flowClaim
	// ran flow ids journalled this hunt (reselect dedup).
	ran map[string]bool
	// hunter alternate journal dedup: hunterID|trigger.
	hunterJournaled map[string]bool
}

var flowExecCtx struct {
	mu  sync.Mutex
	ctx *flowExecContext
}

func currentFlowExecContext() *flowExecContext {
	flowExecCtx.mu.Lock()
	defer flowExecCtx.mu.Unlock()
	return flowExecCtx.ctx
}

// clearFlowExecContext drops the routing context (flag OFF
// hunt, or a new hunt replacing it). The hook no-ops after.
func clearFlowExecContext() {
	flowExecCtx.mu.Lock()
	defer flowExecCtx.mu.Unlock()
	flowExecCtx.ctx = nil
}

// installFlowExecContext records the hunt-start selection for
// the execution hook. Called only under SHIKARI_ROUTING=flows.
func installFlowExecContext(runDir string, inv discovery.Inventory, approvals map[string]bool, decisions []tools.FlowDecision) {
	ctx := &flowExecContext{
		runDir:          runDir,
		approvals:       approvals,
		pending:         map[string][]tools.FlowDecision{},
		claimed:         map[string][]flowClaim{},
		ran:             map[string]bool{},
		hunterJournaled: map[string]bool{},
	}
	ctx.target = strings.TrimSpace(inv.Target)
	scopeSeen := map[string]bool{}
	addScope := func(h string) {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.Split(h, ":")[0], ".")))
		if h != "" && !scopeSeen[h] {
			scopeSeen[h] = true
			ctx.scopeHosts = append(ctx.scopeHosts, h)
		}
	}
	addScope(ctx.target)
	for _, ep := range inv.Endpoints {
		addScope(ep.Subdomain)
		if ep.URL != "" {
			if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" {
				addScope(u.Hostname())
				if ctx.baseURL == "" {
					ctx.baseURL = u.Scheme + "://" + u.Host
				}
				if ctx.endpointURL == "" && ep.Path != "" && ep.Path != "/" {
					ctx.endpointURL = ep.URL
				}
			}
		}
	}
	if ctx.baseURL == "" && ctx.target != "" {
		ctx.baseURL = "https://" + ctx.target
	}
	if ctx.endpointURL == "" {
		ctx.endpointURL = ctx.baseURL + "/"
	}
	sort.Strings(ctx.scopeHosts)
	for _, d := range decisions {
		if d.Selected {
			key := strings.ToLower(d.Tool)
			ctx.pending[key] = append(ctx.pending[key], d)
		}
	}
	flowExecCtx.mu.Lock()
	flowExecCtx.ctx = ctx
	flowExecCtx.mu.Unlock()
}

// updateFlowExecContext folds a re-selection into the context:
// newly-selected flows join the pending queue (already-ran and
// already-pending flows are not re-queued), approvals refresh.
func updateFlowExecContext(approvals map[string]bool, newlySelected []tools.FlowDecision) {
	ctx := currentFlowExecContext()
	if ctx == nil {
		return
	}
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	if approvals != nil {
		ctx.approvals = approvals
	}
	pendingIDs := map[string]bool{}
	for _, q := range ctx.pending {
		for _, d := range q {
			pendingIDs[d.Flow.ID] = true
		}
	}
	for _, q := range ctx.claimed {
		for _, c := range q {
			pendingIDs[c.flow.ID] = true
		}
	}
	for _, d := range newlySelected {
		if ctx.ran[d.Flow.ID] || pendingIDs[d.Flow.ID] {
			continue
		}
		key := strings.ToLower(d.Tool)
		ctx.pending[key] = append(ctx.pending[key], d)
		pendingIDs[d.Flow.ID] = true
	}
}

// flowRoutingRanBefore returns the flow ids journalled so far
// this hunt, for re-selection dedup. Nil when routing is off.
func flowRoutingRanBefore() map[string]bool {
	ctx := currentFlowExecContext()
	if ctx == nil {
		return nil
	}
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	if len(ctx.ran) == 0 {
		return nil
	}
	out := make(map[string]bool, len(ctx.ran))
	for id := range ctx.ran {
		out[id] = true
	}
	return out
}

// flowProbeArgv reports whether argv is a version/help probe:
// it must never claim a selected flow or stamp a journal row.
func flowProbeArgv(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	for i, tok := range argv[1:] {
		switch tok {
		case "-version", "--version", "--help":
			return true
		case "version", "help":
			// Subcommand position only: a later bare
			// "version"/"help" is a path/arg value.
			if i == 0 {
				return true
			}
		case "-h":
			// Hunt-next4: nikto `-h <host>` is the HOST
			// flag, not help -- the old rule journalled
			// every nikto scan "version/help probe only"
			// and the registry skipped it. -h is help
			// only when nothing (or another flag) follows.
			if i+2 >= len(argv) || strings.HasPrefix(argv[i+2], "-") {
				return true
			}
		}
	}
	return false
}

// flowArgvInputFor derives BuildFlowArgv inputs from the hunt
// context plus concrete values the runner already chose in its
// actual argv (template, wordlist, ports, staged files, URL).
// Nothing is guessed: absent values stay absent and the builder
// names the missing input.
func (ctx *flowExecContext) flowArgvInputFor(tool string, argv []string) tools.FlowArgvInput {
	host := strings.Split(ctx.target, ":")[0]
	in := tools.FlowArgvInput{
		Target:     host,
		Domain:     host,
		Host:       host,
		BaseURL:    ctx.baseURL,
		URL:        ctx.endpointURL,
		ScopeHosts: ctx.scopeHosts,
		// Scope per-host cap is not carried in the inventory;
		// 5 is the clamp maximum every runner flag already
		// obeys, approve-class caps still apply inside
		// DeriveFlowBudget, and the aggregate lease reserves
		// the actual slice. Named in the decision reason.
		HostCapRate: 5,
		Targets:     1,
		Approvals:   ctx.approvals,
	}
	flagVal := func(names ...string) string {
		for i, tok := range argv {
			name, val, hasVal := tok, "", false
			if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
				name, val, hasVal = tok[:eq], tok[eq+1:], true
			}
			for _, n := range names {
				if name == n {
					if hasVal {
						return val
					}
					if i+1 < len(argv) {
						return argv[i+1]
					}
				}
			}
		}
		return ""
	}
	for _, tok := range argv {
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			in.URL = tok
			break
		}
	}
	if v := flagVal("-p", "--ports", "-ports"); v != "" {
		// Only a port list, never a profile word.
		if _, err := strconv.Atoi(strings.Split(v, ",")[0]); err == nil {
			in.Ports = v
		}
	}
	if tool == "nuclei" {
		in.Template = flagVal("-t", "--templates", "-templates")
	}
	in.Wordlist = flagVal("-w", "--wordlist", "-wordlist")
	in.InputFile = flagVal("-l", "-i", "--input", "-input", "--source", "-s")
	if tool == "interactsh-client" || tool == "interactsh" {
		// -s is the OAST server for interactsh, not a file.
		if v := flagVal("-s", "--server"); v != "" {
			in.Host = v
			in.InputFile = ""
		}
	}
	in.OutputFile = flagVal("-o", "-oJ", "--output", "-output", "--report-path", "-oX")
	return in
}

// claimNextFlow pops the tool's next selected flow and builds
// its argv contract. Returns the claim and whether a flow was
// claimed. A dangerous actual argv returns an error (deny).
func (ctx *flowExecContext) claimNextFlow(tool string, argv []string) (flowClaim, bool, error) {
	key := strings.ToLower(strings.TrimSpace(tool))
	ctx.mu.Lock()
	q := ctx.pending[key]
	if len(q) == 0 {
		ctx.mu.Unlock()
		return flowClaim{}, false, nil
	}
	d := q[0]
	ctx.pending[key] = q[1:]
	ctx.mu.Unlock()

	claim := flowClaim{tool: d.Tool, flow: d.Flow, decisionReason: d.Reason}
	// Dangerous/manual/unapproved actual argv denies the launch
	// even though selection picked the flow: defence in depth
	// at the exec choke point.
	if err := tools.DangerousFlowArgvCheck(d.Tool, d.Flow, argv, ctx.approvals); err != nil {
		// Put the flow back: the launch was denied, the flow
		// did not run, a later lawful launch may claim it.
		ctx.mu.Lock()
		ctx.pending[key] = append([]tools.FlowDecision{d}, ctx.pending[key]...)
		ctx.mu.Unlock()
		return flowClaim{}, false, fmt.Errorf("flow-routing exec gate: %s not launched under %s: %w (flow routing on; SHIKARI_ROUTING=off to roll back)", d.Tool, d.Flow.ID, err)
	}
	res, err := tools.BuildFlowArgv(d.Tool, d.Flow, ctx.flowArgvInputFor(d.Tool, argv))
	switch {
	case err != nil:
		kind := "other"
		if g, ok := err.(*tools.FlowArgvGap); ok {
			kind = g.Kind
		}
		claim.decisionReason += ";argv-gap:" + kind + ":" + err.Error() + ";runner-argv-legacy"
	case !res.FlagsVerified:
		claim.decisionReason += ";argv-built-unverified:" + res.Source + ";budget[" + res.Budget.Reason + "];runner-argv-legacy"
	default:
		claim.decisionReason += ";" + res.DecisionReason + ";host_cap=5(scope-max-assumed,lease-enforces-actual)"
	}
	ctx.mu.Lock()
	ctx.claimed[key] = append(ctx.claimed[key], claim)
	ctx.mu.Unlock()
	return claim, true, nil
}

// flowRunHook is the core hook: lease claims + validates,
// journal parses + stamps. No context for the active capture
// dir (flag OFF, other run, validate/report process) is a
// strict pass-through.
func flowRunHook(phase, tool string, argv []string, stdin string, stdout []byte, errStr string) (string, string, error) {
	ctx := currentFlowExecContext()
	if ctx == nil || len(argv) == 0 {
		return "", "", nil
	}
	if dir := core.CaptureDir(); dir != "" && ctx.runDir != "" && dir != ctx.runDir {
		return "", "", nil
	}
	if flowProbeArgv(argv) {
		return "", "", nil
	}
	key := strings.ToLower(strings.TrimSpace(tool))
	switch phase {
	case core.FlowRunPhaseLease:
		_, _, err := ctx.claimNextFlow(tool, argv)
		return "", "", err
	case core.FlowRunPhaseJournal:
		// Skip rows never claim/consume a flow: a denied or
		// skipped launch is not an execution.
		if strings.HasPrefix(strings.TrimSpace(errStr), "skipped:") {
			return "", "", nil
		}
		ctx.mu.Lock()
		var claim flowClaim
		ok := false
		if q := ctx.claimed[key]; len(q) > 0 {
			claim, ok = q[0], true
			ctx.claimed[key] = q[1:]
		}
		ctx.mu.Unlock()
		if !ok {
			// Runner bypassed the lease choke point (own lease
			// or direct journal): claim at journal time so the
			// row still carries its flow + parse truth. A
			// dangerous argv here cannot deny (already ran);
			// it is named in the reason instead.
			c, claimed, err := ctx.claimNextFlow(tool, argv)
			if err != nil {
				return "", "", nil
			}
			if !claimed {
				return "", "", nil
			}
			ctx.mu.Lock()
			if q := ctx.claimed[key]; len(q) > 0 {
				claim, ok = q[len(q)-1], true
				ctx.claimed[key] = q[:len(q)-1]
			}
			ctx.mu.Unlock()
			_ = c
			if !ok {
				return "", "", nil
			}
		}
		// Parse the real stdout under the claimed flow. Cap the
		// parse input; truncation is named, never silent.
		raw := stdout
		truncated := false
		const parseCap = 4 << 20
		if len(raw) > parseCap {
			raw = raw[:parseCap]
			truncated = true
		}
		parsed := tools.ParseFlowOutput(claim.tool, claim.flow, string(raw))
		reason := claim.decisionReason + ";parse:" + parsed.Status +
			";records=" + strconv.Itoa(len(parsed.Records))
		if parsed.GapReason != "" {
			reason += ";parse-gap:" + parsed.GapReason
		}
		if truncated {
			reason += ";parse-input-truncated:4MiB"
		}
		if len(parsed.Records) > 0 {
			kinds := map[string]int{}
			for _, r := range parsed.Records {
				kinds[r.Kind]++
			}
			names := make([]string, 0, len(kinds))
			for k := range kinds {
				names = append(names, k)
			}
			sort.Strings(names)
			parts := make([]string, 0, len(names))
			for _, k := range names {
				parts = append(parts, k+"="+strconv.Itoa(kinds[k]))
			}
			reason += ";record-kinds:" + strings.Join(parts, ",") + ";candidates-pending-validate"
		}
		ctx.mu.Lock()
		ctx.ran[claim.flow.ID] = true
		ctx.mu.Unlock()
		return claim.flow.ID, reason, nil
	}
	return "", "", nil
}
