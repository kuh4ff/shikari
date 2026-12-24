package multiflow

// Gate taxonomy + terminal accounting (multiflow-all Lane 4,
// 22 Dec 2026). Census sach this answers (seeded registry,
// gin kar verify; combine post delete-catalog): 443
// distinct flows / 152 tools -- auto 274, manual 38,
// approve 131 across 12 classes.
// The multiflow wire honoured only 4 approve classes
// (portscan/payloads/bruteforce/exploit = 118 flows); the
// other 9 classes (39 flows) had NO grant path in the
// worklist, so converting them as-is would block forever
// with approve-required and no user action that unlocks
// it. Session auth is a separate axis (own-session 20 +
// own-account 8 flows), keys another (20 flows, 10 keys),
// platform another (wsl 231 flows), tool class another
// (web-pipeline 338 flows; catalog-only 98, network 67,
// offline-analysis 81, wireless 2). A single Gate string
// cannot carry all of that, and a job record only exists
// for variants a signal actually triggered -- so "every
// flow accounted" needs (a) a closed gate taxonomy with a
// named grant source per class and (b) a terminal
// accounting row per distinct flow, triggered or not,
// that never claims execution it did not do.

import (
	"fmt"
	"sort"
	"strings"
)

// Extra terminal states for accounting rows. Run() never
// emits these for a job; they exist so a flow that never
// became a job still ends in exactly one named row instead
// of silent absence. Executed() below is the only place
// that decides what counts as "ran".
const (
	StateManual           State = "manual"             // task card only, never auto-executed
	StateNotApplicable    State = "not-applicable"     // class/hunt mismatch by design, named
	StateNotTriggered     State = "not-triggered"      // eligible class, trigger signal absent
	StateProducerMissing  State = "producer-missing"   // trigger kind has no signal producer yet
	StateEligibleNoRecord State = "eligible-no-record" // job-driven, all preconditions met, no job record: accounting bug, counted loud
	StateLegacyOwned      State = "legacy-owned"       // eligible but not job-driven: legacy selection owns execution, multiflow claims nothing
)

// Executed reports whether a state proves a tool actually
// launched. Observed/manual/not-applicable/not-triggered/
// blocked/deferred/deduped/superseded never count.
func (s State) Executed() bool { return s == StateRan || s == StateFailed }

// GateKind is the closed first axis of a gate string.
type GateKind string

const (
	GateAuto    GateKind = "auto"
	GateApprove GateKind = "approve"
	GateManual  GateKind = "manual"
	GateSession GateKind = "session"
	GateUnknown GateKind = "unknown"
)

// GateInfo is one parsed gate with its grant contract:
// where a grant may come from, whether a saved one-time
// consent may cover it, and the single user action that
// unlocks it. Unknown approve classes fail closed:
// per-run exact token only, never saveable.
type GateInfo struct {
	Raw             string
	Kind            GateKind
	Class           string // approve/session class or manual reason head
	Known           bool   // class is in the census table below
	SaveableConsent bool   // one-time consent may cover it (noskip.SaveableGates mirror)
	PerRunOnly      bool   // explicit per-run approval, never saved
	GrantSource     string // named path a grant arrives by; "" = no grant exists (manual)
	UserAction      string // exactly one step, "" when auto
}

// approveClassContract is the census table: every approve
// class in the seeded registry (13) plus the hunter-only
// consent classes noskip knows (graphql/race/osint/enum/
// snmp/smtp/zap/bruteforce-detect). Saveable mirrors
// core/noskip.SaveableGates; bruteforce/exploit are in
// noskip.NeverSaveable. Everything else is per-run only
// by default -- Grant() refuses non-saveable gates, so
// "neither list" already meant per-run; this table makes
// it explicit and countable instead of implied.
var approveClassContract = map[string]struct {
	saveable bool
	action   string
}{
	// Seeded-registry classes (flow counts in lane4.md).
	"payloads":          {true, "pass --payloads --approve payloads (or saved payloads consent for this target+scope)"},
	"portscan":          {true, "pass --approve portscan (or saved portscan consent for this target+scope)"},
	"dns":               {true, "pass --approve dns (or saved dns consent for this target+scope)"},
	"bruteforce":        {false, "pass --approve bruteforce for this run only (never saved)"},
	"exploit":           {false, "pass --approve exploit for this run only (never saved)"},
	"replay":            {false, "pass --approve replay for this run only (own requests only)"},
	"network-enum":      {false, "pass --approve network-enum for this run only (network surface, not web hunt default)"},
	"offline-crack":     {false, "pass --approve offline-crack for this run only (own-hash provenance required)"},
	"mail-send":         {false, "pass --approve mail-send for this run only (sends real mail)"},
	"cloud-write":       {false, "pass --approve cloud-write for this run only (writes to a cloud account)"},
	"extract":           {false, "pass --approve extract for this run only (offline artifact extraction)"},
	"secret-validation": {false, "pass --approve secret-validation for this run only (own secret only)"},
	"verify-secret":     {false, "pass --approve verify-secret for this run only (own secret only)"},
	// Hunter consent classes (noskip), no seeded flow today.
	"graphql":           {true, "saved graphql consent or per-run approval"},
	"race":              {true, "saved race consent on confirmed own-account targets"},
	"osint":             {true, "saved osint consent or per-run approval"},
	"enum":              {true, "saved enum consent or per-run approval"},
	"snmp":              {true, "saved snmp consent or per-run approval"},
	"smtp":              {true, "saved smtp consent or per-run approval"},
	"zap":               {true, "saved zap consent or per-run approval"},
	"bruteforce-detect": {true, "saved bruteforce-detect consent (detect only, not spray)"},
}

// ParseGate parses a seeded/variant gate string:
// ""|"auto", "approve:<class>", "manual" (reason lives in
// ManualReason, not the gate), "session:own". Anything
// else is GateUnknown and must never be treated as auto.
func ParseGate(gate string) GateInfo {
	g := strings.TrimSpace(gate)
	switch {
	case g == "" || g == "auto":
		return GateInfo{Raw: gate, Kind: GateAuto, Known: true, GrantSource: "auto"}
	case g == "manual":
		return GateInfo{Raw: gate, Kind: GateManual, Known: true,
			UserAction: "run it manually from the task card if this surface matters; SHIKARI never auto-executes it"}
	case strings.HasPrefix(g, "approve:"):
		class := strings.TrimPrefix(g, "approve:")
		info := GateInfo{Raw: gate, Kind: GateApprove, Class: class,
			GrantSource: "--approve " + class + " exact token (no cross-grant, no all)"}
		if c, ok := approveClassContract[class]; ok {
			info.Known = true
			info.SaveableConsent = c.saveable
			info.PerRunOnly = !c.saveable
			info.UserAction = c.action
			if c.saveable {
				info.GrantSource += " or saved one-time consent (target+scope bound, 30d)"
			}
		} else {
			info.PerRunOnly = true
			info.UserAction = "pass --approve " + class + " for this run only (unknown class: fail-closed, never saved)"
		}
		if class == "payloads" {
			info.GrantSource += "; payloads also requires --payloads"
		}
		return info
	case strings.HasPrefix(g, "session:"):
		class := strings.TrimPrefix(g, "session:")
		return GateInfo{Raw: gate, Kind: GateSession, Class: class, Known: class == "own",
			GrantSource: "live own session captured at target choice (test-a/test-b)",
			UserAction:  "capture test-a/test-b own sessions at target choice"}
	default:
		return GateInfo{Raw: gate, Kind: GateUnknown, Class: g,
			UserAction: "none: unknown gate string is a table bug; fix the variant row"}
	}
}

// KnownApproveClasses returns the sorted census table keys.
func KnownApproveClasses() []string {
	out := make([]string, 0, len(approveClassContract))
	for k := range approveClassContract {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FlowAccountInput is one distinct flow/variant to account
// for, carrying every axis the census found: gate, tool
// class, phase, platform, auth, keys, trigger signals.
// The seeded registry (tools pkg) and the variant table
// both convert into this shape; accounting logic lives
// once, here.
type FlowAccountInput struct {
	FlowID          string
	Tool            string
	Gate            string
	ManualReason    string
	SupersededBy    string // static seed supersede (manual reason superseded)
	ToolClass       string // web-pipeline|network|wireless|offline-analysis|catalog-only|""
	Phase           string // discover|hunt|validate|report|offline|manual|""
	Platform        string // wsl|either|native|""
	Auth            string // ""|none|own-session|own-account|test-account
	Keys            []string
	TriggerSignals  []string // all must be present (seeded preconditions), unless TriggerAny
	TriggerAny      bool     // variant-table semantics: any one trigger kind fires a job
	ProducerMissing []string // trigger kinds with no producer yet (named)
	JobDriven       bool     // a variant-table row exists; false = legacy-owned when eligible
	HasMatch        bool     // variant has an attr Match filter: trigger-kind presence alone does not mint a job
}

// AccountContext is the hunt facts accounting judges
// against. Zero value = web hunt, nothing present, which
// is the honest default: everything non-auto names its
// blocker instead of disappearing.
type AccountContext struct {
	HuntKind      string // "web" (default) | "network" | "offline" | "all"
	Signals       map[string]bool
	Approvals     map[string]bool // approve classes granted this run
	SessionOwn    bool
	Keys          map[string]bool
	KeysKnown     bool // false: key flows get secondary key-unverified blocker, not a fake hole
	WSLAvailable  bool
	PlatformKnown bool // false: wsl flows get a secondary platform-unverified blocker, not a fake pass/fail
}

// FlowAccount is the one terminal row per distinct flow.
type FlowAccount struct {
	FlowID     string
	Tool       string
	State      State
	Reason     string   // primary named reason, closed taxonomy prefix
	Blockers   []string // every blocker that applies, hardest first
	UserAction string   // one step that unlocks the primary blocker; "" if none
	Executed   bool     // only ran/failed job records set this
	Jobs       int      // job records seen for this flow (all states)
	JobStates  map[State]int
}

// AccountFlows returns exactly one terminal row per
// distinct FlowID in inputs (duplicate input rows collapse
// to the first, counted by the caller via DistinctFlowIDs
// style checks -- here first wins and Jobs still merge).
// Job records, when present, decide the state by
// precedence ran > failed > blocked > deferred >
// observed > superseded > deduped; a flow with no job
// record is classified from context and NEVER marked
// executed. Manual and statically-superseded flows keep
// their manual/superseded row even if a stray job record
// exists (that record is an anomaly the row names).
func AccountFlows(inputs []FlowAccountInput, records []Record, ctx AccountContext) []FlowAccount {
	if ctx.HuntKind == "" {
		ctx.HuntKind = "web"
	}
	byFlow := map[string][]Record{}
	for _, r := range records {
		byFlow[r.Job.FlowID] = append(byFlow[r.Job.FlowID], r)
	}
	seen := map[string]bool{}
	var out []FlowAccount
	for _, in := range inputs {
		if seen[in.FlowID] {
			continue
		}
		seen[in.FlowID] = true
		acc := FlowAccount{FlowID: in.FlowID, Tool: in.Tool, JobStates: map[State]int{}}
		recs := byFlow[in.FlowID]
		acc.Jobs = len(recs)
		for _, r := range recs {
			acc.JobStates[r.State]++
		}
		gate := ParseGate(in.Gate)
		switch {
		case in.SupersededBy != "":
			acc.State = StateSuperseded
			acc.Reason = "superseded-by:" + in.SupersededBy + " (static seed row, never scheduled)"
			acc.Blockers = []string{acc.Reason}
		case gate.Kind == GateManual:
			acc.State = StateManual
			reason := in.ManualReason
			if reason == "" {
				reason = "unspecified"
			}
			acc.Reason = "manual:task-card:" + reason
			acc.Blockers = []string{acc.Reason}
			acc.UserAction = gate.UserAction
			if acc.Jobs > 0 {
				acc.Blockers = append(acc.Blockers,
					fmt.Sprintf("anomaly:manual-flow-has-%d-job-record(s)", acc.Jobs))
			}
		case len(recs) > 0:
			acc.State, acc.Reason = recordPrecedence(recs)
			acc.Executed = acc.State.Executed()
			acc.Blockers = distinctReasons(recs)
			if acc.State == StateBlocked {
				acc.UserAction = gate.UserAction
			}
		default:
			acc.State, acc.Reason, acc.Blockers, acc.UserAction = classifyNoRecord(in, gate, ctx)
		}
		out = append(out, acc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FlowID < out[j].FlowID })
	return out
}

func recordPrecedence(recs []Record) (State, string) {
	order := []State{StateRan, StateFailed, StateBlocked, StateDeferred,
		StateObserved, StateTaskCard, StateSuperseded, StateDeduped}
	for _, want := range order {
		for _, r := range recs {
			if r.State == want {
				reason := r.Reason
				if reason == "" {
					reason = string(want)
				}
				return want, reason
			}
		}
	}
	// Records exist but none in a known state: name the actual
	// state, never cry eligible-no-record over a real record.
	return recs[0].State, "job-record-state:" + string(recs[0].State)
}

func distinctReasons(recs []Record) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range recs {
		reason := r.Reason
		if reason == "" {
			reason = string(r.State)
		}
		if !seen[reason] {
			seen[reason] = true
			out = append(out, reason)
		}
	}
	sort.Strings(out)
	return out
}

// classifyNoRecord judges a flow that produced no job.
// Blocker order is hardest-first so the primary reason is
// the one a user action must clear first; every blocker
// is still listed (decideFlow's first-failure-only reason
// hid approve-required behind signal-absent -- census:
// signal check runs before approve there).
func classifyNoRecord(in FlowAccountInput, gate GateInfo, ctx AccountContext) (State, string, []string, string) {
	var blockers []string
	var state State
	var action string
	add := func(s State, reason, act string) {
		blockers = append(blockers, reason)
		if state == "" {
			state, action = s, act
		}
	}
	// Class/hunt mismatch: named not-applicable, not a skip.
	// Offline-analysis stays eligible in a web hunt only via
	// a staged artifact signal (below); catalog/network/
	// wireless are non-web by design (134 tools / 248 flows).
	if ctx.HuntKind == "web" {
		switch in.ToolClass {
		case "wireless":
			add(StateNotApplicable, "not-applicable:wireless-hardware (radio class, no web-hunt role)",
				"run it manually on your own hardware/lab if this surface matters")
		case "network":
			add(StateNotApplicable, "not-applicable:network-by-design (not in web-hunt denominator)",
				"run a network hunt / approve network-enum explicitly if this surface is in scope")
		case "catalog-only":
			add(StateNotApplicable, "not-applicable:catalog-only-by-design (not in web-hunt denominator)",
				"drive it manually from the task card if this tier is needed")
		}
	}
	if in.Platform == "wsl" {
		if ctx.PlatformKnown && !ctx.WSLAvailable {
			add(StateBlocked, "blocked:platform-wsl (linux-only flow, no usable WSL distro)",
				"run `shikari setup --only wsl` once; linux tools then install inside it")
		} else if !ctx.PlatformKnown {
			// Secondary only: never primary, never a fake pass.
			blockers = append(blockers, "platform-unverified:wsl")
		}
	}
	if (in.Auth != "" && in.Auth != "none") || gate.Kind == GateSession {
		if !ctx.SessionOwn {
			add(StateBlocked, "blocked:no-session (auth="+authOr(in.Auth, gate.Class)+")",
				"capture test-a/test-b own sessions at target choice")
		}
	}
	for _, k := range in.Keys {
		if ctx.Keys[k] {
			continue
		}
		if ctx.KeysKnown {
			add(StateBlocked, "blocked:key-missing:"+k,
				"add the named key once with `shikari keys add "+k+"`")
		} else {
			blockers = append(blockers, "key-unverified:"+k)
		}
	}
	if gate.Kind == GateApprove && !ctx.Approvals[gate.Class] {
		add(StateBlocked, "blocked:approve-required:"+gate.Class, gate.UserAction)
	}
	if gate.Kind == GateUnknown {
		add(StateBlocked, "blocked:unknown-gate:"+gate.Raw, gate.UserAction)
	}
	for _, pm := range in.ProducerMissing {
		add(StateProducerMissing, "producer-missing:"+pm,
			"none: SHIKARI must build the signal producer; variant is tabled, not faked")
	}
	if in.TriggerAny && len(in.TriggerSignals) > 0 {
		any := false
		for _, sig := range in.TriggerSignals {
			if ctx.Signals[sig] {
				any = true
			}
		}
		if !any {
			add(StateNotTriggered,
				"not-triggered:no-trigger-kind-present:"+strings.Join(in.TriggerSignals, "|"), "")
		}
	} else {
		for _, sig := range in.TriggerSignals {
			if !ctx.Signals[sig] {
				// A staged-artifact signal absent on an offline
				// flow is not-triggered, not a hole: no artifact
				// was staged this hunt.
				add(StateNotTriggered, "not-triggered:signal-absent:"+sig, "")
			}
		}
	}
	if state == "" && len(blockers) > 0 {
		// Only unverified secondary blockers (platform/key
		// state unknown to this layer): not-triggered is
		// also wrong, eligible-no-record would cry bug.
		// Name it blocked-unverified so the hole is visible
		// without faking a pass or a failure.
		return StateBlocked, "blocked-unverified:" + strings.Join(blockers, ","),
			blockers, "none: wire must pass platform/key facts into accounting"
	}
	if state == "" && in.JobDriven && in.HasMatch {
		// Trigger kind present but the variant's attr Match
		// filter minted no job (enqueueFrom drops Match=false
		// silently): that is not-triggered on attrs, not an
		// accounting bug. 0.160 muse.ai: exactly the 20
		// auto-gate Match variants cried eligible-no-record.
		return StateNotTriggered,
			"not-triggered:match-attrs-absent (trigger kind present, variant Match filter matched no signal)",
			[]string{"not-triggered:match-attrs-absent"}, ""
	}
	if state == "" && !in.JobDriven {
		return StateLegacyOwned,
			"legacy-owned:eligible, not job-driven (legacy selection decides; no multiflow execution claim)",
			[]string{"legacy-owned"}, ""
	}
	if state == "" {
		// Job-driven, everything present, still no job: loud bug.
		return StateEligibleNoRecord,
			"eligible-no-record:all-preconditions-met-but-no-job (accounting/scheduler bug)",
			[]string{"eligible-no-record"}, "none: SHIKARI must schedule it or name why not"
	}
	primary := ""
	for _, b := range blockers {
		if !strings.HasPrefix(b, "platform-unverified:") && !strings.HasPrefix(b, "key-unverified:") {
			primary = b
			break
		}
	}
	return state, primary, blockers, action
}

func authOr(auth, class string) string {
	if auth != "" {
		return auth
	}
	return "session:" + class
}

// AccountSummary counts accounts by state: distinct flows,
// deduped -- the headline a report may quote. Executed is
// counted separately and only from ran/failed rows.
func AccountSummary(accounts []FlowAccount) (byState map[State]int, executed int) {
	byState = map[State]int{}
	for _, a := range accounts {
		byState[a.State]++
		if a.Executed {
			executed++
		}
	}
	return byState, executed
}

// ValidateVariantTable names table defects that would
// silently lose or double-run flows when the table grows
// toward 586: duplicate/empty FlowID, unknown gate,
// supersedes pointing nowhere / at itself / in a cycle,
// a variant with no trigger kinds (can never fire, no
// record), negative MaxJobs, cost/priority out of the
// census bands (cost 1..100, priority 0..100). Empty
// result = table is schedulable as data; it says nothing
// about argv/parser readiness.
func ValidateVariantTable(variants []Variant) []string {
	var problems []string
	ids := map[string]int{}
	for _, v := range variants {
		ids[v.FlowID]++
	}
	for id, n := range ids {
		if n > 1 {
			problems = append(problems, fmt.Sprintf("duplicate FlowID %q x%d (byFlow keeps last, count lies)", id, n))
		}
		if id == "" {
			problems = append(problems, "empty FlowID variant")
		}
	}
	for _, v := range variants {
		if g := ParseGate(v.Gate); g.Kind == GateUnknown {
			problems = append(problems, fmt.Sprintf("%s unknown gate %q", v.FlowID, v.Gate))
		} else if g.Kind == GateManual {
			problems = append(problems, fmt.Sprintf("%s manual gate in variant table (manual flows are task cards, never jobs)", v.FlowID))
		} else if g.Kind == GateApprove && !g.Known {
			problems = append(problems, fmt.Sprintf("%s approve class %q not in census table (fail-closed per-run until classified)", v.FlowID, g.Class))
		}
		if len(v.TriggerKinds) == 0 {
			problems = append(problems, fmt.Sprintf("%s no trigger kinds (can never fire, leaves no record)", v.FlowID))
		}
		if v.MaxJobs < 0 {
			problems = append(problems, fmt.Sprintf("%s negative MaxJobs %d", v.FlowID, v.MaxJobs))
		}
		if v.Cost < 0 || v.Cost > 100 {
			problems = append(problems, fmt.Sprintf("%s cost %d outside census band 0..100", v.FlowID, v.Cost))
		}
		if v.Priority < 0 || v.Priority > 100 {
			problems = append(problems, fmt.Sprintf("%s priority %d outside band 0..100", v.FlowID, v.Priority))
		}
		for _, s := range v.Supersedes {
			if s == v.FlowID {
				problems = append(problems, fmt.Sprintf("%s supersedes itself", v.FlowID))
			} else if ids[s] == 0 {
				problems = append(problems, fmt.Sprintf("%s supersedes unknown flow %q", v.FlowID, s))
			}
		}
	}
	// Supersedes cycles: A wider than B wider than A can
	// never both be right; whichever runs first kills the
	// other by accident of order.
	edges := map[string][]string{}
	for _, v := range variants {
		// Merge, never overwrite: a duplicate FlowID row must
		// not erase the first row's edges and hide a cycle.
		edges[v.FlowID] = append(edges[v.FlowID], v.Supersedes...)
	}
	const (
		white = 0
		grey  = 1
		black = 2
	)
	color := map[string]int{}
	var visit func(string) bool
	visit = func(id string) bool {
		color[id] = grey
		for _, next := range edges[id] {
			if color[next] == grey {
				problems = append(problems, fmt.Sprintf("supersedes cycle through %s -> %s", id, next))
				return true
			}
			if color[next] == white && ids[next] > 0 && visit(next) {
				return true
			}
		}
		color[id] = black
		return false
	}
	for _, v := range variants {
		if color[v.FlowID] == white {
			visit(v.FlowID)
		}
	}
	sort.Strings(problems)
	return problems
}

// SupersedeClosure returns flow -> every flow it makes
// pointless, transitively. The pilot table already chains
// (full-tcp > top1000 > fast-top20) and listed both edges
// by hand; at 586 rows hand-listing transitive edges is
// exactly what gets forgotten, so the worklist closes
// over the graph itself.
func SupersedeClosure(variants []Variant) map[string]map[string]bool {
	direct := map[string][]string{}
	for _, v := range variants {
		direct[v.FlowID] = append(direct[v.FlowID], v.Supersedes...)
	}
	closure := map[string]map[string]bool{}
	var walk func(string, map[string]bool)
	walk = func(id string, acc map[string]bool) {
		for _, next := range direct[id] {
			if acc[next] {
				continue
			}
			acc[next] = true
			walk(next, acc)
		}
	}
	for _, v := range variants {
		acc := map[string]bool{}
		walk(v.FlowID, acc)
		delete(acc, v.FlowID) // cycle guard: never supersede self
		closure[v.FlowID] = acc
	}
	return closure
}
