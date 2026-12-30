package tools

// Generic registry->Variant bridge (multiflow-all Lane1,
// 22 Dec 2026). User order: sabhi tool multiflow, ek bhi miss
// nahi -- the 391 seeded flows not yet job-driven (443 seeded
// distinct - 52 covered by pilot/recon/scan tables) must become
// worklist jobs without hand-writing a 391-row duplicate table
// that would drift from the seed registry the day either side
// changes.
//
// The bridge derives every Variant from SeedFlowRegistry data
// alone: gate, phase, platform, preconditions, budget, argv
// builder id, parser id and consumer all come from the flow's
// own registry row. Execution stays with the existing generic
// machinery, which already covers the whole registry:
// BuildFlowArgv (argv or a named FlowArgvGap) and
// ParseFlowOutput (typed records or a named parse status). A
// bridge variant is therefore "job-driven + accounted", never
// a claim that its argv builds or its tool ran: flows whose
// argv does not build end blocked argv-gap:<kind> at run time,
// flows whose trigger signal has no producer never mint and
// are named by BridgeSignalGaps, and manual flows end in one
// terminal task-card record. Census counts keep those buckets
// separate; merging them would be the fake count this lane
// exists to kill.
//
// Mapping (registry row -> Variant):
//   - gate auto        -> Gate "" (runs when triggered)
//   - gate approve:<c> -> Gate "approve:<c>" verbatim. Classes
//     the wire does not grant yet (dns, replay, offline-crack,
//     network-enum, ...) stay blocked approve-required:<c> by
//     name; no class is ever mapped onto another (payloads
//     approval must not unlock bruteforce/exploit/dns/...).
//   - gate manual      -> ManualReason "<reason>|class=<class>"
//     (ManualFlowClass), TriggerKinds ["scope.root"] so the
//     task card mints once per root at hunt start regardless
//     of precondition signals: accounting must not depend on a
//     signal that may never be produced. Never executes, in
//     observe mode too, and no approval unlocks it.
//   - auth own-session -> ExtraGate "session:own" (the grant
//     the wire already makes when live own sessions exist);
//     own-account/test-account -> "session:own-account" /
//     "session:test-account", which nothing grants yet, so
//     those flows block by name instead of running sessionless.
//   - preconditions Signals+Tech+ParamClass+Keys+Inputs ->
//     RequireKinds (all must be seen for the target; AND
//     semantics of decideFlow, with tech:<t> /
//     endpoint.param:<pc> / key:<k> / input:<name>
//     spellings). NEXT35: MinConfidence>0 bhi RequireKinds
//     me "confidence>=<x>" ban kar jata hai -- pehle bridge
//     presence-only tha, low-confidence signal par bhi job
//     mint ho jata tha jabki decideFlow wahi flow
//     signal-low-confidence par rokta tha. Confidence kind
//     ka producer abhi koi nahi (BridgeSignalGaps named
//     karega), isliye bridge side fail-closed hai, approve
//     token se bypass nahi hota. Seed me MinConfidence 0
//     hai har flow par, census asar 0. Aur
//     TriggerKinds = the FIRST declared signal only (the
//     primary input: host.live / endpoint.* in every seeded
//     two-signal flow). Triggering on every kind would mint
//     one job per kind with different fingerprints and run
//     the flow twice on the same input; primary-only minting
//     keeps job identity = flow+target+primary-input, and a
//     missing secondary ends blocked signal-absent:<kind>
//     until a checkpoint re-seed mints it again.
//   - consumer -> Produces declaration (candidate:<class>,
//     host.candidate / url.corpus / port.open by parser shape
//     for asset-store, none for evidence/none:<reason>). The
//     runner may only emit a produced signal from an actually
//     parsed record; the declaration alone mints nothing.
//   - budget -> Cost bucket (MaxRequests/TimeoutS), MaxJobs
//     from MaxTargets, Priority from phase+consumer value.
//   - superseded_by naming another flow id -> that flow's
//     variant Supersedes this one. (Today all 5 seeded
//     superseded_by values name tools, on manual flows, so no
//     Supersedes edge is minted; the census names them.)
//
// Existing hand-tuned tables (pilot/recon/scan) keep ownership
// of their FlowIDs: BridgeVariants excludes every FlowID in
// the existing table, seeded or not, so the merged table has
// no duplicate FlowID and the covered 52 keep their tuned
// Match/Cost/argv shapes. VerifyBridgeAccounting proves the
// partition: every seeded flow is in exactly one of
// {existing-covered, bridge}, nothing else, no dupes.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core/multiflow"
)

// BridgeCensus is the distinct-count accounting of one bridge
// build. All maps count distinct FlowIDs (the registry has no
// duplicate ids; Dupes names any if a future seed adds one).
type BridgeCensus struct {
	SeededTools    int
	SeededFlows    int // distinct seeded FlowIDs
	Dupes          []string
	Existing       int // distinct FlowIDs in the existing table
	ExistingSeeded int // existing FlowIDs that are seeded (covered)
	ExistingOnly   int // existing FlowIDs not seeded (pilot-only ids)
	Bridge         int // distinct bridge variants (= legacy remaining)
	BridgeTools    int // distinct tools with >=1 bridge variant
	Manual         int // bridge variants that are task cards
	NonManual      int
	ByGate         map[string]int // bridge only, verbatim gate
	ByPhase        map[string]int
	ByPlatform     map[string]int
	ByArgvBuilder  map[string]int
	ByParser       map[string]int
	ByParserClass  map[string]int
	ByConsumerKind map[string]int
	ByManualClass  map[string]int
	BySignal       map[string]int // non-manual bridge flows requiring the kind
	AuthGated      int            // bridge flows with a session ExtraGate
	MultiSignal    int            // non-manual bridge flows with >1 required kind
	NoSignal       int            // non-manual bridge flows with no required kind
	SupersededBy   map[string]string
}

// bridgeVariantFor derives one Variant from one registry row.
// supersedes is precomputed by BridgeVariants (reverse
// superseded_by edges that resolve to flow ids).
func bridgeVariantFor(set ToolFlowSet, f ToolFlow, supersedes []string) multiflow.Variant {
	v := multiflow.Variant{
		FlowID:     f.ID,
		Tool:       set.Tool,
		Supersedes: supersedes,
		ArgvShape:  "bridge:" + f.ArgvBuilder + " via BuildFlowArgv; parser " + f.Parser,
		TriggerNote: fmt.Sprintf("%s [phase=%s platform=%s consumer=%s]",
			f.Title, f.Phase, set.Platform, f.Consumer),
	}
	// NEXT37: manual task card uncapped hai (neeche wala
	// comment wahi kehta tha, par MaxTargets>0 wala manual
	// flow cap ho jata tha -- accounting card gayab).
	// Seed manual MaxTargets 0 hai, census asar 0.
	if f.Gate == FlowGateManual {
		v.MaxJobs = 0
	} else if f.Budget.MaxTargets > 0 {
		v.MaxJobs = f.Budget.MaxTargets
	} else {
		// Default per-flow cap on the hand-tuned tables' scale:
		// only 2 seeded flows declare MaxTargets, and an
		// uncapped host.live flow would mint one job per host
		// per checkpoint. Over-cap jobs defer by name
		// (max-jobs:<n>), never silently. Manual task cards
		// stay uncapped: accounting must not cap out.
		v.MaxJobs = 20
	}
	v.Cost = bridgeCost(f)
	v.Priority = bridgePriority(f)
	if f.Gate == FlowGateManual {
		v.ManualReason = f.ManualReason + "|class=" + ManualFlowClass(set.Tool, f)
		// Mint the task card at hunt start, once per root,
		// independent of precondition signals.
		v.TriggerKinds = []string{"scope.root"}
		return v
	}
	// NEXT36 gate/auth fail-closed parity: pehle gate typo
	// ("approve" bina class, "auto-typo", "") bridge me
	// Gate "" = auto ban jata tha, aur auth typo par koi
	// session ExtraGate hi nahi lagta tha (sessionless
	// run), jabki ledger dono ko blocked rakhta tha.
	// Validator JSON load par reject karta hai, par seed
	// registry code se banta hai. Ab invalid gate/auth
	// ungranted ExtraGate hai -- approve token se bypass
	// nahi hota, named blocked rehta hai.
	if validApproveGate(f.Gate) {
		v.Gate = f.Gate
		// NEXT37 approve-contract parity: unbounded ya
		// control-bina approve flow ungranted ExtraGate par
		// named blocked hai, approve token se bypass nahi.
		if gap := approveContractGap(f); gap != "" {
			v.ExtraGates = append(v.ExtraGates, "approve-contract:"+gap)
		}
	} else if f.Gate != FlowGateAuto {
		v.ExtraGates = append(v.ExtraGates, "gate:invalid:"+f.Gate)
	}
	// NEXT38 shape parity: phase/consumer/platform typo
	// bridge me ungranted ExtraGate hai -- pehle aisa flow
	// mint ho jata tha, Produces nil rehta tha aur output
	// kahin nahi jata tha, jabki ledger ab blocked hai.
	// Manual task card upar early-return hai, accounting
	// card shape typo par bhi gayab nahi hota.
	if kind, _ := flowShapeGap(f, set.Platform, true); kind != "" {
		val := map[string]string{"phase-invalid": f.Phase,
			"consumer-invalid": f.Consumer,
			"platform-invalid": set.Platform}[kind]
		v.ExtraGates = append(v.ExtraGates,
			strings.TrimSuffix(kind, "-invalid")+":invalid:"+val)
	}
	// NEXT39 negative-budget parity: negative bound wala
	// flow bridge me ungranted ExtraGate par named blocked
	// hai (ledger/argv parity); pehle MaxJobs default 20
	// par gir kar mint ho jata tha.
	if gap := flowBudgetGap(f); gap != "" {
		v.ExtraGates = append(v.ExtraGates, "budget:invalid:"+gap)
	}
	switch f.Preconditions.Auth {
	case "", "none":
	case "own-session":
		v.ExtraGates = append(v.ExtraGates, "session:own")
	default:
		v.ExtraGates = append(v.ExtraGates,
			"session:"+f.Preconditions.Auth)
	}
	var kinds []string
	kinds = append(kinds, f.Preconditions.Signals...)
	for _, tech := range f.Preconditions.Tech {
		kinds = append(kinds, "tech:"+tech)
	}
	for _, pc := range f.Preconditions.ParamClass {
		kinds = append(kinds, "endpoint.param:"+pc)
	}
	for _, key := range f.Preconditions.Keys {
		kinds = append(kinds, "key:"+key)
	}
	for _, in := range f.Preconditions.Inputs {
		kinds = append(kinds, "input:"+in)
	}
	if !validConfidence(f.Preconditions.MinConfidence) {
		// NEXT37: invalid threshold named producer-less gap
		// hai ("confidence>=NaN" jaisa jhootha naam nahi);
		// ledger bhi invalid-threshold par blocked hai.
		kinds = append(kinds, "invalid:min-confidence")
	} else if f.Preconditions.MinConfidence > 0 {
		kinds = append(kinds,
			fmt.Sprintf("confidence>=%.2f", f.Preconditions.MinConfidence))
	}
	// NEXT36: blank precondition entry pehle dedupStrings
	// me chupke se gir jata tha -- Signals [""] wala flow
	// scope.root fallback par mint ho jata tha jabki
	// ledger signal-absent blocked tha. Ab named invalid
	// kind producer-less gap hai, flow kabhi mint nahi.
	for _, group := range [][]string{f.Preconditions.Signals,
		f.Preconditions.Tech, f.Preconditions.ParamClass,
		f.Preconditions.Keys, f.Preconditions.Inputs} {
		for _, entry := range group {
			if strings.TrimSpace(entry) == "" {
				kinds = append(kinds, "invalid:empty-precondition")
			}
		}
	}
	kinds = dedupStrings(kinds)
	if len(kinds) == 0 {
		// No declared precondition: mint at hunt start rather
		// than never (a flow with no trigger is a silent miss).
		kinds = []string{"scope.root"}
	}
	v.TriggerKinds = kinds[:1]
	v.RequireKinds = kinds
	v.Produces = bridgeProduces(f)
	return v
}

// bridgeProduces declares the signal kinds a parsed run may
// emit, from the consumer contract. Evidence and none:<reason>
// consumers produce no trigger signal by design.
func bridgeProduces(f ToolFlow) []string {
	switch {
	case strings.HasPrefix(f.Consumer, "candidate:"):
		return []string{f.Consumer}
	case strings.HasPrefix(f.Consumer, "hunter:"):
		return []string{"candidate:hunter-" + strings.TrimPrefix(f.Consumer, "hunter:")}
	case f.Consumer == "asset-store":
		switch f.Parser {
		case "parseHostLines", "parseDNSRecords", "parseSubfinderJSON", "parseDnsxJSON":
			return []string{"host.candidate"}
		case "parseURLLines", "parseKatanaJSONL":
			return []string{"url.corpus"}
		case "parsePortLines", "parseNaabuJSON", "parseNmapXML":
			return []string{"port.open"}
		case "parseHttpxJSON":
			return []string{"host.live"}
		default:
			return []string{"asset.updated"}
		}
	default: // evidence, none:<reason>
		return nil
	}
}

// bridgeCost buckets declared budget into worklist cost units
// on the same scale as the hand-tuned tables (cheap 1-5, wide
// 8-20, full-sweep class capped at 100).
func bridgeCost(f ToolFlow) int {
	cost := 1
	if f.Budget.MaxRequests > 0 {
		cost += f.Budget.MaxRequests / 1000
	}
	if f.Budget.TimeoutS >= 1800 {
		cost += 4
	} else if f.Budget.TimeoutS >= 900 {
		cost += 2
	}
	if cost > 100 {
		cost = 100
	}
	return cost
}

// bridgePriority orders by phase (discover first) plus consumer
// value, inside the hand-tuned tables' 10-60 band.
func bridgePriority(f ToolFlow) int {
	base := map[string]int{
		"discover": 40, "hunt": 30, "validate": 35,
		"offline": 15, "report": 10, "manual": 5,
	}[f.Phase]
	return base + int(consumerValue(f.Consumer)*2)
}

func equalStrings(a, b []string) bool {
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

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, s := range a {
		seen[s]++
	}
	for _, s := range b {
		seen[s]--
		if seen[s] < 0 {
			return false
		}
	}
	return true
}

func containsString(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// BridgeVariants builds the bridge table for every seeded flow
// NOT already owned by the existing variant table, plus the
// census. Deterministic: registry order preserved.
func BridgeVariants(reg *FlowRegistry, existing []multiflow.Variant) ([]multiflow.Variant, BridgeCensus) {
	c := BridgeCensus{
		ByGate: map[string]int{}, ByPhase: map[string]int{},
		ByPlatform: map[string]int{}, ByArgvBuilder: map[string]int{},
		ByParser: map[string]int{}, ByParserClass: map[string]int{},
		ByConsumerKind: map[string]int{}, ByManualClass: map[string]int{},
		BySignal: map[string]int{}, SupersededBy: map[string]string{},
	}
	if reg == nil {
		return nil, c
	}
	existingIDs := map[string]bool{}
	for _, v := range existing {
		existingIDs[v.FlowID] = true
	}
	c.Existing = len(existingIDs)
	seeded := map[string]int{}
	bridgeTools := map[string]bool{}
	// Reverse superseded_by edges that resolve to flow ids.
	supersedes := map[string][]string{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			seeded[f.ID]++
		}
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.SupersededBy != "" {
				c.SupersededBy[f.ID] = f.SupersededBy
				if seeded[f.SupersededBy] > 0 {
					supersedes[f.SupersededBy] = append(supersedes[f.SupersededBy], f.ID)
				}
			}
		}
	}
	// NEXT40 distinct sach: duplicate set SeededTools
	// nahi badhata (probe: 2 set ek tool, SeededTools
	// jhootha 2 tha).
	seededToolSet := map[string]bool{}
	for _, set := range reg.Sets {
		seededToolSet[set.Tool] = true
	}
	c.SeededTools = len(seededToolSet)
	c.SeededFlows = len(seeded)
	for id, n := range seeded {
		if n > 1 {
			c.Dupes = append(c.Dupes, id)
		}
		if existingIDs[id] {
			c.ExistingSeeded++
		}
	}
	sort.Strings(c.Dupes)
	c.ExistingOnly = c.Existing - c.ExistingSeeded

	var out []multiflow.Variant
	// NEXT40 dup mint band: duplicate flow id par dusra
	// variant bhi mint ho jata tha (Bridge=2,
	// SeededFlows=1, census jhooth). Pehla sach, dup
	// census.Dupes me named rehta hai; Verify ab bhi
	// duplicate registry ko named error deta hai.
	minted := map[string]bool{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if existingIDs[f.ID] || minted[f.ID] {
				continue
			}
			minted[f.ID] = true
			v := bridgeVariantFor(set, f, supersedes[f.ID])
			out = append(out, v)
			bridgeTools[set.Tool] = true
			c.ByGate[f.Gate]++
			c.ByPhase[f.Phase]++
			c.ByPlatform[set.Platform]++
			c.ByArgvBuilder[f.ArgvBuilder]++
			c.ByParser[f.Parser]++
			c.ByParserClass[FlowParserClass(f.Parser)]++
			c.ByConsumerKind[strings.SplitN(f.Consumer, ":", 2)[0]]++
			if f.Gate == FlowGateManual {
				c.Manual++
				c.ByManualClass[ManualFlowClass(set.Tool, f)]++
				continue
			}
			c.NonManual++
			// NEXT37 census sach: AuthGated sirf session
			// ExtraGate ginna hai (gate:invalid/
			// approve-contract auth nahi hai), aur NoSignal
			// asal me ginna hai -- pehle field kabhi
			// increment hi nahi hota tha, hamesha jhootha 0.
			// NoSignal = koi declared precondition kind
			// nahi, scope.root fallback par mint hone wala.
			for _, g := range v.ExtraGates {
				if strings.HasPrefix(g, "session:") {
					c.AuthGated++
					break
				}
			}
			p := f.Preconditions
			if len(p.Signals)+len(p.Tech)+len(p.ParamClass)+
				len(p.Keys)+len(p.Inputs) == 0 &&
				p.MinConfidence == 0 {
				c.NoSignal++
			}
			if len(v.RequireKinds) > 1 {
				c.MultiSignal++
			}
			for _, kind := range v.RequireKinds {
				c.BySignal[kind]++
			}
		}
	}
	c.Bridge = len(out)
	c.BridgeTools = len(bridgeTools)
	return out, c
}

// VerifyBridgeAccounting proves no seeded flow is missed or
// double-owned: seeded = existing-covered + bridge, disjoint,
// no duplicate FlowID anywhere in the merged table, every
// manual seeded flow is a bridge task card, every bridge
// variant has a trigger, and bridge gates match the registry
// verbatim. Returns a named error on the first violation.
func VerifyBridgeAccounting(reg *FlowRegistry, existing, bridge []multiflow.Variant) error {
	if reg == nil {
		return fmt.Errorf("bridge accounting: nil registry")
	}
	seeded := map[string]ToolFlow{}
	seededTool := map[string]string{}
	seededPlatform := map[string]string{}
	seededSet := map[string]ToolFlowSet{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if _, dup := seeded[f.ID]; dup {
				return fmt.Errorf("bridge accounting: duplicate seeded flow id %q", f.ID)
			}
			seeded[f.ID] = f
			seededTool[f.ID] = set.Tool
			seededPlatform[f.ID] = set.Platform
			seededSet[f.ID] = set
		}
	}
	supersedes := map[string][]string{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.SupersededBy != "" {
				if _, ok := seeded[f.SupersededBy]; ok {
					supersedes[f.SupersededBy] = append(supersedes[f.SupersededBy], f.ID)
				}
			}
		}
	}
	owner := map[string]string{}
	for _, v := range existing {
		if prev, dup := owner[v.FlowID]; dup {
			return fmt.Errorf("bridge accounting: flow %q owned by both %s and existing table", v.FlowID, prev)
		}
		owner[v.FlowID] = "existing"
	}
	for _, v := range bridge {
		if prev, dup := owner[v.FlowID]; dup {
			return fmt.Errorf("bridge accounting: flow %q owned by both %s and bridge", v.FlowID, prev)
		}
		owner[v.FlowID] = "bridge"
		f, ok := seeded[v.FlowID]
		if !ok {
			return fmt.Errorf("bridge accounting: bridge variant %q is not a seeded flow (invented id)", v.FlowID)
		}
		if v.Tool != seededTool[v.FlowID] {
			return fmt.Errorf("bridge accounting: %q tool %q != registry tool %q", v.FlowID, v.Tool, seededTool[v.FlowID])
		}
		if len(v.TriggerKinds) == 0 {
			return fmt.Errorf("bridge accounting: %q has no trigger kind (silent miss)", v.FlowID)
		}
		switch {
		case f.Gate == FlowGateManual:
			if v.ManualReason == "" {
				return fmt.Errorf("bridge accounting: manual flow %q has no task-card reason", v.FlowID)
			}
			if v.Gate != "" || len(v.ExtraGates) > 0 {
				return fmt.Errorf("bridge accounting: manual flow %q carries an unlockable gate", v.FlowID)
			}
		case validApproveGate(f.Gate):
			if v.Gate != f.Gate {
				return fmt.Errorf("bridge accounting: %q gate %q != registry gate %q", v.FlowID, v.Gate, f.Gate)
			}
			if v.ManualReason != "" {
				return fmt.Errorf("bridge accounting: approve flow %q marked manual", v.FlowID)
			}
		case f.Gate == FlowGateAuto:
			if v.Gate != "" || v.ManualReason != "" {
				return fmt.Errorf("bridge accounting: auto flow %q carries gate/manual %q/%q", v.FlowID, v.Gate, v.ManualReason)
			}
		default:
			// NEXT37: invalid gate bridge me ungranted
			// gate:invalid ExtraGate hai; pehle verify
			// "approve:" prefix par Gate verbatim maangta
			// tha (poori table fallback) aur auto-typo par
			// ExtraGate check hi nahi karta tha. Ab shape
			// exact verify hota hai.
			if v.Gate != "" || v.ManualReason != "" ||
				!containsString(v.ExtraGates, "gate:invalid:"+f.Gate) {
				return fmt.Errorf("bridge accounting: invalid-gate flow %q gate/manual/extra %q/%q/%v, want ungranted gate:invalid:%s", v.FlowID, v.Gate, v.ManualReason, v.ExtraGates, f.Gate)
			}
		}
		if f.Gate != FlowGateManual {
			// NEXT37: auth/approve-contract ExtraGate gir
			// jaye to verify pehle pass ho jata tha --
			// sessionless/contract-bina mint accounting me
			// dikhta hi nahi tha. Expected shape exact hai.
			wantSession := ""
			switch f.Preconditions.Auth {
			case "", "none":
			case "own-session":
				wantSession = "session:own"
			default:
				wantSession = "session:" + f.Preconditions.Auth
			}
			for _, g := range v.ExtraGates {
				if strings.HasPrefix(g, "session:") && g != wantSession {
					return fmt.Errorf("bridge accounting: %q session gate %q, want %q", v.FlowID, g, wantSession)
				}
			}
			if wantSession != "" && !containsString(v.ExtraGates, wantSession) {
				return fmt.Errorf("bridge accounting: %q missing session gate %q", v.FlowID, wantSession)
			}
			if gap := approveContractGap(f); gap != "" {
				if !containsString(v.ExtraGates, "approve-contract:"+gap) {
					return fmt.Errorf("bridge accounting: %q missing approve-contract gate %q", v.FlowID, gap)
				}
			} else {
				for _, g := range v.ExtraGates {
					if strings.HasPrefix(g, "approve-contract:") {
						return fmt.Errorf("bridge accounting: %q carries stray approve-contract gate %q", v.FlowID, g)
					}
				}
			}
			// NEXT38: shape ExtraGate exact verify hai --
			// gir jaye to shape-typo flow mint accounting
			// me sach dikhega hi nahi, stray ho to sach
			// flow bina wajah blocked dikhega.
			wantShape := ""
			if kind, _ := flowShapeGap(f, seededPlatform[v.FlowID], true); kind != "" {
				val := map[string]string{"phase-invalid": f.Phase,
					"consumer-invalid": f.Consumer,
					"platform-invalid": seededPlatform[v.FlowID]}[kind]
				wantShape = strings.TrimSuffix(kind, "-invalid") + ":invalid:" + val
			}
			for _, g := range v.ExtraGates {
				if (strings.HasPrefix(g, "phase:invalid:") ||
					strings.HasPrefix(g, "consumer:invalid:") ||
					strings.HasPrefix(g, "platform:invalid:")) && g != wantShape {
					return fmt.Errorf("bridge accounting: %q shape gate %q, want %q", v.FlowID, g, wantShape)
				}
			}
			if wantShape != "" && !containsString(v.ExtraGates, wantShape) {
				return fmt.Errorf("bridge accounting: %q missing shape gate %q", v.FlowID, wantShape)
			}
		}
		// NEXT39 verify exact derived shape: pehle
		// RequireKinds/TriggerKinds/Produces/MaxJobs/
		// Supersedes tamper verify pass kar deta tha --
		// key:/input:/confidence kind gira kar variant
		// scope.root par mint ho sakta tha, Produces
		// jhootha signal daava kar sakta tha, MaxJobs 0
		// uncapped ban jata tha, aur accounting sach
		// dikhta tha. Bridge variant registry se derived
		// hai; derived shape se farq = accounting jhooth.
		want := bridgeVariantFor(seededSet[v.FlowID], f, supersedes[v.FlowID])
		if !equalStrings(v.RequireKinds, want.RequireKinds) {
			return fmt.Errorf("bridge accounting: %q require kinds %v, want derived %v", v.FlowID, v.RequireKinds, want.RequireKinds)
		}
		if !equalStrings(v.TriggerKinds, want.TriggerKinds) {
			return fmt.Errorf("bridge accounting: %q trigger kinds %v, want derived %v", v.FlowID, v.TriggerKinds, want.TriggerKinds)
		}
		if !equalStringSets(v.Produces, want.Produces) {
			return fmt.Errorf("bridge accounting: %q produces %v, want derived %v", v.FlowID, v.Produces, want.Produces)
		}
		if !equalStringSets(v.ExtraGates, want.ExtraGates) {
			return fmt.Errorf("bridge accounting: %q extra gates %v, want derived %v", v.FlowID, v.ExtraGates, want.ExtraGates)
		}
		if !equalStringSets(v.Supersedes, want.Supersedes) {
			return fmt.Errorf("bridge accounting: %q supersedes %v, want derived %v", v.FlowID, v.Supersedes, want.Supersedes)
		}
		if v.MaxJobs != want.MaxJobs {
			return fmt.Errorf("bridge accounting: %q max jobs %d, want derived %d", v.FlowID, v.MaxJobs, want.MaxJobs)
		}
	}
	for id := range seeded {
		if owner[id] == "" {
			return fmt.Errorf("bridge accounting: seeded flow %q missed by both tables", id)
		}
	}
	return nil
}

// BridgeSignalGaps names required signal kinds with no known
// producer: kind -> sorted bridge FlowIDs that can never mint
// until a producer lands. producedKinds is the caller's honest
// producer inventory; this function invents none.
func BridgeSignalGaps(bridge []multiflow.Variant, producedKinds map[string]bool) map[string][]string {
	gaps := map[string][]string{}
	for _, v := range bridge {
		if v.ManualReason != "" {
			continue // task cards mint on scope.root by design
		}
		for _, kind := range v.RequireKinds {
			if !producedKinds[kind] {
				gaps[kind] = append(gaps[kind], v.FlowID)
			}
		}
	}
	for kind := range gaps {
		sort.Strings(gaps[kind])
	}
	return gaps
}

// BridgeArgvCensus counts bridge flows by BuildFlowArgv
// outcome under one synthetic input: built (split verified /
// unverified) vs named gap kinds. Built+gaps always equals
// the bridge total; a no-builder flow is accounted, not
// silently dropped, and never counted as executable.
type BridgeArgvCensus struct {
	Total           int
	Built           int
	BuiltVerified   int
	BuiltUnverified int
	Gaps            map[string]int
	GapFlows        map[string][]string
}

func BridgeArgvCensusFor(reg *FlowRegistry, bridge []multiflow.Variant, in FlowArgvInput) BridgeArgvCensus {
	c := BridgeArgvCensus{Gaps: map[string]int{}, GapFlows: map[string][]string{}}
	bridgeIDs := map[string]bool{}
	for _, v := range bridge {
		bridgeIDs[v.FlowID] = true
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if !bridgeIDs[f.ID] {
				continue
			}
			c.Total++
			res, err := BuildFlowArgv(set.Tool, f, in)
			if err != nil {
				kind := "other"
				if g, ok := err.(*FlowArgvGap); ok {
					kind = g.Kind
				}
				c.Gaps[kind]++
				c.GapFlows[kind] = append(c.GapFlows[kind], f.ID)
				continue
			}
			c.Built++
			if res.FlagsVerified {
				c.BuiltVerified++
			} else {
				c.BuiltUnverified++
			}
		}
	}
	for kind := range c.GapFlows {
		sort.Strings(c.GapFlows[kind])
	}
	return c
}

// LookupSeededFlow resolves a FlowID to its registry row for
// the generic runner (BuildFlowArgv / ParseFlowOutput inputs)
// without a second hand-maintained table.
func LookupSeededFlow(reg *FlowRegistry, flowID string) (tool, platform string, f ToolFlow, ok bool) {
	if reg == nil {
		return "", "", ToolFlow{}, false
	}
	for _, set := range reg.Sets {
		for _, flow := range set.Flows {
			if flow.ID == flowID {
				return set.Tool, set.Platform, flow, true
			}
		}
	}
	return "", "", ToolFlow{}, false
}

// FlowArgvInputFromJob maps a bridge job's target+attrs onto
// BuildFlowArgv input. Attr names are the runner contract:
// base_url, url, host, domain, input_file, output_file,
// output_base, wordlist, template, query, keyword, ports,
// service, user_list, pass_list, hash_file, hash_mode.
// Missing attrs stay empty: BuildFlowArgv then returns its
// named missing-input gap instead of guessing.
func FlowArgvInputFromJob(job multiflow.Job, scopeHosts []string, approvals map[string]bool, hostCapRate int) FlowArgvInput {
	a := job.Attrs
	in := FlowArgvInput{
		Target: job.Target, BaseURL: a["base_url"], URL: a["url"],
		Host: a["host"], Domain: a["domain"], InputFile: a["input_file"],
		OutputFile: a["output_file"], OutputBase: a["output_base"],
		Wordlist: a["wordlist"], Template: a["template"], Query: a["query"],
		Keyword: a["keyword"], Ports: a["ports"], Service: a["service"],
		HostsCSV: a["hosts_csv"], URLsCSV: a["urls_csv"],
		OASTServer: a["oast_server"],
		UserList:   a["user_list"], PassList: a["pass_list"],
		HashFile: a["hash_file"], HashMode: a["hash_mode"],
		ScopeHosts: scopeHosts, Approvals: approvals, HostCapRate: hostCapRate,
		Targets: 1,
	}
	if in.Host == "" {
		in.Host = job.Target
	}
	if in.Domain == "" {
		in.Domain = job.Target
	}
	if in.BaseURL == "" && !strings.Contains(job.Target, "://") {
		in.BaseURL = "https://" + job.Target
	}
	if in.URL == "" {
		in.URL = in.BaseURL
	}
	// Lease next6: bounded-list placeholders fall back to the
	// job's own proven host/URL (one item); lane M stamps a
	// capped corpus list when it can prove one.
	if in.HostsCSV == "" {
		in.HostsCSV = in.Host
	}
	if in.URLsCSV == "" {
		in.URLsCSV = in.URL
	}
	return in
}

// DynamicMultiflowVariants is the integration table: the
// hand-tuned AllVariants plus one bridge variant for every
// seeded flow they do not already own. Built live from the
// registry on every call -- no hardcoded flow count -- so a
// catalog/seed change in a sibling lane changes the
// denominator here, in the wire and in accounting together.
// VerifyBridgeAccounting runs inside: a non-nil error means
// the merged table would miss or double-own a seeded flow
// and the caller must fall back loudly, never schedule it.
func DynamicMultiflowVariants() ([]multiflow.Variant, BridgeCensus, error) {
	reg := SeedFlowRegistry()
	existing := multiflow.AllVariants()
	bridge, census := BridgeVariants(reg, existing)
	if err := VerifyBridgeAccounting(reg, existing, bridge); err != nil {
		return existing, census, err
	}
	out := make([]multiflow.Variant, 0, len(existing)+len(bridge))
	out = append(out, existing...)
	out = append(out, bridge...)
	return out, census, nil
}
