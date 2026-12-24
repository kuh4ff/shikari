package tools

// Seeded-flow census + terminal accounting conversion
// (multiflow-all Lane 4, 22 Dec 2026). Every count here is
// computed live from SeedFlowRegistry + flow.json classes,
// never hardcoded: the registry comment still says
// "253 tools / 594 flows" while the live registry is
// 152 tools / 443 distinct flows post delete-catalog
// (pehle 244/586), which is exactly how a
// stale denominator survives. Census consumers (wire,
// doctor, report) should quote this, deduped, distinct.

import (
	"sort"
	"strings"

	"shikari/core/multiflow"
)

// SeededCensus is the distinct-count census of the seeded
// registry across every gate axis.
type SeededCensus struct {
	Tools          int
	Flows          int // distinct flow ids
	FlowRows       int // raw rows (== Flows when no dup ids)
	DuplicateIDs   []string
	Gates          map[string]int // exact gate string -> flows
	ApproveClasses map[string]int // class -> flows
	Manual         int
	Auto           int
	Approve        int
	ManualReasons  map[string]int // reason head -> flows
	Phases         map[string]int
	Platforms      map[string]int // flow-weighted set platform
	Auth           map[string]int
	KeyFlows       int
	Keys           map[string]int
	OfflineBudget  int
	SupersededBy   int
	ClassFlows     map[string]int // tool class -> flows
	ClassTools     map[string]int // tool class -> tools
	Signals        map[string]int // precondition signal -> flows
}

// CensusSeededFlows computes the census. Tool class comes
// from flow.json (LoadFlow); a seeded tool missing there
// counts under "<not-in-flow.json>" instead of vanishing.
func CensusSeededFlows() SeededCensus {
	reg := SeedFlowRegistry()
	classOf := map[string]string{}
	if flow, err := LoadFlow(); err == nil {
		for _, e := range flow.Tools {
			classOf[e.Name] = e.Class
		}
	}
	c := SeededCensus{
		Gates: map[string]int{}, ApproveClasses: map[string]int{},
		ManualReasons: map[string]int{}, Phases: map[string]int{},
		Platforms: map[string]int{}, Auth: map[string]int{},
		Keys: map[string]int{}, ClassFlows: map[string]int{},
		ClassTools: map[string]int{}, Signals: map[string]int{},
	}
	ids := map[string]int{}
	for _, set := range reg.Sets {
		c.Tools++
		class := classOf[set.Tool]
		if class == "" {
			class = "<not-in-flow.json>"
		}
		c.ClassTools[class]++
		c.ClassFlows[class] += len(set.Flows)
		c.Platforms[set.Platform] += len(set.Flows)
		for _, f := range set.Flows {
			c.FlowRows++
			ids[f.ID]++
			c.Gates[f.Gate]++
			c.Phases[f.Phase]++
			c.Auth[f.Preconditions.Auth]++
			switch {
			case f.Gate == FlowGateAuto:
				c.Auto++
			case f.Gate == FlowGateManual:
				c.Manual++
				head := strings.SplitN(f.ManualReason, ":", 2)[0]
				c.ManualReasons[head]++
			case strings.HasPrefix(f.Gate, "approve:"):
				c.Approve++
				c.ApproveClasses[strings.TrimPrefix(f.Gate, "approve:")]++
			}
			if len(f.Preconditions.Keys) > 0 {
				c.KeyFlows++
				for _, k := range f.Preconditions.Keys {
					c.Keys[k]++
				}
			}
			for _, s := range f.Preconditions.Signals {
				c.Signals[s]++
			}
			if f.Budget.Offline {
				c.OfflineBudget++
			}
			if f.SupersededBy != "" {
				c.SupersededBy++
			}
		}
	}
	c.Flows = len(ids)
	for id, n := range ids {
		if n > 1 {
			c.DuplicateIDs = append(c.DuplicateIDs, id)
		}
	}
	sort.Strings(c.DuplicateIDs)
	return c
}

// UnhonouredApproveClasses returns seeded approve classes
// NOT in honoured (the wire grant whitelist), with flow
// counts: those flows block approve-required forever in
// the worklist because no grant path exists. Lane 4
// census: honoured {portscan,payloads,bruteforce,exploit}
// left 9 classes / 39 flows unhonoured.
func (c SeededCensus) UnhonouredApproveClasses(honoured []string) map[string]int {
	ok := map[string]bool{}
	for _, h := range honoured {
		ok[h] = true
	}
	out := map[string]int{}
	for class, n := range c.ApproveClasses {
		if !ok[class] {
			out[class] = n
		}
	}
	return out
}

// SeededAccountInputs converts every seeded flow to the
// accounting shape, carrying gate/class/phase/platform/
// auth/keys/signals. producerMissing maps signal kind ->
// true for kinds with no producer yet (named by the wire
// lanes); flows needing one are producer-missing, never
// silently not-triggered.
func SeededAccountInputs(producerMissing map[string]bool) []multiflow.FlowAccountInput {
	reg := SeedFlowRegistry()
	classOf := map[string]string{}
	if flow, err := LoadFlow(); err == nil {
		for _, e := range flow.Tools {
			classOf[e.Name] = e.Class
		}
	}
	// Integration: job-driven is the dynamic bridge table
	// (hand-tuned + every seeded flow), not AllVariants
	// alone -- otherwise accounting would call 534 seeded
	// flows legacy-owned while the worklist schedules them.
	// On bridge-accounting error DynamicMultiflowVariants
	// returns the hand-tuned table, and accounting then
	// honestly reports the rest legacy-owned.
	dynamic, _, _ := DynamicMultiflowVariants()
	variantByID := map[string]multiflow.Variant{}
	for _, v := range dynamic {
		variantByID[v.FlowID] = v
	}
	var out []multiflow.FlowAccountInput
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			in := multiflow.FlowAccountInput{
				FlowID: f.ID, Tool: set.Tool, Gate: f.Gate,
				ManualReason: f.ManualReason, SupersededBy: f.SupersededBy,
				ToolClass: classOf[set.Tool], Phase: f.Phase,
				Platform: set.Platform, Auth: f.Preconditions.Auth,
				Keys:           append([]string{}, f.Preconditions.Keys...),
				TriggerSignals: append([]string{}, f.Preconditions.Signals...),
			}
			if v, ok := variantByID[f.ID]; ok {
				// Job-driven eligibility is the variant's
				// trigger kinds (any-of), not the seeded
				// preconditions (all-of): judging by seeded
				// signals cried eligible-no-record for
				// variants whose real trigger never fired.
				in.JobDriven = true
				in.HasMatch = v.Match != nil
				in.TriggerSignals = append([]string{}, v.TriggerKinds...)
				in.TriggerAny = true
				if v.Gate != "" {
					in.Gate = v.Gate
				}
			}
			for _, k := range f.Preconditions.Keys {
				// Key presence has no producer yet (no
				// key:* signal is minted anywhere); name
				// it instead of not-triggered.
				if producerMissing["key:*"] || producerMissing["key:"+k] {
					in.ProducerMissing = append(in.ProducerMissing, "key:"+k)
				}
			}
			for _, s := range f.Preconditions.Signals {
				if producerMissing[s] {
					in.ProducerMissing = append(in.ProducerMissing, s)
					continue
				}
				for kind := range producerMissing {
					if strings.HasSuffix(kind, ":*") &&
						strings.HasPrefix(s, strings.TrimSuffix(kind, "*")) {
						in.ProducerMissing = append(in.ProducerMissing, s)
						break
					}
				}
			}
			out = append(out, in)
		}
	}
	return out
}

// SeededTerminalAccounts is the no-miss guarantee in one
// call: one terminal row per distinct seeded flow (443
// today), job records deciding executed states, context
// classifying the rest. Manual/offline/catalog/network/
// wireless flows get named manual/not-applicable/
// not-triggered rows -- accounted, never auto-executed,
// never claimed ran.
func SeededTerminalAccounts(records []multiflow.Record, ctx multiflow.AccountContext, producerMissing map[string]bool) []multiflow.FlowAccount {
	return multiflow.AccountFlows(SeededAccountInputs(producerMissing), records, ctx)
}
