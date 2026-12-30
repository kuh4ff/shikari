package main

// NEXT146: runner execution order rank-driven (10 rank + 1
// hpp phase-pin named, 11/11 rank daava nahi) + reserve
// kharch poora ek ReserveLedger se teen class me (chain /
// authz-api-race / release-back), release-back asal dusri
// pass not-tested point par. Kul volume 3600 waisa hi
// (aggressive 18000 journal scale line se), payload-probe/
// post/ws volume iske bahar seema named. Budget approve ka
// badal kabhi nahi: bina own-pair/approve consumer blocked
// named ran 0, hissa release pool me.

import (
	"context"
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
	"shikari/core/planner"
	"shikari/core/watchdog"
	"shikari/discovery"
)

// deepResult ek table closure ka natija. Summary line
// closure khud print karta hai (ek hi raasta, result me
// summary nahi) -- verbatim block ka print waisa hi.
type deepResult struct {
	Candidates []core.Candidate
	Probes     int
	Skips      []string
	Capped     bool
}

// deepRunnerEntry ek budget runner ek entry. Name budget
// spec wala hi naam (do naam-suchi nahi), Phase pin wajah
// ke saath, FixedIndex aaj ka kram tie-break ke liye.
// Run closure me aaj ka block verbatim hai (session loop,
// confirm jodi, sink, summary/skip print andar); inv aur
// leaseOverride release-back dusri pass ke liye hain
// (filtered inventory + pass cap), aam pass me blockInv +
// 0 (plan lease).
type deepRunnerEntry struct {
	Name       string
	Phase      int
	FixedIndex int
	PinReason  string
	Run        func(ctx context.Context, inv discovery.Inventory, leaseOverride int) deepResult
}

const hppPinReason146 = "hpp payloads-block ke bahar ka purana vyavhar, phase pin NEXT146; phase 1 me lana alag wave ka faisla"

// orderDeepRunners phase ke andar rank sort karta hai:
// phase 1 allocation value desc, tie par FixedIndex
// (stable, naam-kram kabhi nahi); phase 2 pinned baad me
// fixed kram. Allocator inactive (value sab 0) par kram
// aaj ka fixed kram byte-for-byte hai.
func orderDeepRunners(entries []deepRunnerEntry, plan *planner.BudgetPlan) []deepRunnerEntry {
	out := append([]deepRunnerEntry{}, entries...)
	value := func(name string) int {
		if a, ok := plan.AllocationFor(name); ok {
			return a.Value
		}
		return 0
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Phase != out[j].Phase {
			return out[i].Phase < out[j].Phase
		}
		if out[i].Phase == 1 {
			vi, vj := value(out[i].Name), value(out[j].Name)
			if vi != vj {
				return vi > vj
			}
		}
		return out[i].FixedIndex < out[j].FixedIndex
	})
	return out
}

// appendBudgetJournalRow budget.jsonl me ek row jodta hai.
// Journal fail hunt fail nahi karta, naam se bolta hai.
func appendBudgetJournalRow(runDir string, row map[string]any) {
	if runDir == "" {
		return
	}
	if _, ok := row["ts"]; !ok {
		row["ts"] = time.Now().Format(time.RFC3339)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		fmt.Println("hunt: budget journal unavailable:", core.Redact(err.Error()))
		return
	}
	f, err := os.OpenFile(filepath.Join(runDir, "budget.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Println("hunt: budget journal write failed:", core.Redact(err.Error()))
		return
	}
	_ = json.NewEncoder(f).Encode(row)
	_ = f.Close()
}

// writeExecutionOrderJournal pehle runner se pehle planned
// kram journal karta hai (naam, value, lease, phase, pin
// wajah, allocator active/inactive named). Hunt beech me
// mare to bhi planned kram journal me hai.
func writeExecutionOrderJournal(runDir string, ordered []deepRunnerEntry, plan *planner.BudgetPlan, aggressive bool) {
	type plannedRow struct {
		Name       string `json:"name"`
		Value      int    `json:"value"`
		Lease      int    `json:"lease"`
		BaseCap    int    `json:"base_cap"`
		Phase      int    `json:"phase"`
		FixedIndex int    `json:"fixed_index"`
		PinReason  string `json:"pin_reason,omitempty"`
	}
	planned := make([]plannedRow, 0, len(ordered))
	for _, e := range ordered {
		a, _ := plan.AllocationFor(e.Name)
		lease := a.Lease
		if aggressive && lease > 0 {
			lease *= 5
		}
		planned = append(planned, plannedRow{Name: e.Name, Value: a.Value, Lease: lease,
			BaseCap: a.BaseCap, Phase: e.Phase, FixedIndex: e.FixedIndex, PinReason: e.PinReason})
	}
	active := plan != nil && plan.Active
	volume := 3600
	scale := "reserve-scale: normal (aggressive nahi), kul volume 3600"
	if aggressive {
		volume = 18000
		scale = "reserve-scale: aggressive x5 capped (NEXT142d), kul volume 18000, order value se waisa hi -- aggressive order nahi badalta, sirf volume"
	}
	appendBudgetJournalRow(runDir, map[string]any{
		"event": "execution-order", "planned": planned,
		"allocator_active": active,
		"allocator_note": map[bool]string{true: "allocator active: phase-1 order allocation value desc, tie FixedIndex; 10 rank + 1 hpp phase-pinned named",
			false: "allocator inactive named: hypothesis nahi, value sab 0, stable sort = aaj ka fixed kram byte-for-byte"}[active],
		"pins": []map[string]any{
			{"name": "payload-probe", "phase": 0, "pin_reason": "phase 0 pinned pehle: budget runner nahi, fuzzable order usi ke liye banta hai, volume 3600 ke bahar seema named"},
			{"name": "post-probe", "phase": 2, "pin_reason": "phase 2 pinned baad me: budget runner nahi, waisi hi jagah, volume 3600 ke bahar seema named"},
			{"name": "ws-probe", "phase": 2, "pin_reason": "phase 2 pinned baad me: budget runner nahi, waisi hi jagah, volume 3600 ke bahar seema named"},
			{"name": "hpp-deep", "phase": 2, "pin_reason": hppPinReason146},
		},
		"aggressive": aggressive, "total_volume": volume, "scale_note": scale,
		"reason": "10 rank + 1 phase-pinned wajah ke saath (11/11 rank daava nahi); lease kata runner bhi chalega floor 75% par -- order value se, volume lease se, dono alag column; authz-heavy hunt me injection value base 5/hypothesis ke aas-paas, order lagbhag fixed jaisa, asal kharch reserve consumer hai",
	})
}

// runnerExecutedRecord har runner ke baad ka journal hisaab.
type runnerExecutedRecord struct {
	Name       string `json:"name"`
	Probes     int    `json:"probes"`
	Candidates int    `json:"candidates"`
	Capped     bool   `json:"capped"`
	Skips      int    `json:"skips"`
}

// runDeepTable table chalane wala ek loop: Beat +
// watchedDeep watchdog + candidate append/partial-sink +
// noteDeep(probes) + runner-executed journal row. Isse
// zyada nahi -- har runner ek hi raasta, partial-sink
// bhoolna namumkin. Planned me hai par executed me nahi =
// nahi chala (watchdog/deadline wajah skip me named).
func runDeepTable(runDir string, ordered []deepRunnerEntry, inv discovery.Inventory,
	ckpt *checkpoint.Log, beat func(string), noteDeep func(int),
	appendCands func([]core.Candidate)) []runnerExecutedRecord {
	var executed []runnerExecutedRecord
	for _, e := range ordered {
		if beat != nil {
			beat(e.Name)
		}
		entry := e
		cands, res, skips := watchedDeep("hunt", entry.Name, watchdog.DeepRunnerTimeout(), ckpt,
			func(ctx context.Context) ([]core.Candidate, deepResult, []string) {
				r := entry.Run(ctx, inv, 0)
				return r.Candidates, r, r.Skips
			})
		// Watchdog timeout par res zero hai, skips me wajah
		// named hai; partial candidate sink se bacha hai.
		if appendCands != nil && len(cands) > 0 {
			appendCands(cands)
		}
		appendPartialCandidates(runDir, cands)
		if noteDeep != nil {
			noteDeep(res.Probes)
		}
		rec := runnerExecutedRecord{Name: entry.Name, Probes: res.Probes,
			Candidates: len(cands), Capped: res.Capped, Skips: len(skips)}
		executed = append(executed, rec)
		appendBudgetJournalRow(runDir, map[string]any{
			"event": "runner-executed", "name": rec.Name, "probes": rec.Probes,
			"candidates": rec.Candidates, "capped": rec.Capped, "skips": rec.Skips,
			"skip_reasons": skips,
			"reason":       "planned-vs-executed farak journal se sabit: planned me hai par executed row nahi = nahi chala, wajah watchdog/deadline row se judegi",
		})
	}
	return executed
}

// budgetLeaseOverrideOpts release-back pass ka lease
// lagata hai; override 0 par plan lease waisa hi.
func budgetLeaseOverrideOpts(opts core.RunOptions, plan *planner.BudgetPlan, runner string, override int) core.RunOptions {
	if override > 0 {
		opts.BudgetLease = override
		return opts
	}
	return budgetLeaseOpts(opts, plan, runner)
}

// reserveLedger reserve ka ek hi accountant hai. Class
// teen: chain, authz-api-race, release-back. Har kharch
// TrySpend se fail-closed (NEXT142e overrun usool ledger
// star par): class cap se zyada maanga to kharch 0, wajah
// named, ReserveLeft negative kabhi nahi.
type reserveLedger struct {
	Total      int
	ChainCap   int
	AuthzCap   int
	Spent      map[string]int
	ScaleNote  string
	Aggressive bool
	// OnSpend journal callback (authz/release rows; chain
	// aggregate row chain generation journal se aata hai,
	// double-count nahi).
	OnSpend func(class string, n int, reason string)
}

func newReserveLedger(plan *planner.BudgetPlan, scaledReserve int, scaleNote string, aggressive bool) *reserveLedger {
	l := &reserveLedger{Total: scaledReserve, ScaleNote: scaleNote, Aggressive: aggressive,
		Spent: map[string]int{"chain": 0, "authz-api-race": 0, "release-back": 0}}
	if plan == nil || scaledReserve <= 0 {
		l.Total = 0
		if scaledReserve > 0 {
			l.Total = scaledReserve
			l.ChainCap = scaledReserve
		}
		return l
	}
	if plan.Reserve > 0 && scaledReserve != plan.Reserve {
		// Aggressive scaled reserve: class cap anupaat se,
		// kul scaled hi. Per-hop cap 24 waisa hi rehta hai.
		l.ChainCap = plan.ReserveChainCap * scaledReserve / plan.Reserve
		if l.ChainCap > scaledReserve {
			l.ChainCap = scaledReserve
		}
		l.AuthzCap = scaledReserve - l.ChainCap
	} else {
		l.ChainCap = plan.ReserveChainCap
		l.AuthzCap = plan.ReserveAuthzCap
		if l.ChainCap+l.AuthzCap != scaledReserve {
			// Purana plan (class split nahi): chain floor 77,
			// bacha authz-api-race, kul wahi.
			l.ChainCap = 77
			if l.ChainCap > scaledReserve {
				l.ChainCap = scaledReserve
			}
			l.AuthzCap = scaledReserve - l.ChainCap
		}
	}
	return l
}

func (l *reserveLedger) spentTotal() int {
	n := 0
	for _, v := range l.Spent {
		n += v
	}
	return n
}

// Left bacha reserve hai, kabhi negative nahi.
func (l *reserveLedger) Left() int {
	left := l.Total - l.spentTotal()
	if left < 0 {
		return 0
	}
	return left
}

// RemainingFor class ka bacha cap hai. Release-back pool
// chain+authz ke unspent hisse se banta hai.
func (l *reserveLedger) RemainingFor(class string) int {
	switch class {
	case "chain":
		if r := l.ChainCap - l.Spent["chain"]; r > 0 {
			return r
		}
	case "authz-api-race":
		if r := l.AuthzCap - l.Spent["authz-api-race"]; r > 0 {
			return r
		}
	case "release-back":
		return l.Left()
	}
	return 0
}

// TrySpend fail-closed kharch hai.
func (l *reserveLedger) TrySpend(class string, n int, reason string) (bool, string) {
	if n <= 0 {
		return false, fmt.Sprintf("reserve-spend refused: class %s n=%d, kharch 0 wajah named", class, n)
	}
	if _, ok := l.Spent[class]; !ok {
		return false, fmt.Sprintf("reserve-spend refused: ajnabi class %q, kharch 0 wajah named", class)
	}
	if rem := l.RemainingFor(class); n > rem {
		return false, fmt.Sprintf("reserve-spend fail-closed: class %s maanga %d, bacha cap %d, kharch 0, ReserveLeft negative nahi (NEXT142e overrun usool)", class, n, rem)
	}
	l.Spent[class] += n
	if l.OnSpend != nil && class != "chain" {
		l.OnSpend(class, n, reason)
	}
	return true, ""
}

// Reconcile teen class kharch + left = reserve hisaab hai.
func (l *reserveLedger) Reconcile() (chain, authz, release, left int, ok bool) {
	chain = l.Spent["chain"]
	authz = l.Spent["authz-api-race"]
	release = l.Spent["release-back"]
	left = l.Left()
	ok = chain+authz+release+left == l.Total
	return
}

// reserveConsumerInput hunt-end reserve consumer +
// release-back ka saaman. AuthzProbe injected hai taaki
// lab twin par asal pass sabit ho; production default
// neeche hai (own pair swap re-probe).
type reserveConsumerInput struct {
	RunDir     string
	Plan       *planner.BudgetPlan
	Ledger     *reserveLedger
	Hyps       []planner.Hypothesis
	Cells      []core.CellRecord
	Inv        discovery.Inventory
	Sessions   []core.Session
	Approved   map[string]bool
	Client     *core.Client
	Table      []deepRunnerEntry
	Executed   []runnerExecutedRecord
	Existing   []core.Candidate
	Aggressive bool
	Ckpt       *checkpoint.Log
	AuthzProbe func(hyp planner.Hypothesis, rawURL string) (probes int, cands []core.Candidate, outcome, reason string)
}

func hypPath(hyp planner.Hypothesis) (method, path string) {
	ep := strings.TrimSpace(hyp.Endpoint)
	if m, p, ok := strings.Cut(ep, " "); ok && len(m) <= 7 {
		return strings.ToUpper(m), p
	}
	return "", ep
}

// starvedCellFor hypothesis endpoint+param par not-tested/
// degraded cell hai ya nahi (NEXT141 cell adapter hisaab).
func starvedCellFor(cells []core.CellRecord, hyp planner.Hypothesis) (core.CellRecord, bool) {
	_, path := hypPath(hyp)
	path = normalizeHypPath(path)
	for _, c := range core.FoldCells(cells) {
		if c.Verdict != core.CellNotTested && c.Verdict != core.CellDegraded {
			continue
		}
		cp := c.Endpoint
		if u, err := url.Parse(cp); err == nil && u.Path != "" {
			cp = u.Path
		}
		if normalizeHypPath(cp) == path && (hyp.Param == "" || c.Param == hyp.Param) {
			return c, true
		}
	}
	return core.CellRecord{}, false
}

func inventoryURLForHyp(inv discovery.Inventory, hyp planner.Hypothesis) string {
	method, path := hypPath(hyp)
	for _, ep := range inv.Endpoints {
		epMethod := strings.ToUpper(strings.TrimSpace(ep.Method))
		if epMethod == "" {
			epMethod = "GET"
		}
		if method != "" && epMethod != method {
			continue
		}
		if normalizeHypPath(ep.Path) == normalizeHypPath(path) {
			return ep.URL
		}
	}
	return ""
}

func ownPairSessions(sessions []core.Session) (a, b *core.Session) {
	for i := range sessions {
		switch sessions[i].Role {
		case "test-a":
			if a == nil {
				a = &sessions[i]
			}
		case "test-b":
			if b == nil {
				b = &sessions[i]
			}
		}
	}
	return
}

// productionAuthzProbe own test-a/test-b pair swap re-probe
// hai: A control, B swap, anon control -- teen probe.
// Candidate tabhi jab A+B dono 2xx, anon 401/403, aur B
// body A marker/body se mile. Public endpoint candidate
// nahi banta. Dusre ka data kabhi nahi: pair own hai,
// endpoint hypothesis me named own inventory ka hai.
func productionAuthzProbe(in reserveConsumerInput) func(planner.Hypothesis, string) (int, []core.Candidate, string, string) {
	return func(hyp planner.Hypothesis, rawURL string) (int, []core.Candidate, string, string) {
		a, b := ownPairSessions(in.Sessions)
		if a == nil || b == nil || in.Client == nil {
			return 0, nil, "blocked:no-own-pair", "own test-a/test-b pair nahi hai -- user-input hai, farz kabhi nahi; kharch 0, hissa release pool me; budget approve ka badal nahi"
		}
		cookieA, cookieB := a.HeaderForURL(rawURL), b.HeaderForURL(rawURL)
		if cookieA == "" || cookieB == "" {
			return 0, nil, "blocked:no-own-pair", "pair session ka cookie is host ke liye nahi hai (host-bound); kharch 0, hissa release pool me; budget approve ka badal nahi"
		}
		resA, errA := in.Client.GetWithCookie(rawURL, cookieA)
		resB, errB := in.Client.GetWithCookie(rawURL, cookieB)
		resAnon, errAnon := in.Client.Get(rawURL)
		probes := 3
		if errA != nil || errB != nil || errAnon != nil || resA == nil || resB == nil || resAnon == nil {
			return probes, nil, "blocked:transport", "swap re-probe transport fail named; candidate daava nahi"
		}
		aOK := resA.Status >= 200 && resA.Status < 300
		bOK := resB.Status >= 200 && resB.Status < 300
		anonDenied := resAnon.Status == 401 || resAnon.Status == 403
		markerHit := false
		for _, m := range a.Markers {
			if m != "" && strings.Contains(resB.Body, m) {
				markerHit = true
			}
		}
		sameBody := resA.Body != "" && resA.Body == resB.Body
		if aOK && bOK && anonDenied && (markerHit || sameBody) {
			cand := core.Candidate{
				ID: "RESERVE146-" + hyp.ID, Module: "reserve_authz_swap",
				Title: "Authz swap re-probe: test-b ne test-a object padha, anon denied (candidate)",
				URL:   rawURL, Severity: "Medium", Confidence: "Low",
				Proof: fmt.Sprintf("reserve consumer swap re-probe %s param=%s: test-a %d, test-b %d, anon %d, marker-hit %v same-body %v; candidate evidenced hi, confirm validate se, confirmed nahi", hyp.Endpoint, hyp.Param, resA.Status, resB.Status, resAnon.Status, markerHit, sameBody),
			}
			return probes, []core.Candidate{cand}, "probed-candidate", "own pair swap signal: B 2xx + anon denied + A marker/body mel"
		}
		return probes, nil, "probed-clean", fmt.Sprintf("swap re-probe saaf: test-a %d test-b %d anon %d marker %v same-body %v -- candidate nahi", resA.Status, resB.Status, resAnon.Status, markerHit, sameBody)
	}
}

// runAuthzAPIReserveConsumer hunt-end bounded dusri pass
// hai, sirf un hypothesis par jinki demand se reserve
// bana tha. Naya bada runner nahi banta.
func runAuthzAPIReserveConsumer(in reserveConsumerInput) []core.Candidate {
	var out []core.Candidate
	probe := in.AuthzProbe
	if probe == nil {
		probe = productionAuthzProbe(in)
	}
	blocked := map[string]int{}
	blockedWhy := map[string]string{}
	noteBlocked := func(outcome, why string) {
		blocked[outcome]++
		blockedWhy[outcome] = why
	}
	a, b := ownPairSessions(in.Sessions)
	for _, hyp := range in.Hyps {
		switch hyp.Class {
		case planner.ClassAuthz, planner.ClassLogic:
			if a == nil || b == nil {
				noteBlocked("blocked:no-own-pair", "own test-a/test-b pair nahi hai -- user-input hai, farz kabhi nahi; kharch 0, hissa release pool me; budget approve ka badal nahi")
				continue
			}
			method, _ := hypPath(hyp)
			if method != "" && method != "GET" {
				if !in.Approved["write"] {
					noteBlocked("blocked:approve-gate", "write-method authz/logic hypothesis bina --approve write ran 0; budget approve ka badal kabhi nahi")
					continue
				}
				noteBlocked("blocked:no-write-shape", "approve hai par recorded write shape nahi hai -- user-input recorded request chahiye, invent karke write probe nahi; ran 0, budget approve ka badal nahi")
				continue
			}
			if _, ok := starvedCellFor(in.Cells, hyp); !ok {
				noteBlocked("blocked:no-starved-cell", "cell ledger me is hypothesis endpoint+param par not-tested/starved cell nahi hai (NEXT141 cell adapter hisaab) -- spray nahi, ran 0")
				continue
			}
			rawURL := inventoryURLForHyp(in.Inv, hyp)
			if rawURL == "" {
				noteBlocked("blocked:no-inventory-bind", "hypothesis endpoint inventory me exact bind nahi hua -- synthesize/spray nahi, ran 0")
				continue
			}
			if in.Ledger.RemainingFor("authz-api-race") < 3 {
				noteBlocked("blocked:budget-reserve-empty", "authz-api-race cap me swap re-probe (3) ki jagah nahi; generic lease se kharch 0")
				continue
			}
			probes, cands, outcome, reason := probe(hyp, rawURL)
			if probes > 0 {
				if ok, why := in.Ledger.TrySpend("authz-api-race", probes, "authz swap re-probe "+hyp.Endpoint); !ok {
					noteBlocked("blocked:budget-overrun", why+"; candidate discard")
					continue
				}
			}
			appendBudgetJournalRow(in.RunDir, map[string]any{
				"event": "reserve-consumer", "class": "authz-api-race",
				"hypothesis": hyp.ID, "endpoint": hyp.Endpoint, "param": hyp.Param,
				"probes": probes, "candidates": len(cands), "outcome": outcome, "reason": reason,
			})
			out = append(out, cands...)
		case planner.ClassAPISurface:
			if !in.Approved["write"] {
				noteBlocked("blocked:approve-gate", "api mass-assignment/extra-field persistence probe bina --approve write ran 0; budget approve ka badal kabhi nahi")
			} else {
				noteBlocked("blocked:no-write-shape", "approve write hai par recorded write request/field shape hunt inventory me nahi hai -- user-input recorded request chahiye (shikari api arm wahi chalata hai), invent karke persistence probe nahi; ran 0")
			}
		case planner.ClassRace:
			if !in.Approved["race"] {
				noteBlocked("blocked:approve-gate", "race bounded burst bina --approve race ran 0; budget approve ka badal kabhi nahi")
			} else {
				noteBlocked("blocked:no-race-target", "approve race hai par own-object race target shape hunt me named nahi hai -- user-input own race target chahiye (shikari race wahi chalata hai), invent karke burst nahi; ran 0")
			}
		}
	}
	var outcomes []string
	for o := range blocked {
		outcomes = append(outcomes, o)
	}
	sort.Strings(outcomes)
	for _, o := range outcomes {
		appendBudgetJournalRow(in.RunDir, map[string]any{
			"event": "reserve-blocked", "class": "authz-api-race", "outcome": o,
			"hypotheses": blocked[o], "probes": 0, "spent": 0, "reason": blockedWhy[o],
		})
		fmt.Printf("reserve consumer: %s x%d ran 0 kharch 0 -- %s\n", o, blocked[o], blockedWhy[o])
	}
	return out
}

// releaseCandidate ek kata+capped phase-1 runner hai.
type releaseCandidate struct {
	Entry     deepRunnerEntry
	Value     int
	KataHissa int // base-lease (aggressive me x5)
	NotTested []core.CellRecord
}

func runnerCellClass(name string) string {
	switch name {
	case "open-redirect-deep":
		return "open-redirect"
	default:
		return strings.TrimSuffix(name, "-deep")
	}
}

// releaseCandidates ummidwar kram se deta hai: sabse zyada
// value pehle, tie FixedIndex. Ummidwar sirf phase-1,
// lease kata, aur capped/starved (runner-executed capped
// ya budget-cap not-tested cell).
func releaseCandidates(in reserveConsumerInput) []releaseCandidate {
	executed := map[string]runnerExecutedRecord{}
	for _, r := range in.Executed {
		executed[r.Name] = r
	}
	folded := core.FoldCells(in.Cells)
	var out []releaseCandidate
	for _, e := range in.Table {
		if e.Phase != 1 {
			continue
		}
		a, ok := in.Plan.AllocationFor(e.Name)
		if !ok || a.Lease >= a.BaseCap {
			continue
		}
		kata := a.BaseCap - a.Lease
		if in.Aggressive {
			kata *= 5
		}
		var notTested []core.CellRecord
		for _, c := range folded {
			if c.Verdict != core.CellNotTested {
				continue
			}
			if c.Runner != e.Name && c.Class != runnerCellClass(e.Name) {
				continue
			}
			if strings.Contains(c.Reason, "budget-cap") || strings.Contains(c.Reason, "cap reached") {
				notTested = append(notTested, c)
			}
		}
		if !executed[e.Name].Capped && len(notTested) == 0 {
			continue
		}
		out = append(out, releaseCandidate{Entry: e, Value: a.Value, KataHissa: kata, NotTested: notTested})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value > out[j].Value
		}
		return out[i].Entry.FixedIndex < out[j].Entry.FixedIndex
	})
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

// filteredInventoryForCells sirf not-tested point wala
// inventory banata hai (endpoint+param narrow).
func filteredInventoryForCells(inv discovery.Inventory, cells []core.CellRecord) discovery.Inventory {
	out := inv
	out.Endpoints = nil
	for _, c := range cells {
		for _, ep := range inv.Endpoints {
			if stripQueryURL(ep.URL) != stripQueryURL(c.Endpoint) && normalizeHypPath(ep.Path) != normalizeHypPath(urlPath(c.Endpoint)) {
				continue
			}
			narrow := ep
			if c.Param != "" {
				narrow.Params = filterStrings(ep.Params, c.Param)
				narrow.JSONFields = filterStrings(ep.JSONFields, c.Param)
				var forms []discovery.Form
				for _, f := range ep.Forms {
					nf := f
					nf.Inputs = filterStrings(f.Inputs, c.Param)
					if len(nf.Inputs) > 0 {
						forms = append(forms, nf)
					}
				}
				narrow.Forms = forms
				if len(narrow.Params) == 0 && len(narrow.JSONFields) == 0 && len(forms) == 0 {
					continue
				}
			}
			out.Endpoints = append(out.Endpoints, narrow)
			break
		}
	}
	return out
}

func filterStrings(in []string, want string) []string {
	var out []string
	for _, s := range in {
		if strings.EqualFold(s, want) {
			out = append(out, s)
		}
	}
	return out
}

func stripQueryURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	return raw
}

func urlPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	return raw
}

// runReleaseBack asal dusri pass hai, kagazi transfer
// nahi: pool > 0 ho to kram se pass, cap = min(pool, kata
// hissa), sirf not-tested point, wahi table closure,
// BudgetLease = pass cap, candidate dedup ID se. Probe
// asal me gaya tabhi kharch gina jata hai.
func runReleaseBack(in reserveConsumerInput) []core.Candidate {
	var out []core.Candidate
	seen := map[string]bool{}
	for _, c := range in.Existing {
		seen[c.ID] = true
	}
	pool := in.Ledger.Left()
	cands := releaseCandidates(in)
	if pool <= 0 || len(cands) == 0 {
		reason := "release-back pass nahi chala: pool 0 hai, kharch 0, bacha reserve journal me left dikhega"
		if pool > 0 {
			reason = "release-back ummidwar nahi hai (kata+capped phase-1 runner 0) -- volume zabardasti kharch spray hai, mana hai; kharch 0, bacha reserve left named"
		}
		appendBudgetJournalRow(in.RunDir, map[string]any{
			"event": "reserve-release", "class": "release-back", "probes": 0,
			"spent": 0, "pool": pool, "outcome": "blocked:no-release-candidate", "reason": reason,
		})
		fmt.Println("reserve release-back:", reason)
		return out
	}
	for _, rc := range cands {
		pool = in.Ledger.Left()
		if pool <= 0 {
			break
		}
		if len(rc.NotTested) == 0 {
			appendBudgetJournalRow(in.RunDir, map[string]any{
				"event": "reserve-release", "class": "release-back", "runner": rc.Entry.Name,
				"probes": 0, "spent": 0, "pool": pool, "outcome": "blocked:no-not-tested-point",
				"reason": "capped runner hai par cell ledger me budget-cap not-tested point nahi mila -- tested point par dobara pass spray hai, kharch 0 wajah named",
			})
			continue
		}
		passCap := rc.KataHissa
		if passCap > pool {
			passCap = pool
		}
		filtered := filteredInventoryForCells(in.Inv, rc.NotTested)
		if len(filtered.Endpoints) == 0 {
			appendBudgetJournalRow(in.RunDir, map[string]any{
				"event": "reserve-release", "class": "release-back", "runner": rc.Entry.Name,
				"probes": 0, "spent": 0, "pool": pool, "outcome": "blocked:no-not-tested-point",
				"reason": "not-tested cell inventory me exact bind nahi hua -- filtered inventory khaali, pass chala par point 0, kharch 0 wajah named",
			})
			continue
		}
		entry := rc.Entry
		cands2, res, skips := watchedDeep("hunt", entry.Name+"-release", watchdog.DeepRunnerTimeout(), in.Ckpt,
			func(ctx context.Context) ([]core.Candidate, deepResult, []string) {
				r := entry.Run(ctx, filtered, passCap)
				return r.Candidates, r, r.Skips
			})
		if res.Probes <= 0 {
			appendBudgetJournalRow(in.RunDir, map[string]any{
				"event": "reserve-release", "class": "release-back", "runner": entry.Name,
				"probes": 0, "spent": 0, "pool": pool, "pass_cap": passCap,
				"outcome": "blocked:no-probe-sent", "skip_reasons": skips,
				"reason": "release pass chala par probe 0 gaya -- kharch 0 wajah named, kagazi transfer nahi",
			})
			continue
		}
		spend := res.Probes
		overrun := spend > passCap
		if spend > pool {
			spend = pool
		}
		if ok, why := in.Ledger.TrySpend("release-back", spend, "release-back pass "+entry.Name); !ok {
			appendBudgetJournalRow(in.RunDir, map[string]any{
				"event": "reserve-release", "class": "release-back", "runner": entry.Name,
				"probes": res.Probes, "spent": 0, "pool": pool, "pass_cap": passCap,
				"outcome": "blocked:budget-overrun", "reason": why + "; candidate discard",
			})
			continue
		}
		kept := 0
		if !overrun {
			for _, c := range cands2 {
				if seen[c.ID] {
					continue
				}
				seen[c.ID] = true
				out = append(out, c)
				kept++
			}
		}
		outcome := "probed"
		reason := fmt.Sprintf("asal dusri pass not-tested point par: %d point, pass cap %d (kata hissa %d, pool %d), probe %d gaya tabhi kharch gina, candidate dedup ID se %d naye; runner kul base cap ke andar, hunt kul volume cap ke andar", len(rc.NotTested), passCap, rc.KataHissa, pool, res.Probes, kept)
		if overrun {
			outcome = "blocked:budget-overrun"
			reason += fmt.Sprintf("; BUDGET-OVERRUN probes %d > pass cap %d fail-closed candidate discard (NEXT142e)", res.Probes, passCap)
		}
		if in.Aggressive {
			reason += "; aggressive kata hissa x5 scale par, kul volume 18000 journal scale line se"
		}
		appendBudgetJournalRow(in.RunDir, map[string]any{
			"event": "reserve-release", "class": "release-back", "runner": entry.Name,
			"probes": res.Probes, "spent": spend, "pool": pool, "pass_cap": passCap,
			"not_tested_points": len(rc.NotTested), "candidates": kept,
			"outcome": outcome, "reason": reason,
		})
		fmt.Printf("reserve release-back %s: pass cap %d, probes %d, kharch %d, candidate %d naye (dedup ID)\n",
			entry.Name, passCap, res.Probes, spend, kept)
	}
	return out
}

// writeReserveReconcileJournal teen class reconcile row
// likhta hai: kharch + release + left = reserve.
func writeReserveReconcileJournal(runDir string, l *reserveLedger) {
	chain, authz, release, left, ok := l.Reconcile()
	volume := 3600
	if l.Aggressive {
		volume = 18000
	}
	appendBudgetJournalRow(runDir, map[string]any{
		"event": "reserve-reconcile", "reserve": l.Total,
		"chain_spent": chain, "authz_api_race_spent": authz,
		"release_back_spent": release, "left": left, "reconciles": ok,
		"chain_cap": l.ChainCap, "authz_api_race_cap": l.AuthzCap,
		"aggressive": l.Aggressive, "total_volume": volume, "scale_note": l.ScaleNote,
		"reason": fmt.Sprintf("reserve teen class reconcile: chain %d + authz-api-race %d + release-back %d + left %d = reserve %d (judta=%v), kul volume %d ke andar; barbaad volume chhupa nahi, left wajah ke saath journal me hai", chain, authz, release, left, l.Total, ok, volume),
	})
	fmt.Printf("reserve reconcile: chain %d + authz-api-race %d + release-back %d + left %d = reserve %d (judta=%v, kul volume %d)\n",
		chain, authz, release, left, l.Total, ok, volume)
}
