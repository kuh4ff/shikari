package main

// Report-main bundle ledgers (NEXT139, 29 Dec 2026 IST).
//
// Design: shikari-next139-design-2026-12-29.md. Saat ledger
// (cells/hypotheses/profiles/ladder/budget/patterns/
// chain-generations) ek baar loadLedgerBundle me epoch-slice
// + fold hote hain; section renderer aur fail-closed
// assertion wahi folded hisaab padhte hain (render-time
// RunDir dobara padhna band). Bundle me har ledger
// journal/<name> epoch-sliced + redacted ship hota hai,
// absent par named not-recorded record, aur
// journal/ledger-attestation.json source chain verify +
// rows/previous/legacy ka kagaz hai. Section gin-ti =
// bundle journal gin-ti assertion se band hai: headline hai
// par saboot bundle ke bahar hai, ye gap yahi band hota hai.
//
// Seema: scope/own-account/approve-gate vyavhaar yahan
// badla nahi; secret record me kabhi nahi (chained line
// verbatim sirf tab jab redaction ne kuch badla hi nahi).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/planner"
	"shikari/discovery"
)

// ledgerCommon is har ledger ka shared hisaab (NEXT139 §1).
type ledgerCommon struct {
	Present          bool // epoch slice me >=1 row
	Rows             int  // slice ki non-empty row gin-ti
	PreviousRows     int  // epoch se pehle ki row, named
	Corrupt          int
	LegacyCumulative bool // epoch offset record nahi, hisaab cumulative named
	ChainOK          bool // chained ledger: source+sliceverify; unchained: true
	ChainNote        string
	AnchorPrev       string // slice ki pehli chained line ka prev_hash
	rawSlice         []byte // epoch-sliced source bytes (redaction se pehle)
	fromJournal      bool   // bundle journal/ se aaya (pehle se sliced)
	prevDistinct     int    // previous distinct gin-ti (cells/profiles/hyp)
}

type hypSourceCount struct {
	Source  string `json:"source"`
	Planned int    `json:"planned"`
	Closed  int    `json:"closed"`
	Open    int    `json:"open"`
}

type hypothesisBundleData struct {
	ledgerCommon
	Planned       int // distinct ID denominator (sirf-closed ID bhi)
	Closed        int
	Open          int
	PatternSource int // default-inventory ke andar, alag jod nahi
	BySource      []hypSourceCount
}

type ladderBundleData struct {
	ledgerCommon
	Records []core.LadderRecord
	Summary core.LadderSummary
}

type budgetBundleData struct {
	ledgerCommon
	PlanPresent   bool
	Total         int
	Reserve       int
	ReserveReason string
	Allocations   []planner.BudgetAllocation
	Spent         int
	Generations   int
	Probed        int
	// NEXT146 execution-order + reserve class hisaab.
	OrderPresent     bool
	OrderActive      bool
	Planned          []plannedOrderRow146
	Executed         int
	ReserveByClass   map[string]int
	ReserveLeft      int
	ReconcilePresent bool
	ReconcileReserve int
	BlockedOutcomes  []string
	ReleaseOutcomes  []string
	TotalVolume      int
	// NEXT213: planner-module-order row (NEXT166) budget
	// journal ki pehli row hai, plan nahi hai -- uska alag
	// sach hisaab, corrupt kabhi nahi.
	PlannerOrderPresent bool
	PlannerOrderChanged bool
	PlannerModules      []string
	PlannerOrderNote    string
}

type plannedOrderRow146 struct {
	Name       string `json:"name"`
	Value      int    `json:"value"`
	Lease      int    `json:"lease"`
	BaseCap    int    `json:"base_cap"`
	Phase      int    `json:"phase"`
	FixedIndex int    `json:"fixed_index"`
	PinReason  string `json:"pin_reason,omitempty"`
}

type patternCount struct {
	ID        string
	Matched   int
	Candidate int
	Falsified int
	Open      int
}

type patternBundleData struct {
	ledgerCommon
	Matched     int
	Candidate   int
	Falsified   int
	Open        int
	DistinctIDs int
	EmptyReason int
	PerPattern  []patternCount
}

type chainGenBundleData struct {
	ledgerCommon
	Generations    int // distinct generation gin-ti
	Probed         int
	BlockedApprove int
	BlockedOther   int
	Probes         int
}

// ledgerBundleData is the 7-ledger folded model (ek source).
type ledgerBundleData struct {
	Cells      cellBundleData
	Hypotheses hypothesisBundleData
	Profiles   profileBundleData
	Ladder     ladderBundleData
	Budget     budgetBundleData
	Patterns   patternBundleData
	ChainGen   chainGenBundleData
	EpochID    string
	Window     *epochWindow
}

func (l *ledgerBundleData) common(name string) *ledgerCommon {
	switch name {
	case "cells.jsonl":
		return &l.Cells.ledgerCommon
	case "hypotheses.jsonl":
		return &l.Hypotheses.ledgerCommon
	case "profiles.jsonl":
		return &l.Profiles.ledgerCommon
	case "ladder.jsonl":
		return &l.Ladder.ledgerCommon
	case "budget.jsonl":
		return &l.Budget.ledgerCommon
	case "patterns.jsonl":
		return &l.Patterns.ledgerCommon
	case "chain-generations.jsonl":
		return &l.ChainGen.ledgerCommon
	}
	return nil
}

func chainedLedger(name string) bool {
	switch name {
	case "cells.jsonl", "profiles.jsonl", "ladder.jsonl":
		return true
	}
	return false
}

func nonEmptyLines(data []byte) int {
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// ledgerSource is one ledger ka epoch-sliced source.
type ledgerSource struct {
	slice       []byte
	full        []byte
	previous    int
	legacy      bool
	fromJournal bool
	found       bool
}

// loadLedgerSource root pehle, fir journal/ fallback
// (bundle regen). Journal copy pehle se epoch-sliced hai,
// slice dobara nahi kat-ta. Legacy: epoch hi nahi ya
// anchor record me is ledger ka offset key absent.
func loadLedgerSource(runDir, name string, window *epochWindow) ledgerSource {
	legacy := window == nil || window.Legacy[name]
	if data, err := os.ReadFile(filepath.Join(runDir, name)); err == nil && len(data) > 0 {
		skip := 0
		if window != nil && !window.FromBundle {
			skip = window.Offsets[name]
			if skip > nonEmptyLines(data) {
				skip = 0 // ledger reset: current gin-ti kabhi khaaya nahi
			}
		}
		return ledgerSource{slice: epochSliceLines(data, skip), full: data,
			previous: skip, legacy: legacy, found: true}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "journal", name)); err == nil && len(data) > 0 {
		// Not-recorded record asal ledger nahi hai.
		if isNotRecordedRecord(data) {
			return ledgerSource{legacy: legacy}
		}
		prev := 0
		if window != nil {
			prev = window.Previous[name]
		}
		return ledgerSource{slice: data, full: data, previous: prev,
			legacy: legacy, fromJournal: true, found: true}
	}
	return ledgerSource{legacy: legacy}
}

func isNotRecordedRecord(data []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		return false
	}
	var rec struct {
		Status string `json:"status"`
	}
	return json.Unmarshal([]byte(lines[0]), &rec) == nil && rec.Status == "not-recorded"
}

// chainAnchorPrev slice ki pehli chained line ka prev_hash.
func chainAnchorPrev(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec struct {
			PrevHash   string `json:"prev_hash"`
			RecordHash string `json:"record_hash"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.RecordHash != "" {
			return rec.PrevHash
		}
		return "" // legacy prefix: genesis verify
	}
	return ""
}

// fillCommon source se common hisaab + chain verify bharta hai.
func fillCommon(c *ledgerCommon, name string, src ledgerSource) {
	c.PreviousRows = src.previous
	c.LegacyCumulative = src.legacy
	c.fromJournal = src.fromJournal
	c.ChainOK = true
	if !src.found || nonEmptyLines(src.slice) == 0 {
		return
	}
	c.Present = true
	c.Rows = nonEmptyLines(src.slice)
	c.rawSlice = src.slice
	if chainedLedger(name) {
		c.AnchorPrev = chainAnchorPrev(src.slice)
		sliceVerify := core.VerifyJSONLChainBytes(src.slice, c.AnchorPrev)
		fullOK := true
		fullNote := ""
		if !src.fromJournal {
			fv := core.VerifyJSONLChainBytes(src.full, "")
			fullOK = fv.OK
			if !fv.OK {
				fullNote = fmt.Sprintf("%s source hash chain BROKEN at line %d: %s", name, fv.BrokenSeq, fv.Reason)
			}
		}
		c.ChainOK = fullOK && sliceVerify.OK
		if !sliceVerify.OK {
			c.ChainNote = fmt.Sprintf("%s epoch-slice hash chain BROKEN at line %d: %s", name, sliceVerify.BrokenSeq, sliceVerify.Reason)
		} else if fullNote != "" {
			c.ChainNote = fullNote
		}
	}
}

// loadLedgerBundle epoch window ek baar resolve karke 7
// ledger slice+fold karta hai (NEXT139 §1/§3).
func loadLedgerBundle(runDir string) ledgerBundleData {
	window := resolveEpochWindow(runDir)
	var l ledgerBundleData
	l.Window = window
	if window != nil && window.Epoch != nil {
		l.EpochID = window.Epoch.EpochID
	}
	src := func(name string) ledgerSource { return loadLedgerSource(runDir, name, window) }

	// 1 cells
	{
		s := src("cells.jsonl")
		fillCommon(&l.Cells.ledgerCommon, "cells.jsonl", s)
		if l.Cells.Present {
			recs, _, corrupt := core.ReadCellLedgerBytes(s.slice)
			l.Cells.Records = recs
			l.Cells.Summary = core.SummarizeCells(recs)
			l.Cells.Corrupt = corrupt
			if s.previous > 0 && !s.fromJournal {
				prevRecs, _, _ := core.ReadCellLedgerBytes(epochPrefixLines(s.full, s.previous))
				l.Cells.prevDistinct = core.SummarizeCells(prevRecs).Total
			}
		}
	}
	// 2 hypotheses
	{
		s := src("hypotheses.jsonl")
		fillCommon(&l.Hypotheses.ledgerCommon, "hypotheses.jsonl", s)
		if l.Hypotheses.Present {
			l.Hypotheses = foldHypotheses(s.slice, l.Hypotheses.ledgerCommon)
			if s.previous > 0 && !s.fromJournal {
				prev := foldHypotheses(epochPrefixLines(s.full, s.previous), ledgerCommon{})
				l.Hypotheses.prevDistinct = prev.Planned
			}
		}
	}
	// 3 profiles
	{
		s := src("profiles.jsonl")
		fillCommon(&l.Profiles.ledgerCommon, "profiles.jsonl", s)
		if l.Profiles.Present {
			recs, _, corrupt := discovery.ReadProfilesBytes(s.slice)
			l.Profiles.Records = recs
			l.Profiles.Summary = discovery.SummarizeProfiles(recs)
			l.Profiles.Corrupt = corrupt
			if s.previous > 0 && !s.fromJournal {
				prevRecs, _, _ := discovery.ReadProfilesBytes(epochPrefixLines(s.full, s.previous))
				l.Profiles.prevDistinct = discovery.SummarizeProfiles(prevRecs).Profiles
			}
		}
	}
	// 4 ladder
	{
		s := src("ladder.jsonl")
		fillCommon(&l.Ladder.ledgerCommon, "ladder.jsonl", s)
		if l.Ladder.Present {
			recs, _, corrupt := core.ReadLadderJournalBytes(s.slice)
			l.Ladder.Records = recs
			l.Ladder.Summary = core.SummarizeLadder(recs)
			l.Ladder.Corrupt = corrupt
		}
	}
	// 5 budget
	{
		s := src("budget.jsonl")
		fillCommon(&l.Budget.ledgerCommon, "budget.jsonl", s)
		if l.Budget.Present {
			l.Budget = foldBudget(s.slice, l.Budget.ledgerCommon)
		}
	}
	// 6 patterns
	{
		s := src("patterns.jsonl")
		fillCommon(&l.Patterns.ledgerCommon, "patterns.jsonl", s)
		if l.Patterns.Present {
			l.Patterns = foldPatterns(s.slice, l.Patterns.ledgerCommon)
		}
	}
	// 7 chain-generations
	{
		s := src("chain-generations.jsonl")
		fillCommon(&l.ChainGen.ledgerCommon, "chain-generations.jsonl", s)
		if l.ChainGen.Present {
			l.ChainGen = foldChainGen(s.slice, l.ChainGen.ledgerCommon)
		}
	}
	return l
}

// foldHypotheses distinct ID latest-event fold. Sirf-closed
// ID bhi denominator me (hunt-1 planned, hunt-2 closed).
func foldHypotheses(data []byte, common ledgerCommon) hypothesisBundleData {
	d := hypothesisBundleData{ledgerCommon: common}
	type agg struct {
		source, pattern string
		closed          bool
	}
	latest := map[string]*agg{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev hypothesisEvent
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Hypothesis.ID == "" {
			d.Corrupt++
			continue
		}
		// NEXT214: writer event/source/status registry.
		// Writer event sirf planned|closed|still-open
		// (main.go + chain_cell_next130), source sirf
		// default-inventory|plan-file|chain. Ajnabi event
		// pehle chup-chaap open gin jata tha, ajnabi source
		// partition me naya khana bana deta tha. Source ""
		// purana journal hai (unknown named), status ""
		// plan-file se aa sakta hai (LoadPlan status nahi
		// jaanchta) -- dono named-legacy, ajnabi value
		// corrupt.
		switch ev.Event {
		case "planned", "closed", "still-open":
		default:
			d.Corrupt++
			continue
		}
		switch ev.Source {
		case "", "default-inventory", "plan-file", "chain":
		default:
			d.Corrupt++
			continue
		}
		switch ev.Hypothesis.Status {
		case "", planner.StatusOpen, planner.StatusConfirmed,
			planner.StatusFalsified, planner.StatusDeferredByMemory:
		default:
			d.Corrupt++
			continue
		}
		a := latest[ev.Hypothesis.ID]
		if a == nil {
			a = &agg{}
			latest[ev.Hypothesis.ID] = a
		}
		if ev.Source != "" {
			a.source = ev.Source
		}
		if ev.Hypothesis.PatternID != "" {
			a.pattern = ev.Hypothesis.PatternID
		}
		a.closed = ev.Event == "closed" || ev.Hypothesis.Status == planner.StatusFalsified
	}
	bySource := map[string]*hypSourceCount{}
	for _, a := range latest {
		d.Planned++
		source := a.source
		if source == "" {
			source = "unknown"
		}
		sc := bySource[source]
		if sc == nil {
			sc = &hypSourceCount{Source: source}
			bySource[source] = sc
		}
		sc.Planned++
		if a.closed {
			d.Closed++
			sc.Closed++
		} else {
			d.Open++
			sc.Open++
		}
		if a.pattern != "" && source == "default-inventory" {
			d.PatternSource++
		}
	}
	for _, sc := range bySource {
		d.BySource = append(d.BySource, *sc)
	}
	sort.Slice(d.BySource, func(i, j int) bool { return d.BySource[i].Source < d.BySource[j].Source })
	return d
}

// budgetRowKnownEvent budget.jsonl ke saare writer event
// naam hain (NEXT213 class-fix). Har writer gin kar ye
// suchi bani hai: budget-plan (budget_next133),
// planner-module-order (main.go NEXT166),
// execution-order/runner-executed/reserve-*
// (next146_order_reserve), chain-reserve-spend +
// reserve-spend/blocked/release (chain_generation_next135).
// Is suchi ke bahar ka event corrupt hai -- naya writer
// aaye to yahan naam + shape dono jodna lazmi hai, warna
// report fail-closed bolega (chup-chaap PASS kabhi nahi).
func budgetRowKnownEvent(event string) bool {
	switch event {
	case "budget-plan", "planner-module-order", "execution-order",
		"runner-executed", "chain-reserve-spend", "reserve-spend",
		"reserve-blocked", "reserve-release", "reserve-consumer",
		"reserve-reconcile":
		return true
	}
	return false
}

func budgetReserveClassKnown(class string) bool {
	switch class {
	case "chain", "authz-api-race", "release-back":
		return true
	}
	return false
}

// foldBudget slice ka aakhri budget-plan + slice ke spend
// jod. NEXT213: har row pehle object + known-event +
// per-event shape se jaanchi jati hai; planner-module-order
// jaisi non-plan row apna hisaab rakhti hai, plan nahi
// banti, aur asal corrupt line (bad JSON, non-object,
// ajnabi event, gayab lazmi key, negative kharch) ab bhi
// corrupt ginti hai -- fake PASS 0.
func foldBudget(data []byte, common ledgerCommon) budgetBundleData {
	d := budgetBundleData{ledgerCommon: common}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Row JSON object hi honi chahiye: null/number/array
		// purane fold me khaali event wala plan ban jata tha.
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &raw) != nil || raw == nil {
			d.Corrupt++
			continue
		}
		has := func(key string) bool { _, ok := raw[key]; return ok }
		var ev struct {
			Event         string                     `json:"event"`
			Total         int                        `json:"total"`
			Reserve       int                        `json:"reserve"`
			ReserveReason string                     `json:"reserve_reason"`
			Allocations   []planner.BudgetAllocation `json:"allocations"`
			Spent         int                        `json:"spent"`
			Generations   int                        `json:"generations"`
			Probed        int                        `json:"probed"`
			// NEXT146 rows.
			Class           string               `json:"class"`
			Planned         []plannedOrderRow146 `json:"planned"`
			AllocatorActive bool                 `json:"allocator_active"`
			Outcome         string               `json:"outcome"`
			ChainSpent      int                  `json:"chain_spent"`
			AuthzSpent      int                  `json:"authz_api_race_spent"`
			ReleaseSpent    int                  `json:"release_back_spent"`
			Left            int                  `json:"left"`
			TotalVolume     int                  `json:"total_volume"`
			// NEXT166 planner row + runner hisaab.
			Changed    *bool    `json:"changed"`
			Modules    []string `json:"modules"`
			Note       string   `json:"note"`
			Name       string   `json:"name"`
			Probes     int      `json:"probes"`
			Candidates int      `json:"candidates"`
			Skips      int      `json:"skips"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			d.Corrupt++
			continue
		}
		// Khaali event sirf purani plan-shape row par chalega
		// (total+reserve+allocations lazmi); bina shape wali
		// row corrupt hai, plan kabhi nahi banti.
		if ev.Event != "" && !budgetRowKnownEvent(ev.Event) {
			d.Corrupt++
			continue
		}
		switch ev.Event {
		case "budget-plan", "":
			ok := has("total") && has("reserve") && has("allocations") &&
				ev.Allocations != nil && ev.Total >= 0 && ev.Reserve >= 0 &&
				ev.Reserve <= ev.Total
			for _, a := range ev.Allocations {
				if a.Name == "" || a.BaseCap < 0 || a.Lease < 0 ||
					a.Lease > a.BaseCap || a.Value < 0 {
					ok = false
				}
			}
			if !ok {
				d.Corrupt++
				continue
			}
			d.PlanPresent = true
			d.Total, d.Reserve, d.ReserveReason = ev.Total, ev.Reserve, ev.ReserveReason
			d.Allocations = ev.Allocations
		case "planner-module-order":
			ok := has("changed") && has("modules") && has("note") &&
				ev.Changed != nil && ev.Modules != nil &&
				strings.TrimSpace(ev.Note) != ""
			for _, m := range ev.Modules {
				if strings.TrimSpace(m) == "" {
					ok = false
				}
			}
			if !ok {
				d.Corrupt++
				continue
			}
			d.PlannerOrderPresent = true
			d.PlannerOrderChanged = *ev.Changed
			d.PlannerModules = ev.Modules
			d.PlannerOrderNote = ev.Note
		case "chain-reserve-spend":
			if !has("spent") || ev.Spent < 0 || ev.Generations < 0 ||
				ev.Probed < 0 || (ev.Class != "" && ev.Class != "chain") {
				d.Corrupt++
				continue
			}
			// NEXT146: chain class aggregate row, ek hi baar
			// gina jata hai (reserve-spend chain row nahi banta).
			d.Spent += ev.Spent
			d.Probed += ev.Probed
			if d.ReserveByClass == nil {
				d.ReserveByClass = map[string]int{}
			}
			d.ReserveByClass["chain"] += ev.Spent
			if ev.Generations > d.Generations {
				d.Generations = ev.Generations
			}
		case "execution-order":
			ok := has("planned") && ev.Planned != nil && ev.TotalVolume >= 0
			for _, pr := range ev.Planned {
				if pr.Name == "" || pr.Value < 0 || pr.Lease < 0 ||
					pr.BaseCap < 0 || pr.Phase < 0 {
					ok = false
				}
			}
			if !ok {
				d.Corrupt++
				continue
			}
			d.OrderPresent = true
			d.OrderActive = ev.AllocatorActive
			d.Planned = ev.Planned
			d.TotalVolume = ev.TotalVolume
		case "runner-executed":
			if strings.TrimSpace(ev.Name) == "" || ev.Probes < 0 ||
				ev.Candidates < 0 || ev.Skips < 0 {
				d.Corrupt++
				continue
			}
			d.Executed++
		case "reserve-spend":
			if !has("spent") || ev.Spent <= 0 ||
				!budgetReserveClassKnown(ev.Class) {
				d.Corrupt++
				continue
			}
			d.Spent += ev.Spent
			if d.ReserveByClass == nil {
				d.ReserveByClass = map[string]int{}
			}
			d.ReserveByClass[ev.Class] += ev.Spent
		case "reserve-blocked", "reserve-release", "reserve-consumer":
			if strings.TrimSpace(ev.Outcome) == "" || ev.Spent < 0 ||
				ev.Probes < 0 || ev.Candidates < 0 ||
				(ev.Class != "" && !budgetReserveClassKnown(ev.Class)) {
				d.Corrupt++
				continue
			}
			// Kharch reserve-spend/chain row se gina hai, yahan
			// double-count nahi; sirf outcome hisaab hai.
			switch ev.Event {
			case "reserve-blocked":
				d.BlockedOutcomes = append(d.BlockedOutcomes, ev.Outcome)
			case "reserve-release":
				d.ReleaseOutcomes = append(d.ReleaseOutcomes, ev.Outcome)
			}
		case "reserve-reconcile":
			if !has("reserve") || !has("left") || !has("chain_spent") ||
				!has("authz_api_race_spent") || !has("release_back_spent") ||
				ev.Reserve < 0 || ev.Left < 0 || ev.ChainSpent < 0 ||
				ev.AuthzSpent < 0 || ev.ReleaseSpent < 0 {
				d.Corrupt++
				continue
			}
			d.ReconcilePresent = true
			d.ReconcileReserve = ev.Reserve
			d.ReserveLeft = ev.Left
			if ev.TotalVolume > 0 {
				d.TotalVolume = ev.TotalVolume
			}
			if d.ReserveByClass == nil {
				d.ReserveByClass = map[string]int{}
			}
			// Reconcile row class hisaab ka antim sach hai;
			// spend rows se mel assertion me jaancha jata hai.
			d.ReserveByClass["chain"] = ev.ChainSpent
			d.ReserveByClass["authz-api-race"] = ev.AuthzSpent
			d.ReserveByClass["release-back"] = ev.ReleaseSpent
			d.Spent = ev.ChainSpent + ev.AuthzSpent + ev.ReleaseSpent
		}
	}
	return d
}

// foldPatterns distinct (pattern,endpoint,param,hypothesis)
// latest outcome.
func foldPatterns(data []byte, common ledgerCommon) patternBundleData {
	d := patternBundleData{ledgerCommon: common}
	latest := map[string]patternAccountRow{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row patternAccountRow
		// NEXT214: writer (writePatternAccounting) har row
		// me endpoint + hypothesis_id likhta hai; bina inke
		// row matched/candidate gin-ti me ghus jati thi.
		if json.Unmarshal([]byte(line), &row) != nil || row.PatternID == "" ||
			strings.TrimSpace(row.Endpoint) == "" ||
			strings.TrimSpace(row.Hypothesis) == "" {
			d.Corrupt++
			continue
		}
		switch row.Outcome {
		case "candidate", "falsified", "still-open":
		default:
			d.Corrupt++
			continue
		}
		latest[row.PatternID+"\x00"+row.Endpoint+"\x00"+row.Param+"\x00"+row.Hypothesis] = row
	}
	per := map[string]*patternCount{}
	for _, row := range latest {
		d.Matched++
		pc := per[row.PatternID]
		if pc == nil {
			pc = &patternCount{ID: row.PatternID}
			per[row.PatternID] = pc
		}
		pc.Matched++
		switch row.Outcome {
		case "candidate":
			d.Candidate++
			pc.Candidate++
		case "falsified":
			d.Falsified++
			pc.Falsified++
		default:
			d.Open++
			pc.Open++
		}
		if strings.TrimSpace(row.Reason) == "" {
			d.EmptyReason++
		}
	}
	d.DistinctIDs = len(per)
	for _, pc := range per {
		d.PerPattern = append(d.PerPattern, *pc)
	}
	sort.Slice(d.PerPattern, func(i, j int) bool { return d.PerPattern[i].ID < d.PerPattern[j].ID })
	return d
}

// chainGenOutcomeKnown chain-generations.jsonl ke saare
// writer outcome hain (NEXT214, gin kar): probed-clean /
// probed-candidate (executor), blocked:* wajah-naam
// (chain_generation_next135 + chain_next142 slot table).
// Naya writer outcome aaye to yahan naam jodna lazmi hai,
// warna report fail-closed bolega.
func chainGenOutcomeKnown(outcome string) bool {
	switch outcome {
	case "probed-clean", "probed-candidate",
		"blocked:stop-guard", "blocked:b-batch-user-input",
		"blocked:never-internal-fingerprint",
		"blocked:approve-gate", "blocked:budget-reserve-empty",
		"blocked:budget-overrun", "blocked:no-probe-sent",
		"blocked:unmapped-hop", "blocked:no-method-bind",
		"blocked:no-evidence-endpoint",
		"blocked:no-cookie-session", "blocked:no-probe-point",
		"blocked:no-clean-cell", "blocked:control-failed",
		"blocked:hunt-deadline", "blocked:payloads-incomplete",
		"blocked:no-own-api-key", "blocked:no-own-session",
		"blocked:no-own-token", "blocked:no-own-upload-evidence",
		"blocked:shared-url-only":
		return true
	}
	return false
}

// foldChainGen distinct generation + outcome partition.
func foldChainGen(data []byte, common ledgerCommon) chainGenBundleData {
	d := chainGenBundleData{ledgerCommon: common}
	gens := map[int]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec chainGenerationRecord
		// NEXT214: ajnabi outcome pehle BlockedOther me
		// ghul jata tha, negative probes kharch ghata
		// sakta tha, generation 0/negative distinct
		// generation gin jata tha. Writer har row me
		// generation>=1, host/chain/step/hunter aur
		// probes>=0 likhta hai -- wahi shape yahan.
		if json.Unmarshal([]byte(line), &rec) != nil ||
			!chainGenOutcomeKnown(rec.Outcome) ||
			strings.TrimSpace(rec.Reason) == "" ||
			rec.Generation < 1 || rec.Probes < 0 || rec.Budget < 0 ||
			strings.TrimSpace(rec.Host) == "" ||
			strings.TrimSpace(rec.ChainID) == "" ||
			strings.TrimSpace(rec.StepID) == "" ||
			strings.TrimSpace(rec.Hunter) == "" {
			d.Corrupt++
			continue
		}
		gens[rec.Generation] = true
		d.Probes += rec.Probes
		switch {
		case strings.HasPrefix(rec.Outcome, "probed-"):
			d.Probed++
		case strings.HasPrefix(rec.Outcome, "blocked:approve"):
			d.BlockedApprove++
		default:
			d.BlockedOther++
		}
	}
	d.Generations = len(gens)
	return d
}

// redactChainedJSONL chained ledger ki bundle copy banata
// hai (NEXT139 §4): redaction ne line badli hi nahi to
// original bytes verbatim (hash chain bachi, record_hash
// aakhri field raha); badli to redacted line ship +
// gin-ti. Secret kabhi verbatim nahi jaayega kyunki
// barabari tabhi hai jab redaction ne kuch badla hi nahi.
func redactChainedJSONL(data []byte) ([]byte, int) {
	redact := func(s string) string { return core.RedactCaptureText(redactBundleText(s)) }
	var out strings.Builder
	redacted := 0
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var v any
		if json.Unmarshal([]byte(trimmed), &v) != nil {
			enc, _ := json.Marshal(map[string]string{"unparseable_source_line_redacted": redact(line)})
			out.Write(enc)
			out.WriteByte('\n')
			redacted++
			continue
		}
		// redactJSONValue map in-place badalta hai, isliye
		// barabari marshal bytes se naapo, DeepEqual se nahi.
		before, _ := json.Marshal(v)
		rv := redactJSONValue(v, redact)
		after, _ := json.Marshal(rv)
		if string(before) == string(after) {
			out.WriteString(trimmed)
			out.WriteByte('\n')
			continue
		}
		enc, err := json.Marshal(rv)
		if err != nil {
			out.WriteString(redact(line) + "\n")
		} else {
			out.Write(enc)
			out.WriteByte('\n')
		}
		redacted++
	}
	return []byte(out.String()), redacted
}

// ledgerAttestation journal/ledger-attestation.json schema.
type ledgerAttestation struct {
	Schema  int                          `json:"schema"`
	EpochID string                       `json:"epoch_id"`
	Ledgers map[string]ledgerAttestEntry `json:"ledgers"`
	Note    string                       `json:"note"`
}

type ledgerAttestEntry struct {
	Present             bool   `json:"present"`
	Reason              string `json:"reason,omitempty"`
	RowsShipped         int    `json:"rows_shipped"`
	PreviousRows        int    `json:"previous_rows"`
	Corrupt             int    `json:"corrupt"`
	RedactedLines       int    `json:"redacted_lines"`
	ChainVerifiedSource *bool  `json:"chain_verified_source"`
	ChainAnchorPrevHash string `json:"chain_anchor_prev_hash,omitempty"`
	SourceSliceSHA256   string `json:"source_slice_sha256,omitempty"`
	LegacyCumulative    bool   `json:"legacy_cumulative"`
}

func ledgerNotRecorded(name string) []byte {
	reason := fmt.Sprintf("%s missing in run dir (pre-NEXT139 run ya phase nahi chala); is ledger ka hisaab sabit nahi", name)
	enc, _ := json.Marshal(map[string]string{"status": "not-recorded", "reason": reason})
	return append(enc, '\n')
}

// shipLedgerBundleFiles 7 ledger + attestation bundle
// files banata hai. Har file journal/<name>, epoch-sliced,
// redacted; absent = named not-recorded record.
func shipLedgerBundleFiles(m *bundleModel) map[string][]byte {
	files := map[string][]byte{}
	att := ledgerAttestation{Schema: 1, EpochID: m.Ledgers.EpochID,
		Ledgers: map[string]ledgerAttestEntry{},
		Note:    "hash chain source ledger par bundle generation ke samay verified; bundle copy redacted ho sakti hai (redacted_lines>0 par copy ki chain verify nahi hogi), manifest hash copy ko cover karta hai; re-chain karke nakli provenance kabhi nahi"}
	for _, name := range ledgerNames139 {
		c := m.Ledgers.common(name)
		entry := ledgerAttestEntry{Present: c.Present, PreviousRows: c.PreviousRows,
			Corrupt: c.Corrupt, LegacyCumulative: c.LegacyCumulative}
		if !c.Present {
			files["journal/"+name] = ledgerNotRecorded(name)
			entry.Reason = name + " missing in run dir (pre-NEXT139 run ya phase nahi chala); hisaab sabit nahi"
			att.Ledgers[name] = entry
			continue
		}
		var shipped []byte
		if chainedLedger(name) {
			var n int
			shipped, n = redactChainedJSONL(c.rawSlice)
			entry.RedactedLines = n
			verified := c.ChainOK
			entry.ChainVerifiedSource = &verified
			entry.ChainAnchorPrevHash = c.AnchorPrev
		} else {
			// Ek trailing newline normalize: bundle regen
			// byte-identical rahe, blank line na badhe.
			shipped = []byte(strings.TrimRight(redactArtifactText("journal/"+name, c.rawSlice), "\n") + "\n")
		}
		files["journal/"+name] = shipped
		entry.RowsShipped = nonEmptyLines(shipped)
		sum := sha256.Sum256(c.rawSlice)
		entry.SourceSliceSHA256 = hex.EncodeToString(sum[:])
		att.Ledgers[name] = entry
	}
	data, _ := json.MarshalIndent(att, "", "  ")
	files["journal/ledger-attestation.json"] = append(data, '\n')
	return files
}

// ledgerLegacyNames manifest ke liye legacy ledger naam.
func ledgerLegacyNames(m *bundleModel) []string {
	var out []string
	for _, name := range ledgerNames139 {
		c := m.Ledgers.common(name)
		if c.Present && c.LegacyCumulative {
			out = append(out, name)
		}
	}
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out
}

// ledgerManifestCounts manifest naye count key (design §2).
func ledgerManifestCounts(m *bundleModel) map[string]any {
	l := m.Ledgers
	bySource := map[string]any{}
	for _, s := range l.Hypotheses.BySource {
		bySource[s.Source] = map[string]int{"planned": s.Planned, "closed": s.Closed, "open": s.Open}
	}
	return map[string]any{
		"cells_distinct": l.Cells.Summary.Total, "cells_proven_clean": l.Cells.Summary.ProvenClean,
		"cells_candidate": l.Cells.Summary.Candidate, "cells_not_tested": l.Cells.Summary.NotTested,
		"cells_degraded": l.Cells.Summary.Degraded, "cells_probes": l.Cells.Summary.Probes,
		"cells_previous_rows":       l.Cells.PreviousRows,
		"hypotheses_planned":        l.Hypotheses.Planned,
		"hypotheses_closed":         l.Hypotheses.Closed,
		"hypotheses_open":           l.Hypotheses.Open,
		"hypotheses_by_source":      bySource,
		"profiles_distinct":         l.Profiles.Summary.Profiles,
		"profiles_live_enriched":    l.Profiles.Summary.LiveEnriched,
		"profiles_previous_rows":    l.Profiles.PreviousRows,
		"ladder_rungs":              l.Ladder.Summary.Rungs,
		"ladder_points":             l.Ladder.Summary.Points,
		"ladder_previous_rows":      l.Ladder.PreviousRows,
		"budget_total":              l.Budget.Total,
		"budget_reserve":            l.Budget.Reserve,
		"budget_spent":              l.Budget.Spent,
		"budget_previous_rows":      l.Budget.PreviousRows,
		"patterns_matched":          l.Patterns.Matched,
		"patterns_candidate":        l.Patterns.Candidate,
		"patterns_falsified":        l.Patterns.Falsified,
		"patterns_open":             l.Patterns.Open,
		"patterns_distinct_ids":     l.Patterns.DistinctIDs,
		"chain_gen_generations":     l.ChainGen.Generations,
		"chain_gen_probed":          l.ChainGen.Probed,
		"chain_gen_blocked_approve": l.ChainGen.BlockedApprove,
		"chain_gen_probes":          l.ChainGen.Probes,
		"ledger_legacy_cumulative":  ledgerLegacyNames(m),
		"chains_stale":              chainsStale(m),
	}
}

// chainsStale chains.json epoch stamp current cycle se
// alag hai, ya epoch maujud par stamp khaali hai.
func chainsStale(m *bundleModel) bool {
	if m.SurfaceChains == nil || m.SurfaceChains.Chains == nil {
		return false
	}
	if m.Ledgers.EpochID == "" {
		return false // epoch hi nahi: legacy named, stale daava nahi
	}
	return m.SurfaceChains.Chains.EpochID != m.Ledgers.EpochID
}

func ledgerPrevLine(c ledgerCommon, distinctLabel string) string {
	var parts []string
	if c.PreviousRows > 0 {
		parts = append(parts, fmt.Sprintf("previous-hunt rows %d journal me hain, is hisaab me nahi", c.PreviousRows))
		if c.prevDistinct > 0 {
			parts = append(parts, fmt.Sprintf("previous %s %d named alag", distinctLabel, c.prevDistinct))
		}
	}
	if c.LegacyCumulative {
		parts = append(parts, "epoch offset is ledger par record nahi (pre-NEXT139 cycle) -- hisaab cumulative hai, per-hunt sabit nahi")
	}
	if len(parts) == 0 {
		return ""
	}
	return "- " + strings.Join(parts, "; ") + ".\n"
}

// hypothesisSectionMD alag section, source-alag gin-ti.
func hypothesisSectionMD(m *bundleModel) string {
	d := m.Ledgers.Hypotheses
	var b strings.Builder
	b.WriteString("## Hypotheses -- planned / falsified / still-open (NEXT139)\n\n")
	if !d.Present {
		b.WriteString("- hypotheses: not-recorded -- hypotheses.jsonl absent (pre-NEXT124 run ya plan-less old hunt); hypothesis hisaab sabit nahi.\n")
		b.WriteString(ledgerPrevLine(d.ledgerCommon, "distinct hypothesis"))
		b.WriteString("\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Hypotheses: %d planned = %d closed/falsified + %d still-open (distinct ID, latest event; sirf-closed ID bhi denominator me). Candidate cell hypothesis ko confirm nahi karta.\n",
		d.Planned, d.Closed, d.Open)
	for _, s := range d.BySource {
		fmt.Fprintf(&b, "- source %s: %d planned = %d closed + %d still-open.\n",
			s.Source, s.Planned, s.Closed, s.Open)
	}
	fmt.Fprintf(&b, "- pattern-source: %d (default-inventory ke andar, alag jod nahi; match andaza hai daava nahi).\n", d.PatternSource)
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "distinct hypothesis"))
	b.WriteString("\n")
	return b.String()
}

// chainLiveSectionMD dedicated live hisaab section.
func chainLiveSectionMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Chains -- live hisaab is run ka (NEXT139)\n\n")
	cg := m.Ledgers.ChainGen
	if m.SurfaceChains == nil || m.SurfaceChains.Chains == nil {
		b.WriteString("- chains: not-recorded -- chains.json absent in run dir; is hunt ka chain hisaab sabit nahi.\n")
	} else if chainsStale(m) {
		fmt.Fprintf(&b, "- chains: stale -- chains.json pichhle cycle ka hai / epoch stamp nahi (stamp %q, current cycle %q) -- is hunt ka chain hisaab sabit nahi, live gin-ti daava 0.\n",
			m.SurfaceChains.Chains.EpochID, m.Ledgers.EpochID)
	} else {
		for _, l := range m.SurfaceChains.chainLines() {
			b.WriteString("- " + redactBundleText(l) + "\n")
		}
		if m.Ledgers.EpochID != "" {
			fmt.Fprintf(&b, "- chains epoch stamp match: %s (is cycle ka chains.json).\n", m.Ledgers.EpochID)
		} else {
			b.WriteString("- chains epoch stamp: epoch boundary record nahi (legacy run) -- chains.json is cycle ka hai ye stamp se sabit nahi, named.\n")
		}
	}
	if cg.Present {
		fmt.Fprintf(&b, "- Chain generations: %d generation, %d hop probed, %d approve-blocked ran 0, %d other-blocked named, reserve probes %d (journal chain-generations.jsonl; budget section se ek hi model source).\n",
			cg.Generations, cg.Probed, cg.BlockedApprove, cg.BlockedOther, cg.Probes)
	} else {
		b.WriteString("- chain generations: not-recorded -- chain-generations.jsonl absent (pre-NEXT135 run ya generation loop nahi chala); reserve kharch sabit nahi.\n")
	}
	b.WriteString(ledgerPrevLine(cg.ledgerCommon, "generation"))
	b.WriteString("\n")
	return b.String()
}

// patternSectionMD disclosed root-cause library hisaab.
func patternSectionMD(m *bundleModel) string {
	d := m.Ledgers.Patterns
	var b strings.Builder
	b.WriteString("## Patterns -- disclosed root-cause library hisaab (NEXT139)\n\n")
	if !d.Present {
		b.WriteString("- patterns: not-recorded -- patterns.jsonl absent (pre-NEXT136 run ya pattern match 0); pattern hisaab sabit nahi.\n")
		b.WriteString(ledgerPrevLine(d.ledgerCommon, "pattern"))
		b.WriteString("\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- Patterns matched: %d distinct (pattern x endpoint x param x hypothesis) = %d candidate + %d falsified + %d still-open; distinct pattern id %d.\n",
		d.Matched, d.Candidate, d.Falsified, d.Open, d.DistinctIDs)
	for _, pc := range d.PerPattern {
		fmt.Fprintf(&b, "- pattern %s: matched %d, candidate %d, falsified %d, still-open %d.\n",
			pc.ID, pc.Matched, pc.Candidate, pc.Falsified, pc.Open)
	}
	b.WriteString("- Seema: match andaza hai daava nahi; candidate != confirmed; outcome hunt-end ka hai, validate ke baad ka badlaav isme nahi.\n")
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "pattern"))
	b.WriteString("\n")
	return b.String()
}

// resolutionSnapshotManifest A10 block: snapshot maujudgi
// + catalog gin-ti checkable.
func resolutionSnapshotManifest(m *bundleModel) map[string]any {
	tools, inference, candAttr := 0, 0, 0
	for _, r := range m.Registry {
		if r.Kind == "tool" {
			tools++
		}
		if strings.Contains(r.Reason, "no hunt-time resolution snapshot") {
			inference++
		}
		if strings.Contains(r.Reason, "candidate-attributed") {
			candAttr++
		}
	}
	// Present = full-catalog resolution-snapshot.json hi;
	// install-consent subset fallback present nahi ginna
	// (purana run valid, inference named rahegi).
	present := m.Resolution != nil && m.Resolution.CatalogTotal > 0 &&
		strings.Contains(m.Resolution.Source, resolutionSnapshotFile)
	catalog := 0
	source := ""
	if m.Resolution != nil {
		catalog = m.Resolution.CatalogTotal
		source = m.Resolution.Source
	}
	return map[string]any{"present": present, "catalog_total": catalog, "source": source,
		"tool_rows": tools, "inference_rows": inference,
		"candidate_attributed_rows": candAttr}
}

func candidateAttributedRows(m *bundleModel) int {
	n := 0
	for _, r := range m.Registry {
		if strings.Contains(r.Reason, "candidate-attributed") {
			n++
		}
	}
	return n
}

// assertLedgerBundle A1-A10+A12 fail-closed (A11 manifest
// shape alag, manifest banne ke baad). Present ledger par
// sab fail-closed; absent = named gap, bundle fail nahi.
// Section gin-ti = bundle journal gin-ti: shipped copy
// dobara fold karke model summary se milan.
func assertLedgerBundle(m *bundleModel, files map[string][]byte) error {
	l := m.Ledgers
	md := string(files["report.md"])
	// A2 section maujudgi (report.md ho tab; assertBundleCounts
	// me report.md lazmi hai, unit fixture me bhi wahi).
	// NEXT145 K4 assertion pin aakhri kadam: NEXT139 bundle/
	// section assertion dobara bandha gaya, NEXT143 section
	// (Contract-starved, Combined impact) + NEXT144/145
	// pattern/hypothesis section samet poora re-bind yahi
	// hai. Roadmap (d) chain/pattern section assertion isse
	// alag named-baki hai, band daava nahi. NEXT146 isi K4
	// pin par tika hai.
	if md != "" {
		for _, sec := range []string{"## Cell ledger", "## Hypotheses",
			"## Endpoint profiles", "## Adaptive ladder", "## Budget allocator",
			"## Chains -- live", "## Contract-starved hunters",
			"## Combined impact questions", "## Patterns"} {
			if !strings.Contains(md, sec) {
				return fmt.Errorf("bundle ledger assertion A2: report.md missing section %q", sec)
			}
		}
	}
	// A1 ship maujudgi + attestation parse.
	var att ledgerAttestation
	attData := files["journal/ledger-attestation.json"]
	if len(attData) == 0 || json.Unmarshal(attData, &att) != nil {
		return fmt.Errorf("bundle ledger assertion A1: journal/ledger-attestation.json missing/unparseable")
	}
	for _, name := range ledgerNames139 {
		data := files["journal/"+name]
		if len(data) == 0 {
			return fmt.Errorf("bundle ledger assertion A1: journal/%s missing", name)
		}
		c := l.common(name)
		if !c.Present && !isNotRecordedRecord(data) {
			return fmt.Errorf("bundle ledger assertion A1: journal/%s absent-source par not-recorded record nahi", name)
		}
		// A12 attestation sach.
		entry, ok := att.Ledgers[name]
		if !ok {
			return fmt.Errorf("bundle ledger assertion A12: attestation me %s entry nahi", name)
		}
		wantRows := 0
		if c.Present {
			wantRows = nonEmptyLines(data)
		}
		if entry.Present != c.Present || entry.RowsShipped != wantRows ||
			entry.PreviousRows != c.PreviousRows || entry.LegacyCumulative != c.LegacyCumulative ||
			entry.Corrupt != c.Corrupt {
			return fmt.Errorf("bundle ledger assertion A12: attestation %s jhooth (present %v/%v rows %d/%d prev %d/%d legacy %v/%v corrupt %d/%d)",
				name, entry.Present, c.Present, entry.RowsShipped, wantRows,
				entry.PreviousRows, c.PreviousRows, entry.LegacyCumulative, c.LegacyCumulative,
				entry.Corrupt, c.Corrupt)
		}
		if c.Present && chainedLedger(name) {
			if entry.ChainVerifiedSource == nil || !*entry.ChainVerifiedSource {
				return fmt.Errorf("bundle ledger assertion A3/A4: %s chain source verified nahi", name)
			}
		}
	}
	// A3 cell/profile shipped fold = model.
	if l.Cells.Present {
		recs, _, corrupt := core.ReadCellLedgerBytes(files["journal/cells.jsonl"])
		sum := core.SummarizeCells(recs)
		if corrupt != 0 || sum.Total != l.Cells.Summary.Total ||
			sum.ProvenClean != l.Cells.Summary.ProvenClean ||
			sum.Candidate != l.Cells.Summary.Candidate ||
			sum.NotTested != l.Cells.Summary.NotTested ||
			sum.Degraded != l.Cells.Summary.Degraded {
			return fmt.Errorf("bundle ledger assertion A3: shipped cells fold %+v != model %+v (corrupt %d)", sum, l.Cells.Summary, corrupt)
		}
	}
	if l.Profiles.Present {
		recs, _, corrupt := discovery.ReadProfilesBytes(files["journal/profiles.jsonl"])
		sum := discovery.SummarizeProfiles(recs)
		if corrupt != 0 || sum.Profiles != l.Profiles.Summary.Profiles ||
			sum.LiveEnriched != l.Profiles.Summary.LiveEnriched {
			return fmt.Errorf("bundle ledger assertion A3: shipped profiles fold %+v != model %+v (corrupt %d)", sum, l.Profiles.Summary, corrupt)
		}
	}
	// A4 ladder fail-closed.
	if l.Ladder.Present {
		if l.Ladder.Corrupt > 0 {
			return fmt.Errorf("bundle ledger assertion A4: ladder corrupt line %d", l.Ladder.Corrupt)
		}
		if !l.Ladder.ChainOK {
			return fmt.Errorf("bundle ledger assertion A4: %s", l.Ladder.ChainNote)
		}
		s := l.Ladder.Summary
		byClass, byOutcome := 0, 0
		for _, n := range s.ByClass {
			byClass += n
		}
		for _, n := range s.ByOutcome {
			byOutcome += n
		}
		if s.EmptyReason != 0 || byClass != s.Rungs || byOutcome != s.Rungs {
			return fmt.Errorf("bundle ledger assertion A4: ladder sum nahi judta (rungs %d class %d outcome %d empty-reason %d)",
				s.Rungs, byClass, byOutcome, s.EmptyReason)
		}
		recs, _, corrupt := core.ReadLadderJournalBytes(files["journal/ladder.jsonl"])
		if corrupt != 0 || len(recs) != s.Rungs {
			return fmt.Errorf("bundle ledger assertion A4: shipped ladder rungs %d != model %d (corrupt %d)", len(recs), s.Rungs, corrupt)
		}
	}
	// A5 budget fail-closed.
	if l.Budget.Present {
		if l.Budget.Corrupt > 0 {
			return fmt.Errorf("bundle ledger assertion A5: budget corrupt line %d", l.Budget.Corrupt)
		}
		if l.Budget.PlanPresent {
			sum := l.Budget.Reserve
			for _, a := range l.Budget.Allocations {
				if a.Lease < 0 || a.Lease > a.BaseCap {
					return fmt.Errorf("bundle ledger assertion A5: %s lease %d base cap %d ke bahar (lease sirf ghata sakta hai)", a.Name, a.Lease, a.BaseCap)
				}
				sum += a.Lease
			}
			if sum != l.Budget.Total {
				return fmt.Errorf("bundle ledger assertion A5: budget reserve+leases %d != total %d (NAHI JUDTA)", sum, l.Budget.Total)
			}
			if !l.Budget.ReconcilePresent && l.Budget.Spent > l.Budget.Reserve {
				return fmt.Errorf("bundle ledger assertion A5: budget spent %d > reserve %d", l.Budget.Spent, l.Budget.Reserve)
			}
		}
		// NEXT146 K4 assertion ke andar order line: order row
		// hai to report budget section me execution-order line
		// lazmi, planned-vs-executed gin-ti sach, reserve
		// teen class reconcile judta hai.
		if l.Budget.OrderPresent {
			if md != "" && !strings.Contains(md, "- execution-order:") {
				return fmt.Errorf("bundle ledger assertion A5/NEXT146: budget section me execution-order line gayab (K4 assertion ke andar honi chahiye)")
			}
			if l.Budget.Executed > len(l.Budget.Planned) {
				return fmt.Errorf("bundle ledger assertion A5/NEXT146: executed %d > planned %d", l.Budget.Executed, len(l.Budget.Planned))
			}
		}
		if l.Budget.ReconcilePresent {
			sum := l.Budget.ReserveLeft
			for _, v := range l.Budget.ReserveByClass {
				sum += v
			}
			if sum != l.Budget.ReconcileReserve {
				return fmt.Errorf("bundle ledger assertion A5/NEXT146: reserve teen class + left %d != reserve %d", sum, l.Budget.ReconcileReserve)
			}
			if md != "" && !strings.Contains(md, "reserve teen class reconcile") {
				return fmt.Errorf("bundle ledger assertion A5/NEXT146: budget section me reserve teen class reconcile line gayab")
			}
		}
		shipped := foldBudget(files["journal/budget.jsonl"], ledgerCommon{})
		if shipped.Total != l.Budget.Total || shipped.Reserve != l.Budget.Reserve ||
			shipped.Spent != l.Budget.Spent || shipped.PlanPresent != l.Budget.PlanPresent ||
			shipped.OrderPresent != l.Budget.OrderPresent || shipped.Executed != l.Budget.Executed ||
			shipped.ReconcilePresent != l.Budget.ReconcilePresent ||
			shipped.Corrupt != l.Budget.Corrupt ||
			shipped.PlannerOrderPresent != l.Budget.PlannerOrderPresent ||
			shipped.PlannerOrderChanged != l.Budget.PlannerOrderChanged {
			return fmt.Errorf("bundle ledger assertion A5: shipped budget fold != model")
		}
	}
	// A6 hypothesis.
	if l.Hypotheses.Present {
		h := l.Hypotheses
		if h.Corrupt > 0 {
			return fmt.Errorf("bundle ledger assertion A6: hypotheses corrupt/khaali-id line %d", h.Corrupt)
		}
		if h.Planned != h.Closed+h.Open {
			return fmt.Errorf("bundle ledger assertion A6: hypotheses %d != closed %d + open %d", h.Planned, h.Closed, h.Open)
		}
		sum, defPlanned := 0, 0
		for _, s := range h.BySource {
			sum += s.Planned
			if s.Planned != s.Closed+s.Open {
				return fmt.Errorf("bundle ledger assertion A6: source %s sum nahi judta", s.Source)
			}
			if s.Source == "default-inventory" {
				defPlanned = s.Planned
			}
		}
		if sum != h.Planned {
			return fmt.Errorf("bundle ledger assertion A6: source partition %d != kul %d", sum, h.Planned)
		}
		if h.PatternSource > defPlanned {
			return fmt.Errorf("bundle ledger assertion A6: pattern-source %d > default-inventory planned %d (double-count)", h.PatternSource, defPlanned)
		}
		shipped := foldHypotheses(files["journal/hypotheses.jsonl"], ledgerCommon{})
		if shipped.Planned != h.Planned || shipped.Closed != h.Closed || shipped.Open != h.Open {
			return fmt.Errorf("bundle ledger assertion A6: shipped hypotheses fold %d/%d/%d != model %d/%d/%d",
				shipped.Planned, shipped.Closed, shipped.Open, h.Planned, h.Closed, h.Open)
		}
	}
	// A7 pattern.
	if l.Patterns.Present {
		p := l.Patterns
		if p.Corrupt > 0 || p.EmptyReason > 0 {
			return fmt.Errorf("bundle ledger assertion A7: patterns corrupt %d empty-reason %d", p.Corrupt, p.EmptyReason)
		}
		if p.Matched != p.Candidate+p.Falsified+p.Open || p.DistinctIDs > p.Matched {
			return fmt.Errorf("bundle ledger assertion A7: pattern sum nahi judta (matched %d c/f/o %d/%d/%d distinct %d)",
				p.Matched, p.Candidate, p.Falsified, p.Open, p.DistinctIDs)
		}
		shipped := foldPatterns(files["journal/patterns.jsonl"], ledgerCommon{})
		if shipped.Matched != p.Matched || shipped.Candidate != p.Candidate ||
			shipped.Falsified != p.Falsified || shipped.Open != p.Open {
			return fmt.Errorf("bundle ledger assertion A7: shipped patterns fold != model")
		}
	}
	// A8 chain.
	if m.SurfaceChains != nil && m.SurfaceChains.Chains != nil {
		c := m.SurfaceChains.Chains
		if c.ImpactClaimed > 0 && c.DistinctHopsConfirmed == 0 {
			return fmt.Errorf("bundle ledger assertion A8: impact_claimed %d bina confirmed hop (candidate impact daava kabhi nahi)", c.ImpactClaimed)
		}
		if chainsStale(m) {
			if md != "" && !strings.Contains(md, "chains: stale") {
				return fmt.Errorf("bundle ledger assertion A8: stale chains par named stale line nahi")
			}
			if md != "" && strings.Contains(md, "hops evidenced") {
				return fmt.Errorf("bundle ledger assertion A8: stale chains par live gin-ti chhapi")
			}
		} else if md != "" {
			want := fmt.Sprintf("%d hops evidenced", c.DistinctHopsEvidenced)
			if !strings.Contains(md, want) {
				return fmt.Errorf("bundle ledger assertion A8: report.md chain gin-ti %q model se nahi milti", want)
			}
		}
	} else if md != "" && !strings.Contains(md, "chains: not-recorded") {
		return fmt.Errorf("bundle ledger assertion A8: chains absent par named not-recorded line nahi")
	}
	// Chain-gen shipped fold + corrupt.
	if l.ChainGen.Present {
		if l.ChainGen.Corrupt > 0 {
			return fmt.Errorf("bundle ledger assertion A9: chain-generations corrupt/khaali-reason line %d", l.ChainGen.Corrupt)
		}
		shipped := foldChainGen(files["journal/chain-generations.jsonl"], ledgerCommon{})
		if shipped.Generations != l.ChainGen.Generations || shipped.Probed != l.ChainGen.Probed ||
			shipped.Probes != l.ChainGen.Probes || shipped.BlockedApprove != l.ChainGen.BlockedApprove {
			return fmt.Errorf("bundle ledger assertion A9: shipped chain-gen fold != model")
		}
	}
	// A9 chain-gen x budget cross-check.
	if l.ChainGen.Present && l.Budget.Present && l.Budget.PlanPresent {
		if l.ChainGen.Probes != l.Budget.Spent || l.ChainGen.Probed != l.Budget.Probed ||
			l.ChainGen.Generations != l.Budget.Generations {
			return fmt.Errorf("bundle ledger assertion A9: chain-gen probes/probed/generations %d/%d/%d != budget spend %d/%d/%d",
				l.ChainGen.Probes, l.ChainGen.Probed, l.ChainGen.Generations,
				l.Budget.Spent, l.Budget.Probed, l.Budget.Generations)
		}
	}
	// A10 snapshot checkable.
	blk := resolutionSnapshotManifest(m)
	if blk["present"] == true && blk["catalog_total"] != blk["tool_rows"] {
		return fmt.Errorf("bundle ledger assertion A10: resolution snapshot partial (catalog %v != tool rows %v) -- corruption, best-effort write ya poora ya absent",
			blk["catalog_total"], blk["tool_rows"])
	}
	return nil
}

// manifestFileEntry manifest.json files entry (NEXT139 A11).
type manifestFileEntry struct {
	Name   string `json:"name"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// manifestEntries139 files map se entries + SHA256SUMS
// banata hai (manifest.json/SHA256SUMS khud entries me nahi).
func manifestEntries139(files map[string][]byte) ([]manifestFileEntry, string) {
	names := make([]string, 0, len(files))
	for n := range files {
		if n == "manifest.json" || n == "SHA256SUMS" {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var entries []manifestFileEntry
	var sums strings.Builder
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		h := hex.EncodeToString(sum[:])
		entries = append(entries, manifestFileEntry{Name: n, Bytes: len(files[n]), SHA256: h})
		fmt.Fprintf(&sums, "%s  %s\n", h, n)
	}
	return entries, sums.String()
}

// assertManifestShape A11: entries = kul file - 2, naam
// set = files - {manifest.json, SHA256SUMS}, sums line
// gin-ti = entries, har sums hash = entry hash.
func assertManifestShape(entries []manifestFileEntry, files map[string][]byte, sums string) error {
	if len(entries) != len(files)-2 {
		return fmt.Errorf("bundle manifest assertion A11: entries %d != files-2 %d", len(entries), len(files)-2)
	}
	entryHash := map[string]string{}
	for _, e := range entries {
		if e.Name == "manifest.json" || e.Name == "SHA256SUMS" {
			return fmt.Errorf("bundle manifest assertion A11: %s entries me hai", e.Name)
		}
		if _, dup := entryHash[e.Name]; dup {
			return fmt.Errorf("bundle manifest assertion A11: duplicate entry %s", e.Name)
		}
		data, ok := files[e.Name]
		if !ok {
			return fmt.Errorf("bundle manifest assertion A11: entry %s files me nahi", e.Name)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != e.SHA256 || e.Bytes != len(data) {
			return fmt.Errorf("bundle manifest assertion A11: entry %s hash/bytes files se nahi milta", e.Name)
		}
		entryHash[e.Name] = e.SHA256
	}
	for name := range files {
		if name == "manifest.json" || name == "SHA256SUMS" {
			continue
		}
		if _, ok := entryHash[name]; !ok {
			return fmt.Errorf("bundle manifest assertion A11: file %s entry me nahi", name)
		}
	}
	sumLines := 0
	for _, line := range strings.Split(sums, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sumLines++
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || entryHash[name] != hash {
			return fmt.Errorf("bundle manifest assertion A11: SHA256SUMS line %q entry hash se nahi milti", line)
		}
	}
	if sumLines != len(entries) {
		return fmt.Errorf("bundle manifest assertion A11: SHA256SUMS lines %d != entries %d", sumLines, len(entries))
	}
	return nil
}

// isReportBundleDir: dir ek taiyaar report bundle hai ya
// nahi -- manifest.json + SHA256SUMS jodi hi pehchan hai
// (run-dir me run-manifest.json hota hai, ye jodi nahi).
// Band-verify fix (29 Dec 2026, C-A11/D6): bundle-dir regen
// par source bundle READ-ONLY hai. Pehle cmdReport bundle ko
// run-dir samajh kar usi me reports/* + checkpoints/events/
// coverage/exchanges/toolruns.jsonl + run-manifest.json
// ghusa deta tha, FINAL bundle ka entries = files-2 toot
// gaya (5338 file, 5326 entries). Regen ka naya bundle alag
// jagah banta hai, source byte-identical rehta hai.
func isReportBundleDir(dir string) bool {
	for _, name := range []string{"manifest.json", "SHA256SUMS"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.IsDir() {
			return false
		}
	}
	return true
}

// pathInsideDir: p, dir ke andar (ya dir khud) hai ya nahi.
// Dono absolute karke ginna hai, warna ../ wala rasta
// source bundle ke andar ghus kar bhi bahar dikhega.
func pathInsideDir(dir, p string) bool {
	absDir, err1 := filepath.Abs(dir)
	absP, err2 := filepath.Abs(p)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absP)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// readRunOrJournalBytes run-dir root pehle, fir bundle
// journal/ copy (NEXT139 bundle regen: bundle apna saboot
// khud rakhta hai, regen gin-ti wahi aani chahiye).
func readRunOrJournalBytes(runDir, name string) ([]byte, bool) {
	// Bundle dir me journal/ copy authoritative hai: report
	// regen bundle root me naye chhote events/toolruns/
	// checkpoints bana deta hai jo asal journal ko dhak
	// denge (NEXT139 regen differential: tool records
	// 194 -> 81).
	if loadBundleFindingsFilePtr(runDir) != nil {
		if data, err := os.ReadFile(filepath.Join(runDir, "journal", name)); err == nil && len(data) > 0 {
			return data, true
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, name)); err == nil && len(data) > 0 {
		return data, true
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "journal", name)); err == nil && len(data) > 0 {
		return data, true
	}
	return nil, false
}

// bundleFindingsFile bundle findings.json object roop hai
// (run-dir findings.json array hota hai). Regen me dono
// pehchano, corrupt par loud error waisa hi.
type bundleFindingsFile struct {
	Target            string          `json:"target"`
	EndpointsDistinct int             `json:"endpoints_distinct"`
	EndpointsRaw      int             `json:"endpoints_raw_rows"`
	EndpointPaths     []string        `json:"endpoint_paths"`
	Findings          []bundleFinding `json:"findings"`
	Candidates        []bundleFinding `json:"candidates"`
	Rejected          []bundleFinding `json:"rejected"`
	NeedsReview       []bundleFinding `json:"needs_review"`
}

func loadBundleFindingsFile(runDir string) (*bundleFindingsFile, bool) {
	data, err := os.ReadFile(filepath.Join(runDir, "findings.json"))
	if err != nil {
		return nil, false
	}
	var probe struct {
		Tool string `json:"tool"`
	}
	if json.Unmarshal(data, &probe) != nil || probe.Tool != "SHIKARI" {
		return nil, false
	}
	var bf bundleFindingsFile
	if json.Unmarshal(data, &bf) != nil {
		return nil, false
	}
	return &bf, true
}

func candidateFromBundleFinding(f bundleFinding) core.Candidate {
	return core.Candidate{ID: f.ID, Module: f.Module, Title: f.Title,
		URL: f.URL, Severity: f.Severity, Confidence: f.Confidence,
		OWASP: f.OWASP, CWE: f.CWE, Proof: f.Proof, Param: f.Param,
		Context: f.Context, Signals: f.Signals, Control: f.Control,
		Rung: f.Rung, StrategyTool: f.StrategyTool,
		StrategyVariants: f.StrategyVariants}
}

func candidatesFromBundleFindings(rows []bundleFinding) []core.Candidate {
	var out []core.Candidate
	for _, f := range rows {
		out = append(out, candidateFromBundleFinding(f))
	}
	return out
}

func loadBundleFindingsFilePtr(runDir string) *bundleFindingsFile {
	bf, ok := loadBundleFindingsFile(runDir)
	if !ok {
		return nil
	}
	return bf
}
