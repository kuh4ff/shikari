package main

// Per-hunt journal epoch (NEXT122, 28 Dec 2026).
//
// Audit gap: ek hi work-dir par dobara hunt chalane se journal
// cumulative tha -- hunt-3 ka bundle hunt-1/2 ka saboot bhi
// ghaseet-ta tha (toolruns 46 -> 99 -> 152, coverage 76 -> 151
// -> 226, multiflow 1330 -> 2659 -> 3988), isliye "is hunt me
// kya chala" ka jawab journal se alag nahi nikalta tha.
// events.jsonl/checkpoints.jsonl fresh hunt par pehle se reset
// hote hain (discover events bachte hain); cumulative asal me
// toolruns.jsonl, coverage.jsonl, multiflow-accounting.jsonl aur
// flow-decisions.jsonl hain -- epoch offsets inhi chaar par hain.
//
// Design: hunt/discover shuru me hunt-epochs.jsonl me ek boundary
// record append hota hai (line offsets + prev candidate count).
// Report fold sirf current cycle window ke record gin-ta hai;
// purana saboot journal me rehta hai, bundle me "previous hunt"
// named counts ke saath alag dikhta hai, registry me ghulta nahi.
// Cycle = discover + uske baad wala fresh hunt (discover-phase
// tool evidence hunt ki registry me rehta hai); --resume hunt
// wahi cycle continue karta hai, naya window nahi kholta.
// Epoch file na ho (purana run) = legacy cumulative fold, wajah
// named -- purane bundle regenerate hona band nahi hota.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// epochTrackedFiles are the append-only ledgers a fresh hunt
// does NOT reset. Offsets are physical line counts at boundary.
var epochTrackedFiles = []string{
	"toolruns.jsonl",
	"coverage.jsonl",
	"multiflow-accounting.jsonl",
	"flow-decisions.jsonl",
	// NEXT139: 7 report-main ledger bhi epoch-sliced --
	// re-hunt me purani cell/hypothesis/profile/ladder/
	// budget/pattern/chain-gen gin-ti nayi hunt me ghulegi
	// nahi, previous named alag.
	"cells.jsonl",
	"hypotheses.jsonl",
	"profiles.jsonl",
	"ladder.jsonl",
	"budget.jsonl",
	"patterns.jsonl",
	"chain-generations.jsonl",
}

// ledgerNames139 is the 7 report-main ledgers (NEXT139),
// epochTrackedFiles ka subset, ship order yahi hai.
var ledgerNames139 = []string{
	"cells.jsonl", "hypotheses.jsonl", "profiles.jsonl",
	"ladder.jsonl", "budget.jsonl", "patterns.jsonl",
	"chain-generations.jsonl",
}

const huntEpochsFile = "hunt-epochs.jsonl"

// journalEpoch is one hunt/discover boundary record.
type journalEpoch struct {
	EpochID        string         `json:"epoch_id"`
	Command        string         `json:"command"` // hunt | discover
	Resume         bool           `json:"resume,omitempty"`
	StartedAt      string         `json:"started_at"`
	Offsets        map[string]int `json:"offsets"`
	PrevCandidates int            `json:"prev_candidates"`
}

// epochWindow is the resolved current-cycle window for a run dir.
type epochWindow struct {
	// Epoch is the anchoring boundary (latest fresh hunt, or
	// latest discover when no hunt followed it).
	Epoch *journalEpoch
	// CycleStart is "discover" when the window extends back to
	// the discover that fed this hunt, else the anchor command.
	CycleStart string
	// Offsets are the effective line offsets to skip per file.
	// Zero when FromBundle (bundle journal files ship already
	// epoch-sliced; re-applying offsets would double-skip).
	Offsets map[string]int
	// Previous is the named previous-hunt line count per file
	// (the offsets themselves, before clamping).
	Previous map[string]int
	// Legacy (NEXT139): tracked file jiska offset anchor
	// record me hai hi nahi (pre-NEXT139 cycle) -- uska
	// hisaab cumulative hai, per-hunt sabit nahi, named.
	Legacy     map[string]bool
	FromBundle bool
	// Note names the window in report/coverage language.
	Note string
}

func countFileLines(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// startJournalEpoch appends one boundary record at hunt/discover
// start, before capture/install/tool work writes journal lines.
// Best-effort by contract: a write failure is named on stdout and
// the hunt continues; the bundle then carries the legacy
// cumulative note instead of a silent per-hunt claim.
func startJournalEpoch(runDir, command string, resume bool) {
	if runDir == "" {
		runDir = "."
	}
	offsets := map[string]int{}
	for _, name := range epochTrackedFiles {
		offsets[name] = countFileLines(filepath.Join(runDir, name))
	}
	prevCands := 0
	var cands []json.RawMessage
	if readJSONFile(filepath.Join(runDir, "candidates.json"), &cands) {
		prevCands = len(cands)
	}
	now := time.Now().UTC()
	ep := journalEpoch{
		EpochID:        fmt.Sprintf("%s-%s-%d", command, now.Format("20060102-150405"), os.Getpid()),
		Command:        command,
		Resume:         resume,
		StartedAt:      now.Format(time.RFC3339),
		Offsets:        offsets,
		PrevCandidates: prevCands,
	}
	data, err := json.Marshal(ep)
	if err != nil {
		fmt.Printf("journal-epoch: boundary marshal failed (%s) - report journal cumulative rahega, per-hunt hisaab named-unavailable\n", core.Redact(err.Error()))
		return
	}
	f, err := os.OpenFile(filepath.Join(runDir, huntEpochsFile), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Printf("journal-epoch: %s not written (%s) - report journal cumulative rahega, per-hunt hisaab named-unavailable\n", huntEpochsFile, core.Redact(err.Error()))
		return
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		fmt.Printf("journal-epoch: boundary write failed (%s) - report journal cumulative rahega\n", core.Redact(err.Error()))
		return
	}
	prevTotal := 0
	var prevParts []string
	for _, name := range epochTrackedFiles {
		prevTotal += offsets[name]
		prevParts = append(prevParts, fmt.Sprintf("%s %d", name, offsets[name]))
	}
	fmt.Printf("journal-epoch: %s started %s (previous journal lines kul %d [%s]; report sirf is cycle ka hisaab gin-ega, purana previous-hunt named alag)\n",
		ep.EpochID, ep.StartedAt, prevTotal, strings.Join(prevParts, ", "))
}

// loadJournalEpochs reads boundary records from the run dir root,
// or from journal/ when regenerating a report from a bundle dir.
func loadJournalEpochs(runDir string) ([]journalEpoch, bool) {
	for _, rel := range []string{huntEpochsFile, filepath.Join("journal", huntEpochsFile)} {
		data, err := os.ReadFile(filepath.Join(runDir, rel))
		if err != nil || len(data) == 0 {
			continue
		}
		var out []journalEpoch
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ep journalEpoch
			if json.Unmarshal([]byte(line), &ep) == nil && ep.Command != "" {
				out = append(out, ep)
			}
		}
		if len(out) > 0 {
			return out, rel != huntEpochsFile
		}
	}
	return nil, false
}

// resolveEpochWindow picks the current cycle window. Anchor =
// latest boundary that starts a cycle: a fresh hunt or a
// discover (a discover after the last hunt begins a new cycle;
// a resume hunt never anchors). A hunt anchor extends back over
// an immediately preceding discover boundary so discover-phase
// tool evidence stays in this hunt's registry.
func resolveEpochWindow(runDir string) *epochWindow {
	epochs, fromBundle := loadJournalEpochs(runDir)
	if len(epochs) == 0 {
		return nil
	}
	anchor := -1
	for i, ep := range epochs {
		if ep.Command == "discover" || (ep.Command == "hunt" && !ep.Resume) {
			anchor = i
		}
	}
	if anchor < 0 {
		return nil
	}
	ep := epochs[anchor]
	window := &epochWindow{
		Epoch:      &ep,
		CycleStart: ep.Command,
		Offsets:    map[string]int{},
		Previous:   map[string]int{},
		Legacy:     map[string]bool{},
		FromBundle: fromBundle,
	}
	src := ep
	if ep.Command == "hunt" && anchor > 0 && epochs[anchor-1].Command == "discover" {
		src = epochs[anchor-1]
		window.CycleStart = "discover"
	}
	for _, name := range epochTrackedFiles {
		window.Previous[name] = src.Offsets[name]
		if _, ok := src.Offsets[name]; !ok {
			// NEXT139 legacy niyam: key absent = offset
			// record hi nahi hua, map-miss 0 ko per-hunt
			// daava mat bano -- cumulative named.
			window.Legacy[name] = true
		}
		if !fromBundle {
			window.Offsets[name] = src.Offsets[name]
		}
	}
	prevTotal := 0
	for _, n := range window.Previous {
		prevTotal += n
	}
	var prevParts []string
	for _, name := range epochTrackedFiles {
		prevParts = append(prevParts, fmt.Sprintf("%s %d", name, window.Previous[name]))
	}
	window.Note = fmt.Sprintf("journal epoch %s (cycle start %s, %s): registry/journal hisaab sirf is cycle ka hai; previous-hunt journal lines kul %d [%s] journal me hain par is hunt ke hisaab me nahi gin-te",
		ep.EpochID, window.CycleStart, ep.StartedAt, prevTotal, strings.Join(prevParts, ", "))
	if prevTotal == 0 {
		window.Note = fmt.Sprintf("journal epoch %s (cycle start %s, %s): pehla cycle is run dir me, previous-hunt journal 0",
			ep.EpochID, window.CycleStart, ep.StartedAt)
	}
	if len(window.Legacy) > 0 {
		var legacy []string
		for name := range window.Legacy {
			legacy = append(legacy, name)
		}
		sort.Strings(legacy)
		window.Note += fmt.Sprintf(" (epoch offset in ledger par record nahi (pre-NEXT139 cycle): %s -- inka hisaab cumulative hai, per-hunt sabit nahi)", strings.Join(legacy, ", "))
	}
	if fromBundle {
		window.Note += " (bundle journal files pehle se epoch-sliced hain, offsets dobara apply nahi hue)"
	}
	return window
}

// epochSkipLines returns how many leading non-empty lines of a
// tracked ledger belong to previous cycles. An offset beyond
// the file (ledger deleted/reset after the boundary) clamps to
// 0: every line present is current-cycle, never silently eaten.
func (w *epochWindow) epochSkipLines(runDir, name string) int {
	if w == nil {
		return 0
	}
	off := w.Offsets[name]
	if off <= 0 {
		return 0
	}
	if total := countFileLines(filepath.Join(runDir, name)); off > total {
		return 0
	}
	return off
}

// epochSliceLines drops the first skip non-empty lines of ledger
// bytes, preserving the rest verbatim (bundle journal copies
// ship the current cycle only; previous lines stay in run dir).
func epochSliceLines(data []byte, skip int) []byte {
	if skip <= 0 {
		return data
	}
	lines := strings.SplitAfter(string(data), "\n")
	kept := lines[:0]
	skipped := 0
	for _, line := range lines {
		if skipped < skip && strings.TrimSpace(line) != "" {
			skipped++
			continue
		}
		kept = append(kept, line)
	}
	return []byte(strings.Join(kept, ""))
}

// epochPrefixLines pehli skip non-empty lines deta hai
// (previous-hunt hisaab ke liye, NEXT139).
func epochPrefixLines(data []byte, skip int) []byte {
	if skip <= 0 {
		return nil
	}
	var out []string
	kept := 0
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if kept >= skip {
			break
		}
		out = append(out, line)
		if strings.TrimSpace(line) != "" {
			kept++
		}
	}
	return []byte(strings.Join(out, ""))
}
