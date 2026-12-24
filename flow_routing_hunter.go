package main

// Hunter alternate plumbing (integration lane, 19 Dec 2026).
//
// Lane B seeded 138 alternates for 121 hunters with
// deterministic SelectHunterAlternate, but no hunt path called
// it. At the two mid-hunt re-selection checkpoints (post-
// modules, pre-external) this file derives each hunter's
// primary outcome from the coverage ledger the hunt already
// wrote (coverage.jsonl, latest record per module/slug) and
// journals the alternate decision to the level-2 ledger
// <runDir>/hunter-alternates.jsonl:
//
//   - ran + candidates > 0: signal present, no alternate
//     (never dressed up as "confirmed": confirmation is
//     validate's two-signal + control verdict, not hunt's).
//   - ran + 0 candidates: signal-absent.
//   - blocked/skipped approve-denied: blocked:no-approve.
//   - blocked/skipped session/auth reason: blocked:no-session.
//   - degraded (timeout/empty): degraded-empty.
//   - skipped surface/endpoint-absent reason: surface-absent.
//   - other blocked/skipped/degraded: inconclusive.
//   - no coverage record yet: primary outcome unknown, NO row
//     minted; the next checkpoint re-derives. Hunters whose
//     module another command owns stay unknown here by name in
//     the summary count, never fabricated.
//
// SelectHunterAlternate enforces the gate classes: payload /
// exploit / verify-secret alternates need their exact approval,
// manual and victim-manual alternates are never auto-selected
// (named task-card reason in the ledger), and a confirmed
// primary selects nothing. A selected alternate is a journalled
// task for the hunter lane; executing it is detector work
// (8/121 wired) and is not claimed here.
//
// Flag OFF is a strict no-op: no context, no ledger, no rows.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/tools"
)

type hunterAlternateRecord struct {
	TS               string `json:"ts"`
	HunterID         string `json:"hunter_id"`
	PrimaryArchetype string `json:"primary_archetype"`
	PrimaryOutcome   string `json:"primary_outcome"`
	AlternateID      string `json:"alternate_id,omitempty"`
	Selected         bool   `json:"selected"`
	DecisionReason   string `json:"decision_reason"`
	Checkpoint       string `json:"checkpoint"`
}

// hunterPrimaryOutcome maps one coverage record to an alternate
// trigger. ok=false means signal present / unknown: no
// alternate selection is attempted.
func hunterPrimaryOutcome(rec core.CoverageRecord) (trigger string, ok bool) {
	reason := strings.ToLower(rec.Reason)
	switch rec.Outcome {
	case "ran":
		if rec.ConfirmedCount > 0 {
			return "confirmed", true
		}
		if rec.CandidateCount > 0 {
			return "", false // signal present, validate decides
		}
		return "signal-absent", true
	case "blocked", "skipped":
		switch {
		case strings.Contains(reason, "approve"):
			return "blocked:no-approve", true
		case strings.Contains(reason, "session") || strings.Contains(reason, "auth"):
			return "blocked:no-session", true
		case strings.Contains(reason, "surface") || strings.Contains(reason, "endpoint") ||
			strings.Contains(reason, "no-url") || strings.Contains(reason, "no urls"):
			return "surface-absent", true
		default:
			return "inconclusive", true
		}
	case "degraded":
		return "degraded-empty", true
	}
	return "", false
}

// readCoverageLatest returns the latest coverage record per
// hunter key (module slug / hunter name as recorded).
func readCoverageLatest(runDir string) map[string]core.CoverageRecord {
	out := map[string]core.CoverageRecord{}
	f, err := os.Open(filepath.Join(runDir, "coverage.jsonl"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec core.CoverageRecord
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Hunter == "" {
			continue
		}
		out[strings.ToLower(rec.Hunter)] = rec
	}
	return out
}

// maybeJournalHunterAlternates is the checkpoint hook. Flag
// OFF / no context returns without touching disk. Each
// hunter+trigger decision is journalled exactly once per hunt.
func maybeJournalHunterAlternates(runDir, checkpoint string) {
	if !tools.RoutingEnabled() {
		return
	}
	ctx := currentFlowExecContext()
	if ctx == nil {
		return
	}
	reg, err := hunters.LoadEmbedded()
	if err != nil {
		fmt.Println("hunt: hunter alternates unavailable:", core.Redact(err.Error()))
		return
	}
	coverage := readCoverageLatest(runDir)
	brains := reg.All()
	sort.Slice(brains, func(i, j int) bool { return brains[i].ID < brains[j].ID })

	var rows []hunterAlternateRecord
	unknown, signalPresent := 0, 0
	for _, b := range brains {
		var rec core.CoverageRecord
		found := false
		for _, key := range []string{b.ID, b.Slug, b.Module} {
			if r, ok := coverage[strings.ToLower(key)]; ok {
				rec, found = r, true
				break
			}
		}
		if !found {
			unknown++
			continue
		}
		trigger, ok := hunterPrimaryOutcome(rec)
		if !ok {
			signalPresent++
			continue
		}
		dedupKey := b.ID + "|" + trigger
		ctx.mu.Lock()
		seen := ctx.hunterJournaled[dedupKey]
		if !seen {
			ctx.hunterJournaled[dedupKey] = true
		}
		ctx.mu.Unlock()
		if seen {
			continue
		}
		dec := tools.SelectHunterAlternate(b.ID, trigger, ctx.approvals)
		rows = append(rows, hunterAlternateRecord{
			TS:               time.Now().Format(time.RFC3339),
			HunterID:         b.ID,
			PrimaryArchetype: dec.PrimaryArchetype,
			PrimaryOutcome:   trigger,
			AlternateID:      dec.AlternateID,
			Selected:         dec.Selected,
			DecisionReason:   dec.DecisionReason,
			Checkpoint:       checkpoint,
		})
	}
	if len(rows) == 0 {
		return
	}
	if err := appendHunterAlternateLedger(runDir, rows); err != nil {
		fmt.Println("hunt: hunter-alternates ledger unavailable:", core.Redact(err.Error()))
		return
	}
	selected := 0
	for _, r := range rows {
		if r.Selected {
			selected++
		}
	}
	fmt.Printf("hunt: hunter alternates (%s): %d decision(s) journalled, %d selected, %d blocked/manual/skipped by name; %d hunter(s) primary-outcome unknown yet, %d signal-present; ledger hunter-alternates.jsonl\n",
		checkpoint, len(rows), selected, len(rows)-selected, unknown, signalPresent)
}

func appendHunterAlternateLedger(runDir string, rows []hunterAlternateRecord) error {
	if runDir == "" {
		runDir = "."
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, "hunter-alternates.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}
