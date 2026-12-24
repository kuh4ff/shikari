package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"shikari/core"
	"shikari/core/detect"
	"shikari/core/events"
)

// cmdDiff is `shikari diff` (R4, DESIGN.md §6): the differential
// + blind detection engine over an R1 proxy run dir. It replays
// recorded requests with exactly one field mutated, diffs
// baseline-vs-mutant, and promotes candidates only through the
// two-independent-signal rule (core/detect confirm.go).
//
// Flags:
//
//	--run-dir <dir>    R1 proxy run dir (requests.jsonl; REQUIRED)
//	--out <dir>        output dir (default: the run dir)
//	--scope <file>     scope file (default config/scope.yaml)
//	--approve          approve the gated arms for this run
//	--dry-run          print the normalisation list + the plan;
//	                   send nothing, write a dry-run summary
//	--stored           enable the stored-XSS arm (needs --approve)
//	--param-mine       enable the hidden-param/header arm
//	                   (needs --approve; run --dry-run first and
//	                   confirm the endpoint list)
//	--cache-poison     enable the cache-poisoning arm
//	                   (needs --approve; cache-buster mandatory)
//	--oast-wait <sec>  post-probe OAST cooldown poll window
//	                   (default 60, $SHIKARI_OAST_WAIT overrides
//	                   the default; late callbacks after the
//	                   window resolve on the next run's
//	                   late-poll from the correlation store)
//	--oast             enable the OAST arm (needs --approve AND a
//	                   configured OASTURL; without a collaborator
//	                   URL the arm reports "not configured" and
//	                   blind findings stay needs-review — the
//	                   tool never invents a callback)
//	--think-time-ms <n> fixed pause between sends (R2 owns this
//	                   flag name + default 1500; negative rejected,
//	                   0 permitted)
//	--limit <n>        max recorded requests probed (default 0 = all)
//
// Gates (§6.5): baseline/mutant diffing, boolean pairs and timing
// probes need no --approve (read-only GETs, non-destructive
// payloads). Stored-XSS plants, hidden-param guessing, OAST
// callbacks and cache-poisoning confirmation each need --approve
// per run. POST points probe only under --approve (state-changing).
func cmdDiff(args []string) error {
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	runDir := flagVal(args, "--run-dir", "")
	outDir := flagVal(args, "--out", "")
	approved := bareApprove(args, "diff-write") // --approve or per-run --auto-approve
	dryRun := hasFlag(args, "--dry-run")
	stored := hasFlag(args, "--stored")
	paramMine := hasFlag(args, "--param-mine")
	cachePoison := hasFlag(args, "--cache-poison")
	oastArm := hasFlag(args, "--oast")
	thinkMs, err := flagIntErr(args, "--think-time-ms", 1500)
	if err != nil {
		return fmt.Errorf("diff: %w", err)
	}
	if thinkMs < 0 {
		return fmt.Errorf("diff: --think-time-ms must be >= 0")
	}
	oastWait, err := flagIntErr(args, "--oast-wait", 0)
	if err != nil {
		return fmt.Errorf("diff: %w", err)
	}
	if oastWait < 0 {
		return fmt.Errorf("diff: --oast-wait must be >= 0")
	}
	limit, err := flagIntErr(args, "--limit", 0)
	if err != nil {
		return fmt.Errorf("diff: %w", err)
	}
	if limit < 0 {
		return fmt.Errorf("diff: --limit must be >= 0")
	}
	if runDir == "" {
		return fmt.Errorf("diff: --run-dir is required (an R1 proxy run dir — run `shikari proxy` first)")
	}
	if outDir == "" {
		outDir = runDir
	}

	s, err := loadScope(args)
	if err != nil {
		return err
	}
	client := core.NewClient(s)

	// Event log in the output dir (same pattern as proxy/id): the
	// diff_candidate + replay_done events land in events.jsonl,
	// and the TUI tails them for its diff status line.
	if evLog, evErr := events.Open(outDir); evErr != nil {
		fmt.Println("diff: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		events.SetCurrent(evLog)
		events.SetStep("diff")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}

	// --dry-run prints the plan first (normalisation list +
	// endpoint list), then writes a dry-run summary.
	if dryRun {
		recs, _, err := detect.LoadRecordedRequests(runDir)
		if err != nil {
			return err
		}
		points := 0
		seen := map[string]bool{}
		for _, rec := range recs {
			for name := range rec.Query {
				key := rec.Method + " " + rec.URL + " " + name
				if !seen[key] {
					seen[key] = true
					points++
				}
			}
		}
		endpoints := detect.DryRunEndpoints(recs)
		fmt.Print(detect.DryRunPlan(points, endpoints))
	}

	det := detect.NewDetector(detect.Options{
		RunDir: runDir, OutDir: outDir, Scope: s, Client: client,
		Approved: approved, DryRun: dryRun, Stored: stored,
		ParamMine: paramMine, CachePoison: cachePoison, OAST: oastArm,
		ThinkTime: time.Duration(thinkMs) * time.Millisecond,
		Limit:     limit, OASTWaitSeconds: oastWait,
	})
	sum, err := det.Run()
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Printf("diff: dry-run summary written to %s (no traffic sent)\n", filepath.Join(outDir, "summary.md"))
		return nil
	}
	fmt.Printf("diff: %d point(s) tested, %d differential test(s), %d confirmed candidate(s) (two signals), %d needs-review — see %s\n",
		sum.Points, sum.Tests, sum.Candidates, sum.NeedsReview, filepath.Join(outDir, "diff-candidates.md"))
	if sum.SecretHits > 0 {
		fmt.Fprintf(os.Stderr, "diff: WARNING: %d LooksLikeSecret hit(s) over the outputs — review before sharing\n", sum.SecretHits)
	}
	for _, note := range sum.Skipped {
		fmt.Println("diff note:", note)
	}
	return nil
}

// parseDiffFlags parses the `shikari diff` flags for tests (and
// documents the flag set in one place). It mirrors cmdDiff's
// parsing without running anything.
func parseDiffFlags(args []string) (runDir, outDir string, approved, dryRun, stored, paramMine, cachePoison, oastArm bool, thinkMs, limit int, err error) {
	runDir = flagVal(args, "--run-dir", "")
	outDir = flagVal(args, "--out", "")
	approved = bareApprove(args, "diff-write") // --approve or per-run --auto-approve
	dryRun = hasFlag(args, "--dry-run")
	stored = hasFlag(args, "--stored")
	paramMine = hasFlag(args, "--param-mine")
	cachePoison = hasFlag(args, "--cache-poison")
	oastArm = hasFlag(args, "--oast")
	thinkMs, err = flagIntErr(args, "--think-time-ms", 1500)
	if err != nil {
		return "", "", false, false, false, false, false, false, 0, 0, fmt.Errorf("diff: %w", err)
	}
	if thinkMs < 0 {
		return "", "", false, false, false, false, false, false, 0, 0, fmt.Errorf("diff: --think-time-ms must be >= 0")
	}
	limit, err = flagIntErr(args, "--limit", 0)
	if err != nil {
		return "", "", false, false, false, false, false, false, 0, 0, fmt.Errorf("diff: %w", err)
	}
	if limit < 0 {
		return "", "", false, false, false, false, false, false, 0, 0, fmt.Errorf("diff: --limit must be >= 0")
	}
	return runDir, outDir, approved, dryRun, stored, paramMine, cachePoison, oastArm, thinkMs, limit, nil
}
