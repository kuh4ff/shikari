package main

import (
	"fmt"
	"path/filepath"
	"time"

	"shikari/core"
	"shikari/core/api"
	"shikari/core/events"
)

// cmdAPI is `shikari api` (R8, DESIGN.md §8): the API-surface
// engine over an R1 proxy run dir. It tests the API as an API:
// GraphQL (introspection, per-field authz, alias batching,
// depth probes), mass assignment (server binding fields the
// client was never meant to set), API version diffing (v1 vs
// v2 of the same operation, via the R4 differ), and REST
// input-validation / trust confusion (header-based identity,
// verb tampering).
//
// Flags:
//
//	--graphql        enable the GraphQL arm
//	--mass-assign    enable the mass-assignment arm
//	--version-diff   enable the version-diff arm
//	--rest           enable the REST arm
//	--run-dir <dir>  R1 proxy run dir (requests.jsonl; REQUIRED)
//	--out <dir>      output dir (default: the run dir)
//	--scope <file>   scope file (default config/scope.yaml)
//	--approve        approve the gated arms for this run
//	--dry-run        print the plan; send nothing
//	--think-time-ms <n> fixed pause between sends (R2 owns this
//	                   flag name + default 1500; negative rejected,
//	                   0 permitted)
//	--limit <n>      max recorded requests probed (default 0 = all)
//	--session-a <file> explicit session file for account A
//	--session-b <file> explicit session file for account B
//
// No arm flag means all four arms. An explicitly requested arm
// is the selection; the engine still decides per probe.
//
// Gates (§8.5): introspection, spec fetches, version-diff GETs
// and GraphQL read-only replays need no --approve. The
// mass-assignment arm is entirely state-changing (PATCH/POST),
// so an EXPLICIT --mass-assign without --approve is refused
// here, before the scope is loaded or anything is sent:
// "api: --mass-assign needs --approve per run
// (state-changing PATCH/POST)". The other arms mix read-only
// and gated sub-probes (GraphQL batching + depth probes, REST
// verb tampering): those sub-probes are skipped inside the
// engine with a "needs --approve per run" note, mirroring the
// R4 pattern ("hidden-param arm refused: needs --approve per
// run") — the read-only part of the arm still runs. With no
// arm flags (all four) and no --approve, the same rule
// applies: the mass-assignment arm is recorded refused by
// the engine, the read-only arms run, and a plain
// `shikari api` stays a read-only run instead of failing at
// the gate. That is why the refusal keys on the explicit
// flag, not on the selected arm.
func cmdAPI(args []string) error {
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	f, err := parseAPIFlags(args)
	if err != nil {
		return err
	}
	if f.runDir == "" {
		return fmt.Errorf("api: --run-dir is required (an R1 proxy run dir — run `shikari proxy` first)")
	}
	if f.massAssignFlag && !f.approved {
		return fmt.Errorf("api: --mass-assign needs --approve per run (state-changing PATCH/POST)")
	}
	outDir := f.outDir
	if outDir == "" {
		outDir = f.runDir
	}

	s, err := loadScope(args)
	if err != nil {
		return err
	}
	client := core.NewClient(s)

	// Event log in the output dir (same pattern as diff):
	// the api_finding events land in events.jsonl, and the
	// TUI tails them for its api status line.
	if evLog, evErr := events.Open(outDir); evErr != nil {
		fmt.Println("api: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		events.SetCurrent(evLog)
		events.SetStep("api")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}

	// --dry-run prints the plan first, then runs the engine
	// with DryRun set: the engine sends nothing and writes
	// a dry-run summary.
	if f.dryRun {
		fmt.Printf("api: dry-run — arms: %s; run-dir %s; out %s; sends nothing\n",
			apiArmsList(f), f.runDir, outDir)
	}

	// NEXT141: mass-assign cell run-dir ke cells.jsonl sink me
	// (hunt wala hi sink, dusra ledger format nahi).
	var onCell func(core.CellRecord)
	if cellSink, cerr := core.OpenCellFileSink(f.runDir); cerr != nil {
		fmt.Println("api: cell ledger sink unavailable (cells not recorded):", core.Redact(cerr.Error()))
	} else {
		onCell = cellSink.Emit
		defer func() {
			cellSink.Close()
			if cellSink.Refused > 0 {
				fmt.Printf("api: cell ledger refused %d invalid cell(s) (runner bug, not filed)\n", cellSink.Refused)
			}
		}()
	}
	eng := api.New(api.Options{
		RunDir: f.runDir, OutDir: outDir, Scope: s, Client: client,
		Approved: f.approved, DryRun: f.dryRun,
		GraphQL: f.graphql, MassAssign: f.massAssign,
		VersionDiff: f.versionDiff, REST: f.rest,
		ThinkTime: time.Duration(f.thinkMs) * time.Millisecond,
		Limit:     f.limit, Emit: events.Emit,
		SessionA: f.sessionA, SessionB: f.sessionB, OnCell: onCell,
	})
	sum, err := eng.Run()
	if err != nil {
		return err
	}
	if f.dryRun {
		fmt.Printf("api: dry-run summary written to %s (no traffic sent)\n", filepath.Join(outDir, "summary.md"))
		return nil
	}
	fmt.Printf("api: %d endpoint(s), %d field(s), %d candidate(s), %d needs-review, %d enforced — see %s\n",
		sum.Endpoints, sum.Fields, sum.Candidates, sum.NeedsReview, sum.Enforced, filepath.Join(outDir, "api-candidates.md"))
	for kind, n := range sum.ByKind {
		fmt.Printf("api: %s: %d\n", kind, n)
	}
	return nil
}

// apiFlags is the parsed `shikari api` invocation.
// massAssignFlag records whether --mass-assign was passed
// explicitly: only an explicit --mass-assign without
// --approve is refused at the CLI (see cmdAPI). The no-flag
// default selects all four arms, mass-assign included, and
// must NOT refuse — the engine records the gated arm as
// refused without --approve instead.
type apiFlags struct {
	runDir         string
	outDir         string
	approved       bool
	dryRun         bool
	graphql        bool
	massAssign     bool
	massAssignFlag bool
	versionDiff    bool
	rest           bool
	thinkMs        int
	limit          int
	sessionA       string
	sessionB       string
}

// parseAPIFlags parses the `shikari api` flags. No arm flag
// means all four arms. --think-time-ms defaults to 1500
// (R2 owns the flag name + default); --limit defaults to 0
// (all recorded requests).
func parseAPIFlags(args []string) (apiFlags, error) {
	var f apiFlags
	f.runDir = flagVal(args, "--run-dir", "")
	f.outDir = flagVal(args, "--out", "")
	f.approved = bareApprove(args, "api-write") // --approve or per-run --auto-approve
	f.dryRun = hasFlag(args, "--dry-run")
	f.graphql = hasFlag(args, "--graphql")
	f.massAssign = hasFlag(args, "--mass-assign")
	f.massAssignFlag = f.massAssign
	f.versionDiff = hasFlag(args, "--version-diff")
	f.rest = hasFlag(args, "--rest")
	f.sessionA = flagVal(args, "--session-a", "")
	f.sessionB = flagVal(args, "--session-b", "")
	thinkMs, err := flagIntErr(args, "--think-time-ms", 1500)
	if err != nil {
		return f, fmt.Errorf("api: %w", err)
	}
	if thinkMs < 0 {
		return f, fmt.Errorf("api: --think-time-ms must be >= 0")
	}
	f.thinkMs = thinkMs
	limit, err := flagIntErr(args, "--limit", 0)
	if err != nil {
		return f, fmt.Errorf("api: %w", err)
	}
	if limit < 0 {
		return f, fmt.Errorf("api: --limit must be >= 0")
	}
	f.limit = limit
	// No arm flag = all four arms.
	if !f.graphql && !f.massAssign && !f.versionDiff && !f.rest {
		f.graphql, f.massAssign, f.versionDiff, f.rest = true, true, true, true
	}
	return f, nil
}

// apiArmsList names the selected arms in flag order, for the
// --dry-run plan line.
func apiArmsList(f apiFlags) string {
	arms := ""
	add := func(name string, on bool) {
		if !on {
			return
		}
		if arms != "" {
			arms += ", "
		}
		arms += name
	}
	add("graphql", f.graphql)
	add("mass-assign", f.massAssign)
	add("version-diff", f.versionDiff)
	add("rest", f.rest)
	return arms
}
