package main

// Coverage-ledger stage wiring (next-wave A, 18 Dec 2026).
//
// Every flow stage appends to the same hash-chained
// coverage.jsonl: discover records recon + crawl tool outcomes,
// hunt already recorded its modules (now stage-stamped),
// validate records per-module verdict accounting, report
// records its formats. Readers (TUI, report, session book) fold
// the same ledger via core.CoverageLedgerLines, so a stage that
// never ran is a named gap everywhere instead of a silent zero
// in one surface and an implied "tested" in another.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// discoverToolStage classifies a discover tool into recon or
// crawl. Unknown discover tools default to recon (they ran in
// the discovery plane); the family name keeps them visible.
func discoverToolStage(tool string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "katana", "gau", "waybackurls", "wayback", "dirsearch", "ffuf",
		"gobuster", "arjun", "x8", "kiterunner", "kr", "gospider",
		"hakrawler", "urlfinder", "subjs", "jsluice", "gf", "qsreplace",
		"cariddi", "getjs", "linkfinder", "secretfinder", "sourcemapper",
		"trufflehog", "gowitness", "page-fetch":
		return core.StageCrawl
	default:
		return core.StageRecon
	}
}

// discoverCoverageRecords builds recon/crawl ledger records from
// discover tool statuses plus the asset-store write outcome.
// Denominator per family is the number of tools planned in that
// stage this run -- missing tools stay in the denominator.
func discoverCoverageRecords(target string, tools []discovery.ToolStatus, assetStoreOK bool, endpoints int) []core.CoverageRecord {
	totals := map[string]int{}
	seen := map[string]bool{}
	for _, ts := range tools {
		stage := discoverToolStage(ts.Tool)
		key := stage + "/" + ts.Tool
		if !seen[key] {
			seen[key] = true
			totals[stage]++
		}
	}
	var recs []core.CoverageRecord
	recorded := map[string]bool{}
	for _, ts := range tools {
		stage := discoverToolStage(ts.Tool)
		key := stage + "/" + ts.Tool
		if recorded[key] {
			continue // one latest record per tool per discover
		}
		recorded[key] = true
		rec := core.CoverageRecord{
			Stage: stage, Host: target, Family: stage + "-tools",
			Hunter: ts.Tool, HuntersTotal: totals[stage],
			CandidateCount: ts.Funnel.Routed,
		}
		switch {
		case ts.Ran && ts.Funnel.DeadEnd():
			rec.Outcome, rec.Reason = "degraded", "dead-end-no-route"
		case ts.Ran:
			rec.Outcome = "ran"
		case !ts.Found:
			rec.Outcome, rec.Reason = "blocked", "tool-missing"
		default:
			rec.Outcome, rec.Reason = "skipped", coverageReasonFromNote(ts.Note)
		}
		recs = append(recs, rec)
	}
	// The asset store itself is recon-stage accounting: written
	// or a named failure, never assumed.
	assetRec := core.CoverageRecord{
		Stage: core.StageRecon, Host: target, Family: "asset-store",
		Hunter: "asset-store", HuntersTotal: 1, CandidateCount: endpoints,
	}
	if assetStoreOK {
		assetRec.Outcome = "ran"
	} else {
		assetRec.Outcome, assetRec.Reason = "blocked", "asset-store-write-failed"
	}
	recs = append(recs, assetRec)
	// Crawl surface accounting: endpoints found or the honest gap.
	crawlRec := core.CoverageRecord{
		Stage: core.StageCrawl, Host: target, Family: "endpoint-inventory",
		Hunter: "endpoint-inventory", HuntersTotal: 1, CandidateCount: endpoints,
	}
	if endpoints > 0 {
		crawlRec.Outcome = "ran"
	} else {
		crawlRec.Outcome, crawlRec.Reason = "blocked", "no-endpoints-found"
	}
	recs = append(recs, crawlRec)
	return recs
}

func coverageReasonFromNote(note string) string {
	n := strings.ToLower(note)
	switch {
	case strings.Contains(n, "key") || strings.Contains(n, "credential") || strings.Contains(n, "token"):
		return "key-missing"
	case strings.Contains(n, "timeout") || strings.Contains(n, "timed out"):
		return "timeout"
	case strings.Contains(n, "approve") || strings.Contains(n, "denied"):
		return "approve-denied"
	case strings.Contains(n, "session") || strings.Contains(n, "login"):
		return "session-missing"
	case strings.Contains(n, "scope"):
		return "scope"
	case strings.Contains(n, "missing") || strings.Contains(n, "not installed") || strings.Contains(n, "not found"):
		return "tool-missing"
	default:
		return "skipped"
	}
}

// validateCoverageRecords builds validate-stage records: one per
// distinct candidate module (denominator = distinct modules),
// degraded when the module still has needs-review rows, plus a
// validate-loop record that is blocked when the gate stopped the
// loop early (remaining candidates unvalidated, named).
func validateCoverageRecords(target string, cands, findings []core.Candidate, needsReviewIDs map[string]bool, gateStopped bool) []core.CoverageRecord {
	byModule := map[string]int{}
	confirmedByModule := map[string]int{}
	needsByModule := map[string]int{}
	for _, cd := range cands {
		byModule[cd.Module]++
		if needsReviewIDs[cd.ID] {
			needsByModule[cd.Module]++
		}
	}
	for _, fd := range findings {
		confirmedByModule[fd.Module]++
	}
	modules := make([]string, 0, len(byModule))
	for m := range byModule {
		modules = append(modules, m)
	}
	sort.Strings(modules)
	var recs []core.CoverageRecord
	for _, m := range modules {
		rec := core.CoverageRecord{
			Stage: core.StageValidate, Host: target, Family: "validate-modules",
			Hunter: m, HuntersTotal: len(modules),
			CandidateCount: byModule[m], ConfirmedCount: confirmedByModule[m],
		}
		if needsByModule[m] > 0 {
			rec.Outcome, rec.Reason = "degraded", "needs-review"
		} else {
			rec.Outcome = "ran"
		}
		recs = append(recs, rec)
	}
	loop := core.CoverageRecord{
		Stage: core.StageValidate, Host: target, Family: "validate-loop",
		Hunter: "validate-loop", HuntersTotal: 1,
		CandidateCount: len(cands), ConfirmedCount: len(findings),
	}
	if gateStopped {
		loop.Outcome, loop.Reason = "blocked", "approve-denied"
	} else {
		loop.Outcome = "ran"
	}
	recs = append(recs, loop)
	return recs
}

// reportCoverageRecords builds report-stage records, one per
// format actually written.
func reportCoverageRecords(target string, formats []string, confirmed int) []core.CoverageRecord {
	var recs []core.CoverageRecord
	for _, f := range formats {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		recs = append(recs, core.CoverageRecord{
			Stage: core.StageReport, Host: target, Family: "report-formats",
			Hunter: "report-" + f, Outcome: "ran",
			HuntersTotal: len(formats), ConfirmedCount: confirmed,
		})
	}
	return recs
}

// appendCoverageBestEffort appends stage records and prints the
// outcome; a ledger failure is loud but never fails the stage
// that produced real artifacts.
func appendCoverageBestEffort(stage, runDir string, recs []core.CoverageRecord) {
	n, err := core.AppendCoverageRecords(runDir, recs)
	if err != nil {
		fmt.Printf("coverage[%s]: ledger append incomplete (%d/%d): %s\n", stage, n, len(recs), core.Redact(err.Error()))
		return
	}
	fmt.Printf("coverage[%s]: %d record(s) appended to coverage.jsonl\n", stage, n)
}

// coverageReportLines is the shared report/book/TUI rendering:
// stage ledger lines + asset-store summary/gaps, all from the
// same two files. Missing files render as named gaps.
func coverageReportLines(runDir string) []string {
	var lines []string
	records, verify, corrupt, err := core.ReadCoverageLedger(runDir)
	if err != nil {
		lines = append(lines, "coverage ledger unreadable: "+core.Redact(err.Error())+" - stage coverage unknown, not zero")
	} else {
		lines = append(lines, core.CoverageLedgerLines(records)...)
		if corrupt > 0 {
			lines = append(lines, fmt.Sprintf("coverage ledger: %d corrupt record line(s) skipped - accounting incomplete", corrupt))
		}
		if !verify.OK {
			lines = append(lines, fmt.Sprintf("coverage ledger hash chain BROKEN at record %d (%s) - accounting tamper-evident, do not trust silently", verify.BrokenSeq, verify.Reason))
		}
	}
	if st, path, err := discovery.LoadAssetStore(runDir); err != nil {
		lines = append(lines, "asset store gap: "+core.Redact(err.Error()))
		_ = path
	} else {
		lines = append(lines, st.AssetSummaryLine())
		for _, g := range st.AssetGaps() {
			lines = append(lines, "asset gap: "+g)
		}
	}
	return lines
}
