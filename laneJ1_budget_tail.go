package main

// Lane J1 (20 Dec 2026): budget-tail second pass for discover
// tools deferred by the phase budget.
//
// Root cause this fixes: discover's soft cap (12m) deferred 13
// tools in the 0.144 muse.ai run (elapsed 1799s), including
// the newly wired webanalyze/gobuster, and NOTHING ever executed
// them afterwards -- deferred-discover.json said "second pass
// after hunt" but no second pass existed, and the registry
// labelled webanalyze not-scheduled / gobuster signal-gated
// (the phase_change budget-skip item was dropped in the journal
// fold, fixed in run_journal.go).
//
// Design: hunt start is never delayed. After the hunt's own
// work is done (candidates written, before bundle generation),
// the deferred list is executed in a bounded budget-tail window
// (default 15m, SHIKARI_BUDGET_TAIL_MINUTES overrides, 0 =
// operator opt-out recorded per tool). Cheap fingerprint/TLS
// tools run first, deep/expensive ones (testssl, gobuster)
// last with a minimum-remaining gate. The window bounds tool
// STARTS; each runner's own timeout bounds that tool (testssl
// may overrun the window tail, its duration is recorded).
// EVERY deferred item ends
// with exactly one record in budget-tail.json: executed (its
// ToolStatus), or a named skip reason (window exhausted,
// superseded/covered by a primary that ran, payload gate, no
// tail runner registered). Journal + registry records come from
// the same discoverToolStatus funnel discover uses, plus a
// classified journal skip for tail-side decisions, so the
// registry row supersedes the budget-deferred skip with the
// tail outcome. Outputs land in discovery/<tool>.json exactly
// as in discover; inventory merges a tail runner makes are
// recorded in its summary and feed the NEXT hunt -- this hunt
// already ran, and the record says so, never same-hunt credit.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/modules/external"
)

// budgetTailRecord is one deferred item's tail outcome.
type budgetTailRecord struct {
	Tool       string `json:"tool"`
	Status     string `json:"status"` // ran|degraded-empty|failed|timeout|skipped
	Reason     string `json:"reason"`
	DurationMS int64  `json:"duration_ms"`
}

// budgetTailFile is budget-tail.json in the run dir (bundle:
// journal/budget-tail.json, asserted present).
type budgetTailFile struct {
	WindowSec    float64            `json:"window_s"`
	Deferred     []string           `json:"deferred"`
	Records      []budgetTailRecord `json:"records"`
	Executed     int                `json:"executed_distinct"`
	SkippedNamed int                `json:"skipped_named_distinct"`
	Note         string             `json:"note"`
}

// budgetTailWindow resolves the tail window. Default 15m;
// SHIKARI_BUDGET_TAIL_MINUTES=N sets it, 0 disables execution
// (every deferred item still gets a named opt-out record).
func budgetTailWindow() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_BUDGET_TAIL_MINUTES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return 15 * time.Minute
}

// budgetTailPriority: cheap, high-signal fingerprint/TLS first;
// wordlist/brute/deep-audit last. Unknown items keep deferred
// order after the known list.
var budgetTailPriority = []string{
	// Lane Q: endpoint-yield crawl/JS first (0.148 girawat root:
	// hakrawler/cariddi/waybackurls deferred, tail runner hi nahi
	// tha, endpoints 813->493). Cheap fingerprint baad me,
	// gospider/uro sabse aakhir (slow / hygiene-last).
	"hakrawler", "cariddi", "waybackurls", "subjs", "urlfinder",
	"page-fetch", "sourcemapper", "gau", "deep-js", "deep-pages", "getJS",
	"webanalyze", "whatweb", "asnmap", "uncover", "shodan",
	"s3scanner", "unfurl", "cloudlist", "mapcidr", "censys",
	"cloud-enum", "lbd", "urlcrazy",
	"exploitdb", "cdncheck", "cdnstrip", "cvemap", "wafme0w", "gowitness",
	"favirecon", "shortscan", "tlsx", "openssl", "sslscan",
	"sslyze", "cewl", "gobuster", "testssl", "gospider", "uro",
}

// budgetTailMinRemaining is the minimum window that must remain
// before a tool may start; below it the tool is named-skipped
// instead of starting a run the window cannot honour.
func budgetTailMinRemaining(tool string) time.Duration {
	switch tool {
	case "testssl":
		return 240 * time.Second
	case "gobuster", "cariddi", "gospider":
		return 120 * time.Second
	case "hakrawler", "page-fetch", "sourcemapper", "deep-js", "deep-pages", "getJS":
		return 60 * time.Second
	case "cewl", "sslyze", "sslscan", "s3scanner", "cloud-enum":
		return 60 * time.Second
	default:
		return 20 * time.Second
	}
}

func budgetTailOrder(deferred []string) []string {
	rank := map[string]int{}
	for i, t := range budgetTailPriority {
		rank[t] = i
	}
	var known, unknown []string
	seen := map[string]bool{}
	for _, t := range deferred {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		if _, ok := rank[t]; ok {
			known = append(known, t)
		} else {
			unknown = append(unknown, t)
		}
	}
	for i := 0; i < len(known); i++ {
		for j := i + 1; j < len(known); j++ {
			if rank[known[j]] < rank[known[i]] {
				known[i], known[j] = known[j], known[i]
			}
		}
	}
	return append(known, unknown...)
}

// readDeferredDiscover loads the deferred list discover wrote
// (run dir root, or discovery/ in older layouts).
func readDeferredDiscover(runDir string) []string {
	for _, cand := range []string{
		filepath.Join(runDir, "deferred-discover.json"),
		filepath.Join(runDir, "discovery", "deferred-discover.json"),
	} {
		data, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		var rec struct {
			Deferred []string `json:"deferred"`
		}
		if json.Unmarshal(data, &rec) == nil && len(rec.Deferred) > 0 {
			return rec.Deferred
		}
	}
	return nil
}

// budgetTailSummaryRan reads a discovery/<tool>.json summary's
// ran flag (ffuf/feroxbuster primary check for gobuster).
func budgetTailSummaryRan(runDir, tool string) bool {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", tool+".json"))
	if err != nil {
		return false
	}
	var rec struct {
		Ran bool `json:"ran"`
	}
	return json.Unmarshal(data, &rec) == nil && rec.Ran
}

// budgetTailS3Buckets mirrors discover's s3scanner feed
// (Lane L): cloud-enum names + s3enum.json candidate buckets
// already on disk. No candidates = empty; RunS3Scanner then
// named-skips with that reason, never a fake scan.
func budgetTailS3Buckets(disco string) []string {
	buckets := external.CloudEnumNames(disco)
	data, err := os.ReadFile(filepath.Join(disco, "s3enum.json"))
	if err == nil {
		var rec struct {
			Buckets []string `json:"buckets"`
		}
		if json.Unmarshal(data, &rec) == nil {
			buckets = append(buckets, rec.Buckets...)
		}
	}
	return buckets
}

// runBudgetTailDeferred executes the discover-deferred tools in
// the post-hunt budget-tail window. No deferred list = no-op
// (no file, no records invented). Returns the records written.
func runBudgetTailDeferred(runDir string, s *core.Scope, inv *discovery.Inventory, payloadMode bool, eng *strategy.Engine, runID string) []budgetTailRecord {
	deferred := readDeferredDiscover(runDir)
	if len(deferred) == 0 || s == nil || inv == nil {
		return nil
	}
	window := budgetTailWindow()
	ordered := budgetTailOrder(deferred)
	fmt.Printf("budget-tail: %d discover-deferred tool(s) second pass after hunt (window %s; hunt start was not delayed): %s\n",
		len(ordered), window, strings.Join(ordered, ", "))
	disco := filepath.Join(runDir, "discovery")
	bases := s.CrawlBases()
	primaryRan := budgetTailSummaryRan(runDir, "ffuf") || budgetTailSummaryRan(runDir, "feroxbuster")

	runner := func(tool string) (func(strat *strategy.Strategy) discovery.ToolStatus, bool) {
		switch tool {
		case "webanalyze":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunWebanalyzeLaneH2(s, bases, disco, strat)
			}, true
		case "gobuster":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunGobusterLaneH2(s, inv, bases, payloadMode, primaryRan, disco, strat)
			}, true
		case "cewl":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCewl(s, bases, disco, strat)
			}, true
		case "sslscan":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunSSLScan(*inv, s, bases, disco, strat)
			}, true
		case "testssl":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunTestSSL(*inv, s, bases, disco, strat)
			}, true
		case "sslyze":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunSSLyze(*inv, s, bases, disco, strat)
			}, true
		case "openssl":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunOpenSSLFallback(*inv, s, bases, disco, strat)
			}, true
		case "lbd":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunLBD(s, bases, disco, strat)
			}, true
		case "cdnstrip":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCDNStrip(*inv, s, bases, disco, 0, strat)
			}, true
		case "exploitdb":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunExploitDB(disco, strat)
			}, true
		case "urlcrazy":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunURLCrazy(s, bases, disco, strat)
			}, true
		case "unfurl":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunUnfurl(*inv, s, disco, strat)
			}, true
		case "whatweb":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunWhatWeb(s, external.WhatWebBases(*inv, s, bases), disco, strat)
			}, true
		case "tlsx":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunTLSX(*inv, s, bases, disco, strat)
			}, true
		case "cdncheck":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCDNCheck(*inv, s, bases, disco, strat)
			}, true
		case "wafme0w":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunWAFMe0w(s, bases, disco, strat)
			}, true
		case "favirecon":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunFaviRecon(s, bases, disco, strat)
			}, true
		case "shortscan":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunShortScan(*inv, s, bases, disco, strat)
			}, true
		// Lane L: key recon / cloud lane deferred in the 0.145
		// run had NO tail runner (8 of 18 deferred named-skipped
		// "no budget-tail runner registered"). Same runners and
		// inputs discover uses; key/cred/WSL gates inside each
		// runner still named-skip honestly when unmet.
		case "asnmap":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunASNMap(s, disco, strat)
			}, true
		case "uncover":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunUncover(s, disco, strat)
			}, true
		case "cloudlist":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCloudlist(s, disco, strat)
			}, true
		case "mapcidr":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunMapCIDR(s, disco, strat)
			}, true
		case "shodan":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunShodan(s, disco, strat)
			}, true
		case "censys":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCensys(s, disco, strat)
			}, true
		case "cloud-enum":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunCloudEnum(s, disco, strat)
			}, true
		case "s3scanner":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunS3Scanner(budgetTailS3Buckets(disco), disco, strat)
			}, true
		// Lane Q (22 Dec): crawl/JS essential tools ke tail runner.
		// 0.148 me discover deadline ne hakrawler/cariddi/
		// page-fetch/sourcemapper/uro/waybackurls defer kiye aur
		// tail ne "no runner registered" named-skip kar diya -
		// web executed 67->58, endpoints 813->493. Ab tail asal
		// execute karta hai (discover wale hi runner/inputs,
		// scope-guarded merge); outputs discovery/<tool>.json me,
		// inventory merge agle hunt ko feed karta hai, is hunt ko
		// same-hunt credit nahi (budget-tail.json note sach).
		case "hakrawler":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunHakrawler(s, core.NewBus(), inv, disco, bases, stratFragments(strat))
			}, true
		case "cariddi":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunCariddi(s, core.NewBus(), inv, disco, bases, stratFragments(strat))
			}, true
		case "gospider":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunGospider(s, core.NewBus(), inv, disco, bases, stratFragments(strat))
			}, true
		case "subjs":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunSubjs(s, core.NewBus(), inv, disco, bases, stratFragments(strat))
			}, true
		case "urlfinder":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunURLFinder(s, core.NewBus(), inv, disco, bases, stratFragments(strat))
			}, true
		case "waybackurls", "gau":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunArchiveTool(s, core.NewBus(), inv, disco, tool)
			}, true
		case "page-fetch":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunPageFetch(s, core.NewBus(), inv, disco, stratFragments(strat))
			}, true
		case "sourcemapper":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunSourceMapper(s, core.NewBus(), inv, disco, stratFragments(strat))
			}, true
		case "uro":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunUro(s, core.NewBus(), inv, disco, stratFragments(strat))
			}, true
		// Lane T (23 Dec): deep-js/deep-pages/getJS tail runner.
		// 0.151-0.153 har run me ye teeno discover-deferred hue
		// aur tail ne "no runner registered" named-skip kiya,
		// jabki discover wale runner maujood hain (RunDeepJS /
		// RunDeepPages / RunGetJS). Ab tail asal execute karta
		// hai; inventory merge agle hunt ko feed, same-hunt
		// credit nahi. getJS subjs-ran par apna superseded
		// named-skip khud deta hai (skip arg summary se).
		case "getJS":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return discovery.RunGetJS(s, core.NewBus(), inv, disco, bases, budgetTailSubjsSupplied(runDir), stratFragments(strat))
			}, true
		case "deep-js":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				before := len(inv.Endpoints)
				discovery.RunDeepJS(huntClient(s), s, core.NewBus(), inv)
				return discovery.ToolStatus{Tool: "deep-js", Found: true, Ran: true, Status: "ok",
					Note: fmt.Sprintf("deep-js budget-tail: %d endpoints before, %d after (+%d new; feeds next hunt, not this one)", before, len(inv.Endpoints), len(inv.Endpoints)-before)}
			}, true
		case "gowitness":
			// next5: evidence-only screenshots deferred past
			// the discover soft cap run here post-hunt.
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				return external.RunGowitness(s, *inv, runDir, strat)
			}, true
		case "deep-pages":
			return func(strat *strategy.Strategy) discovery.ToolStatus {
				before := len(inv.Endpoints)
				discovery.RunDeepPages(huntClient(s), s, core.NewBus(), inv)
				return discovery.ToolStatus{Tool: "deep-pages", Found: true, Ran: true, Status: "ok",
					Note: fmt.Sprintf("deep-pages budget-tail: %d endpoints before, %d after (+%d new; feeds next hunt, not this one)", before, len(inv.Endpoints), len(inv.Endpoints)-before)}
			}, true
		}
		return nil, false
	}

	start := time.Now()
	var records []budgetTailRecord
	executed, skippedNamed := 0, 0
	for _, tool := range ordered {
		remaining := window - time.Since(start)
		run, ok := runner(tool)
		switch {
		case window <= 0:
			reason := "budget-tail disabled by operator (SHIKARI_BUDGET_TAIL_MINUTES=0); deferred tool not executed in this run"
			core.RecordToolSkipClassified(tool, reason)
			records = append(records, budgetTailRecord{Tool: tool, Status: "skipped", Reason: reason})
			skippedNamed++
		case !ok:
			reason := "no budget-tail runner registered for " + tool + " (essential crawl/JS surface is not re-run post-hunt: it could not feed this hunt; re-run discover --deep-discover)"
			core.RecordToolSkipClassified(tool, reason)
			records = append(records, budgetTailRecord{Tool: tool, Status: "skipped", Reason: reason})
			skippedNamed++
		case remaining < budgetTailMinRemaining(tool):
			reason := fmt.Sprintf("budget-tail window exhausted: %s remaining of %s, %s needs at least %s to start; not executed (raise SHIKARI_BUDGET_TAIL_MINUTES or re-run discover --deep-discover)",
				remaining.Round(time.Second), window, tool, budgetTailMinRemaining(tool))
			core.RecordToolSkipClassified(tool, reason)
			records = append(records, budgetTailRecord{Tool: tool, Status: "skipped", Reason: reason})
			skippedNamed++
		default:
			fmt.Printf("budget-tail: %s starting (elapsed %s, window remaining %s)\n",
				tool, time.Since(start).Round(time.Second), remaining.Round(time.Second))
			t0 := time.Now()
			st := discoverToolStatus(runDir, eng, runID, s.Target, tool, 0, run)
			status := st.Status
			if st.Ran && (status == "" || status == "ok") {
				status = "ran"
			}
			if !st.Ran && status == "" {
				status = "skipped"
			}
			reason := st.Note
			if reason == "" {
				reason = st.Reason
			}
			if !st.Ran {
				// Runner-internal skip (superseded/covered/
				// payload gate/missing): journal it classified
				// so the registry reason is this, not the old
				// budget-deferred or generic label. Deduped in
				// core when the runner already journalled it.
				core.RecordToolSkipClassified(tool, reason)
				skippedNamed++
			} else {
				executed++
			}
			records = append(records, budgetTailRecord{
				Tool: tool, Status: status, Reason: reason,
				DurationMS: time.Since(t0).Milliseconds(),
			})
			fmt.Printf("budget-tail: %s %s (%s)\n", tool, status, time.Since(t0).Round(time.Second))
		}
	}
	out := budgetTailFile{
		WindowSec: window.Seconds(), Deferred: ordered, Records: records,
		Executed: executed, SkippedNamed: skippedNamed,
		Note: "post-hunt second pass for discover budget-deferred tools; executed outputs in discovery/<tool>.json feed the next hunt, not this one; every deferred item has exactly one record (executed or named skip)",
	}
	if data, err := json.MarshalIndent(out, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(runDir, "budget-tail.json"), append(data, '\n'), 0o644)
	}
	fmt.Printf("budget-tail done: %d executed, %d named-skip of %d deferred (distinct, deduped) -> budget-tail.json\n",
		executed, skippedNamed, len(ordered))
	return records
}

// budgetTailSubjsSupplied: getJS fallback skip is honest
// only when subjs actually supplied JS URLs; ran-with-0
// (degraded-empty) must not suppress the fallback.
func budgetTailSubjsSupplied(runDir string) bool {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "subjs.json"))
	if err != nil {
		return false
	}
	var rec struct {
		Ran         bool `json:"ran"`
		URLsCrawled int  `json:"urls_crawled"`
	}
	return json.Unmarshal(data, &rec) == nil && rec.Ran && rec.URLsCrawled > 0
}
