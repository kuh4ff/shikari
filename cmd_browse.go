package main

import (
	"context"
	"fmt"
	"net/url"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"shikari/core"
	"shikari/core/browser"
	"shikari/core/events"
	"shikari/core/gate"
)

// cmdBrowse is `shikari browse` (R6, DESIGN.md §10): the
// headless-browser crawl. It renders the target in a real
// headless Chrome, captures the network calls the page actually
// makes, tracks DOM XSS sinks, and extracts endpoints from JS
// bundles — all as R1-format rows in the run dir, so R2–R5 + R8
// consume them with no code change.
//
// Flags:
//
//	--base <url>[,<url>...]  crawl entry URLs (default: the
//	        scope's crawl bases — https://<target>)
//	--depth 2                link-click depth, same-host only
//	        (capped at 5; a deeper crawl is a runaway crawl)
//	--max-requests 5000      cap on recorded request rows
//	        (capped at 100000; 0 = default 5000)
//	--max-pages 100          cap on rendered pages
//	        (capped at 1000; 0 = default 100)
//	--out runs/<run-id>      run dir
//	--scope config/scope.yaml
//	--chrome <path>          Chrome binary (default: resolved
//	        from PATH / install locations)
//	--profile <path>         the operator's OWN Chrome profile
//	        — only with his explicit say per run (a personal
//	        profile carries real sessions); default is a fresh
//	        temp profile, unauthenticated
//	--auth-role test-a       authenticated crawl as the
//	        operator's OWN captured test-a/test-b session
//	        (cookies + Bearer injected into a fresh profile,
//	        role-tagged; needs --own-account; mutually
//	        exclusive with --profile)
//	--own-account            attest --auth-role is his own
//	        test account (required with --auth-role)
//	--schema                 after the crawl, run schema-first
//	        discovery (OpenAPI ops + routed params; GraphQL
//	        introspection only with --approve-graphql),
//	        authenticated as --auth-role when set; writes
//	        <out>/schema-hunt.json
//	--approve                approve link clicking (without it
//	        the crawl renders the bases only — a click can be
//	        state-changing, §10.5)
//
// Auth handover (D-C): the browser session IS the auth. Recorded
// requests carry the session from the browser (cookies/headers
// as captured, redacted per §2.4 for storage — live values never
// reach requests.jsonl). No credential pasting, no invented
// logins. A fresh profile crawls unauthenticated by default;
// --profile is the operator's own session with his explicit say
// per run. Form submission is NOT implemented in v1: even with
// --approve the driver clicks links only and never submits a
// form (REPORT.md §4).
//
// Chrome is user-installed and never downloaded: when no Chrome
// binary is found the command fails with an error naming the
// missing binary, never a silent fallback to static crawling.
func cmdBrowse(args []string) error {
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	approved := bareApprove(args, "browse-click") // --approve or per-run --auto-approve
	profileDir := flagVal(args, "--profile", "")
	chromeFlag := flagVal(args, "--chrome", "")
	out := flagVal(args, "--out", "")

	depth, err := browseDepth(flagVal(args, "--depth", "2"))
	if err != nil {
		return err
	}

	// Fix-all 2026-12-03 gap 6: the crawl is capped (r7's
	// requests.jsonl grew ~1 MB per 2 minutes, unbounded).
	maxRequests, err := browseMaxRequests(flagVal(args, "--max-requests", "5000"))
	if err != nil {
		return err
	}
	maxPages, err := browseMaxPages(flagVal(args, "--max-pages", "100"))
	if err != nil {
		return err
	}

	s, err := loadScope(args)
	if err != nil {
		return err
	}

	bases, err := browseBases(flagVal(args, "--base", ""), s)
	if err != nil {
		return err
	}
	authPlan, err := browseAuthPlan(args, s, bases, profileDir)
	if err != nil {
		return err
	}

	chromePath, err := browser.ResolveChromePath(chromeFlag)
	if err != nil {
		return err
	}

	runID := gate.NewRunID()
	if out == "" {
		out = filepath.Join("runs", runID)
	}
	sessionID := "browser-" + runID

	// The event log lives in the run dir (same pattern as
	// discover/hunt/proxy): the browser_captured event lands
	// in events.jsonl, and the TUI tails it for its browser
	// status line.
	evLog, evErr := events.Open(out)
	if evErr != nil {
		fmt.Println("browse: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		events.SetCurrent(evLog)
		events.SetStep("browse")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}

	freshProfile := profileDir == ""
	w, err := browser.NewRunWriter(out, runID, sessionID, bases, depth, freshProfile)
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()

	fmt.Printf("browse: Chrome %s\n", chromePath)
	fmt.Printf("browse: scope target %s (in-scope: %s)\n", s.Target, strings.Join(s.ScopeTargets(), ", "))
	fmt.Printf("browse: bases %s; depth %d; %s\n", strings.Join(bases, ", "), depth, browseProfileLine(profileDir, freshProfile))
	if authPlan != nil {
		fmt.Printf("browse: %s\n", authPlan.Summary())
	}
	fmt.Printf("browse: caps: %d pages, %d requests\n", maxPages, maxRequests)
	if approved {
		fmt.Println("browse: --approve given — same-origin link clicking enabled (depth-bounded, same-host only)")
	} else {
		fmt.Println("browse: no --approve — rendering the bases only, no link clicks")
	}
	fmt.Println("browse: form submission is OFF in v1 (links only, never forms)")
	fmt.Printf("browse: recording to %s (Ctrl-C to stop with what was captured)\n", out)

	drv := browser.NewChromedpDriver(chromePath, profileDir)
	// Gap-fix F3: the driver needs the run dir before Start so
	// chrome-stderr.log + a preserved profile land there.
	drv.SetRunDir(out)
	crawler := browser.NewCrawler(drv, s, w, browser.CrawlOptions{
		Bases:       bases,
		Depth:       depth,
		Approved:    approved,
		MaxRequests: maxRequests,
		MaxPages:    maxPages,
		Auth:        authPlan,
	})

	// Ctrl-C stops the crawl with what was captured: the
	// context cancel ends the drain, Crawl returns its partial
	// result, and the summary below is still written.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res, err := crawler.Crawl(ctx)
	if err != nil {
		// Gap-fix F5: still write the summary so the evidence
		// exists, then return the error — a crawl that
		// navigated nothing must not exit 0 with empty files.
		_ = w.WriteSummary()
		return fmt.Errorf("browse: %w", err)
	}
	if err := w.WriteSummary(); err != nil {
		return fmt.Errorf("browse: summary: %w", err)
	}
	if err := browseSchemaPass(args, s, authPlan, out); err != nil {
		return fmt.Errorf("browse: schema: %w", err)
	}
	events.Emit(events.BrowserCaptured(res.Requests, res.Routes, res.Sinks, res.JSCandidates))
	if res.AuthRole != "" {
		fmt.Printf("browse: authenticated surface as %s: %d distinct endpoint(s) (diff test-a vs test-b runs for the IDOR seed)\n", res.AuthRole, len(res.Endpoints))
	}
	fmt.Printf("browse: stopped — %d request(s) recorded (%d browser, 0 proxy), %d distinct routes, %d distinct XHR endpoints, %d distinct sinks, %d distinct JS candidates, %d skipped, navigated %d/%d bases (see %s)\n",
		res.Requests, res.Requests, res.Routes, res.XHREndpoints, res.Sinks, res.JSCandidates, res.Skipped, res.Navigated, res.BasesAttempted, filepath.Join(out, "summary.md"))
	if res.StreamCut {
		fmt.Println("browse: WARNING — the CDP event stream ended early (browser died); the run ends with what was captured, no rows invented")
	}
	if res.Capped {
		fmt.Println("browse: WARNING — crawl capped (page or request cap hit); the run ends with what was captured, no rows invented")
	}
	// Gap-fix F5 (backstop): a run that navigated "successfully"
	// yet recorded nothing — e.g. a listener failure — must fail
	// loudly instead of printing "stopped" and exiting 0.
	if res.Requests == 0 && res.Routes == 0 && res.JSCandidates == 0 {
		return fmt.Errorf("browse: 0 requests recorded from %d base(s) — see %s; the browser may not have rendered (check %s)", len(bases), filepath.Join(out, "summary.md"), filepath.Join(out, "chrome-stderr.log"))
	}
	return nil
}

// browseProfileLine renders the profile line for the startup
// banner. A personal profile carries real sessions — the line
// says so, every run, so the operator's explicit say is visible.
func browseProfileLine(profileDir string, fresh bool) string {
	if fresh {
		return "fresh headless profile (unauthenticated crawl)"
	}
	return fmt.Sprintf("WARNING: using the operator's own Chrome profile %s (real sessions — explicit say per run)", profileDir)
}

// browseDepth parses --depth: an integer >= 0, capped at 5. A
// deeper crawl is a runaway crawl; the cap is a safety bound,
// recorded in REPORT.md §4.
func browseDepth(raw string) (int, error) {
	d, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("browse: --depth must be an integer, got %q", raw)
	}
	if d < 0 {
		return 0, fmt.Errorf("browse: --depth must be >= 0, got %d", d)
	}
	if d > 5 {
		fmt.Println("browse: --depth capped at 5 (deeper crawls run away — re-run with a narrower base instead)")
		return 5, nil
	}
	return d, nil
}

// browseMaxRequests parses --max-requests: an integer >= 0
// (0 = default 5000), capped at 100000. Same shape as
// browseDepth's cap (fix-all 2026-12-03 gap 6).
func browseMaxRequests(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("browse: --max-requests must be an integer, got %q", raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("browse: --max-requests must be >= 0, got %d", n)
	}
	if n == 0 {
		return 5000, nil
	}
	if n > 100000 {
		fmt.Println("browse: --max-requests capped at 100000")
		return 100000, nil
	}
	return n, nil
}

// browseMaxPages parses --max-pages: an integer >= 0
// (0 = default 100), capped at 1000. Same shape as
// browseDepth's cap (fix-all 2026-12-03 gap 6).
func browseMaxPages(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("browse: --max-pages must be an integer, got %q", raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("browse: --max-pages must be >= 0, got %d", n)
	}
	if n == 0 {
		return 100, nil
	}
	if n > 1000 {
		fmt.Println("browse: --max-pages capped at 1000")
		return 1000, nil
	}
	return n, nil
}

// browseBases resolves the crawl bases: --base (comma-separated)
// wins, else the scope's crawl bases (default https://<target>).
// Every base must be an http(s) URL on an in-scope host — an
// out-of-scope base is refused upfront (fail-closed: rendering
// a page the run may not record is a wasted run, not a quiet
// one). The scope check uses HostAllowed, the same predicate
// the hunters use.
func browseBases(raw string, s *core.Scope) ([]string, error) {
	var bases []string
	if strings.TrimSpace(raw) != "" {
		for _, b := range strings.Split(raw, ",") {
			b = strings.TrimSpace(b)
			if b != "" {
				bases = append(bases, b)
			}
		}
	} else {
		bases = s.CrawlBases()
	}
	if len(bases) == 0 {
		return nil, fmt.Errorf("browse: no crawl bases (pass --base <url> or set a scope target)")
	}
	for _, b := range bases {
		u, err := url.Parse(b)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, fmt.Errorf("browse: base %q is not an http(s) URL", b)
		}
		if s == nil || !s.HostAllowed(u.Hostname()) {
			return nil, fmt.Errorf("browse: base %q is out of scope — refusing to render it", b)
		}
	}
	return bases, nil
}
