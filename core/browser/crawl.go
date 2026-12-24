package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

// CrawlOptions configures one crawl run.
type CrawlOptions struct {
	// Bases are the crawl entry URLs (from --base, or the scope
	// target when --base is absent).
	Bases []string
	// Depth is the link-click depth (default 2, DESIGN Q-R6-3).
	// Depth 0 means the bases only — no link clicks at all.
	Depth int
	// Approved gates link clicking (§10.5): without --approve
	// the crawl never clicks a link — the bases are rendered
	// and their own XHR captured, nothing else. A click can be
	// state-changing; the gate is the same shape as the R1
	// approval gates.
	Approved bool
	// IdleTimeout bounds one page's wait for network idle.
	IdleTimeout time.Duration
	// QuietFor is how long the network must be quiet before a
	// page counts as idle.
	QuietFor time.Duration
	// MaxRequests caps recorded request rows (default 5000):
	// r7's requests.jsonl grew ~1 MB per 2 minutes with no
	// bound at all. When the cap is hit the drain stops
	// recording new rows (the run ends with what was captured)
	// and the crawl stops at the next page; CrawlResult.Capped
	// is set. Zero means the default.
	MaxRequests int
	// MaxPages caps rendered pages (default 100). The page
	// walk stops when the cap is hit; CrawlResult.Capped is
	// set. Zero means the default.
	MaxPages int
	// Auth is the validated own-account injection plan
	// (lane B). Nil = unauthenticated crawl (default). When
	// set, Crawl injects before the first navigation and
	// fails closed if the driver cannot inject.
	Auth *AuthPlan
}

// CrawlResult is the crawl outcome: counts only (the rows live
// in the run dir). StreamCut reports that the CDP event stream
// ended before the crawl finished — the run ends with what was
// captured, no rows invented. Capped reports that a page or
// request cap was hit — same posture: the run ends with what
// was captured.
type CrawlResult struct {
	Requests     int
	Routes       int
	XHREndpoints int
	Sinks        int
	JSCandidates int
	Skipped      int
	StreamCut    bool
	Capped       bool
	// Navigated is the number of pages that navigated AND
	// observed at least one network event (gap-fix F1/F2);
	// BasesAttempted is the number of distinct crawl bases.
	Navigated      int
	BasesAttempted int
	// AuthRole is the own-account role this crawl ran as
	// ("" = unauthenticated). Role name only, never values.
	AuthRole string
	// Endpoints are the distinct recorded endpoint keys
	// "METHOD host/path?param-names" (names only, no values),
	// sorted. Two roles' Endpoints diff = IDOR surface seed
	// (DiffAuthSurface).
	Endpoints []string
}

// Crawler is the R6 crawl driver (DESIGN.md §10.3, crawl.go): it
// drives a BrowserDriver over the bases, drains the network /
// response / sink event streams, and writes R1-format rows. It
// never talks CDP directly — the driver is the only CDP surface,
// so every test below runs against the MockDriver with no Chrome.
type Crawler struct {
	driver  BrowserDriver
	scope   *core.Scope
	writer  *RunWriter
	tracker *SinkTracker
	opts    CrawlOptions
	client  *http.Client

	mu        sync.Mutex
	byCDP     map[string]string // CDP request id -> recorded row ID
	pending   map[string]int    // CDP request id -> response status seen before its request event
	streamCut bool
	// navigatedOK counts pages that navigated AND observed at
	// least one network event (gap-fix F1/F2); basesAttempted
	// is the distinct-base count; lastNavErr is the last
	// navigation / zero-event failure, for the error text.
	navigatedOK    int
	basesAttempted int
	lastNavErr     error
	// capped is set when a page or request cap is hit (guarded
	// by mu: the drain goroutine sets it on the request cap,
	// the page walk reads it). setCapped reports whether this
	// call was the first to set it — the cap message is
	// printed once, at the transition.
	capped bool
	// endpoints is the distinct endpoint-key set (mu-guarded;
	// drain goroutine writes, result() reads).
	endpoints map[string]bool
}

// setCapped marks the crawl capped; it returns true only the
// first time (the cap message is printed once, at the
// transition).
func (c *Crawler) setCapped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.capped {
		return false
	}
	c.capped = true
	return true
}

func (c *Crawler) isCapped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.capped
}

// NewCrawler returns a Crawler. scope may be nil — a nil scope
// records nothing (fail-closed, the R1 DecideScope posture: a
// crawl with no scope is a crawl that observes nothing).
func NewCrawler(driver BrowserDriver, scope *core.Scope, writer *RunWriter, opts CrawlOptions) *Crawler {
	if opts.Depth < 0 {
		opts.Depth = 0
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 15 * time.Second
	}
	if opts.QuietFor <= 0 {
		opts.QuietFor = 500 * time.Millisecond
	}
	if opts.MaxRequests <= 0 {
		opts.MaxRequests = 5000
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = 100
	}
	return &Crawler{
		driver:    driver,
		scope:     scope,
		writer:    writer,
		tracker:   NewSinkTracker(),
		opts:      opts,
		client:    httpClientForBundles(),
		byCDP:     map[string]string{},
		pending:   map[string]int{},
		endpoints: map[string]bool{},
	}
}

// Crawl runs the crawl: start the driver, drain the three event
// streams in the background, walk the bases breadth-first to
// Depth, harvest JS bundles per page, and finish with the
// browser_captured counts. The drain goroutines stop when the
// driver closes its channels (stream cut) or the context ends;
// either way Crawl returns what was captured — it never invents
// rows to fill a gap.
func (c *Crawler) Crawl(ctx context.Context) (*CrawlResult, error) {
	if err := c.driver.Start(ctx); err != nil {
		return nil, err
	}
	defer c.driver.Close()
	// Authenticated crawl (lane B): inject the own-account
	// session before any navigation; fail closed rather than
	// crawl unauthenticated under an auth label.
	if c.opts.Auth != nil {
		if err := c.opts.Auth.inject(ctx, c.driver); err != nil {
			return c.result(), err
		}
		fmt.Printf("browse: %s\n", c.opts.Auth.Summary())
	}

	drainDone := make(chan struct{})
	drainReady := make(chan struct{})
	stopCh := make(chan struct{})
	go func() {
		close(drainReady)
		c.drain(ctx, stopCh)
		close(drainDone)
	}()
	// The drain must be running before the crawl navigates:
	// otherwise the instant mock flow can finish before the
	// drain ever runs, and events emitted before Crawl would
	// sit unprocessed while the stop signal fires.
	select {
	case <-drainReady:
	case <-ctx.Done():
		return c.result(), ctx.Err()
	}

	// Breadth-first over rendered routes: depth 0 is the bases,
	// deeper levels are same-origin links clicked from the
	// pages above them. Clicking needs --approve (§10.5); the
	// bases themselves are always rendered.
	visited := map[string]bool{}
	level := []string{}
	for _, b := range c.opts.Bases {
		if b == "" {
			continue
		}
		if !visited[b] {
			visited[b] = true
			level = append(level, b)
		}
	}
	// Gap-fix F1/F5: the base count the stopped line reports.
	c.basesAttempted = len(level)
	pages := 0
walk:
	for depth := 0; depth <= c.opts.Depth && len(level) > 0; depth++ {
		var next []string
		for _, pageURL := range level {
			select {
			case <-ctx.Done():
				_ = c.writer.Flush()
				return c.result(), ctx.Err()
			default:
			}
			// Fix-all 2026-12-03 gap 6: the page cap (and a
			// request cap hit by the drain) stops the walk
			// with what was captured, no rows invented.
			// pages > 0: a cap already hit before the FIRST
			// navigation (pre-emitted mock events, or a drain
			// that raced ahead) must not skip every base and
			// report 0 navigated - navigate at least one page,
			// then the cap stops the walk (wave-2 Worker O,
			// TestCrawlRequestCap flake 3/5).
			if c.isCapped() && pages > 0 {
				break walk
			}
			if pages >= c.opts.MaxPages {
				if c.setCapped() {
					fmt.Printf("browse: page cap reached (%d pages) — stopping the crawl with what was captured\n", c.opts.MaxPages)
				}
				break walk
			}
			if err := c.driver.Navigate(ctx, pageURL); err != nil {
				// Gap-fix F1: a failed navigation is LOUD now.
				// The R6 live hunt swallowed exactly this
				// error and exited 0 with zero bytes: the run
				// summary's skipped count covers a failure
				// only when an event was seen, and a
				// navigation that never issued produces no
				// event at all — so the failure is logged
				// here, counted as skipped, and remembered
				// for the end-of-crawl error below.
				fmt.Printf("browse: navigate failed %s: %s\n", pageURL, err)
				c.writer.CountSkipped()
				c.lastNavErr = err
				continue
			}
			// Fix-all 2026-12-03 gap 6: progress every 10
			// pages, so a long crawl is never silent.
			pages++
			if pages%10 == 0 {
				fmt.Printf("browse: %d pages rendered (%d requests recorded)\n", pages, c.writer.Count())
			}
			if err := c.driver.WaitIdle(ctx, c.opts.IdleTimeout, c.opts.QuietFor); err != nil {
				// Gap-fix F2: only the zero-events error fails
				// the page — a plain idle timeout means a
				// slow page, not a dead one (unchanged).
				if errors.Is(err, ErrZeroEvents) {
					fmt.Printf("browse: page produced zero network events %s: %s\n", pageURL, err)
					c.writer.CountSkipped()
					c.lastNavErr = err
					continue
				}
			}
			if c.driver.ObservedEvents() == 0 {
				// Gap-fix F2 (crawler side): the driver may
				// report idle with zero observed events even
				// when Navigate returned nil — a page that
				// never started counts as "idle" after 500 ms
				// of quiet. A navigation with no event at all
				// is a failed page, not a rendered one. (The
				// count is cumulative since Start: pre-emitted
				// mock events count, so the mock tests that
				// emit events up front still pass.)
				fmt.Printf("browse: page produced zero network events %s\n", pageURL)
				c.writer.CountSkipped()
				c.lastNavErr = ErrZeroEvents
				continue
			}
			c.navigatedOK++
			c.harvestBundles(ctx, pageURL)
			if depth == c.opts.Depth || !c.opts.Approved {
				continue
			}
			for _, href := range c.pageLinks(ctx, pageURL) {
				target := resolveLink(pageURL, href)
				if target == "" || visited[target] {
					continue
				}
				if !c.sameScopeHost(target) {
					continue
				}
				visited[target] = true
				next = append(next, target)
			}
		}
		// Click through to the next level (approved only —
		// the gate above already enforced it; this loop only
		// runs when Approved is true). Each click is a real
		// click on the page that linked it, so JS-routed
		// links fire their handlers.
		if len(next) > 0 && c.opts.Approved {
			c.clickThrough(ctx, level, next)
		}
		level = next
	}

	// Stop the drain (it exits without a stream cut — the
	// stop signal is the crawler's own end of run, not a cut
	// stream) and wait briefly for it to flush what arrived
	// before the stop — a bounded wait, not a hang. The
	// driver itself is closed by the defer above, AFTER the
	// drain has exited, so a driver close can never look
	// like a cut. Only a channel close the driver made on
	// its own, mid-crawl (browser died), sets the cut flag.
	close(stopCh)
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
	}
	if c.streamCut {
		c.writer.SetStreamCut()
	}
	if c.isCapped() {
		c.writer.SetCapped()
	}
	// Flush so the run dir is readable the moment Crawl
	// returns (the CLI's WriteSummary + Close flush again —
	// flushing twice is harmless).
	_ = c.writer.Flush()
	// Gap-fix F1: a crawl that navigated nothing is an error,
	// not a clean zero — the R6 run exited 0 here with every
	// counter at 0 and no signal at all. (Zero bases is not an
	// error: the CLI refuses that case before Crawl runs.)
	if c.basesAttempted > 0 && c.navigatedOK == 0 {
		if c.lastNavErr != nil {
			return c.result(), fmt.Errorf("browser: 0 of %d base(s) navigated — last error: %w", c.basesAttempted, c.lastNavErr)
		}
		return c.result(), fmt.Errorf("browser: 0 of %d base(s) navigated", c.basesAttempted)
	}
	return c.result(), nil
}

// clickThrough clicks, from each page in level, the links that
// lead to next-level URLs. A click that finds no anchor falls
// back to a navigation inside the driver (ClickLink's contract);
// a failed click is a missed route, not an error. After each
// click the browser is on the clicked page, so the next click
// from the same linking page re-navigates there first — a click
// issued on the wrong page would be a wrong route.
func (c *Crawler) clickThrough(ctx context.Context, level, next []string) {
	nextSet := map[string]bool{}
	for _, u := range next {
		nextSet[u] = true
	}
	for _, pageURL := range level {
		select {
		case <-ctx.Done():
			return
		default:
		}
		hrefs := []string{}
		if err := c.driver.Navigate(ctx, pageURL); err != nil {
			// Gap-fix F1: a click-through re-navigation that
			// never issues is a missed route, not a silent one.
			fmt.Printf("browse: click-through navigate failed %s: %s\n", pageURL, err)
			c.writer.CountSkipped()
			continue
		}
		_ = c.driver.WaitIdle(ctx, c.opts.IdleTimeout, c.opts.QuietFor)
		hrefs = c.pageLinks(ctx, pageURL)
		for _, href := range hrefs {
			target := resolveLink(pageURL, href)
			if !nextSet[target] {
				continue
			}
			// Re-navigate: the previous click (if any) left
			// this page.
			if err := c.driver.Navigate(ctx, pageURL); err != nil {
				// Gap-fix F1: same as above — a missed route,
				// logged and counted, never swallowed.
				fmt.Printf("browse: click-through navigate failed %s: %s\n", pageURL, err)
				c.writer.CountSkipped()
				continue
			}
			_ = c.driver.WaitIdle(ctx, c.opts.IdleTimeout, c.opts.QuietFor)
			_, _ = c.driver.ClickLink(ctx, href)
			_ = c.driver.WaitIdle(ctx, c.opts.IdleTimeout, c.opts.QuietFor)
			c.harvestBundles(ctx, target)
			delete(nextSet, target)
			if len(nextSet) == 0 {
				return
			}
		}
	}
}

// pageLinks returns the current page's anchor hrefs (same-origin
// filtering happens in the caller). A driver error means no
// links — an empty page is not a failed crawl.
func (c *Crawler) pageLinks(ctx context.Context, pageURL string) []string {
	links, err := c.driver.Links(ctx)
	if err != nil {
		return nil
	}
	return links
}

// harvestBundles fetches the current page's JS bundles (scope-
// guarded, in-scope hosts only) and extracts candidate endpoints
// from each. A bundle that fails to fetch is skipped, never
// retried, never fabricated.
func (c *Crawler) harvestBundles(ctx context.Context, pageURL string) {
	scripts, err := c.driver.ScriptURLs(ctx)
	if err != nil {
		return
	}
	for _, bundleURL := range scripts {
		if bundleURL == "" || !c.sameScopeHost(bundleURL) {
			continue
		}
		body, err := FetchBundle(c.client, bundleURL)
		if err != nil {
			continue
		}
		for _, ep := range ExtractJSEndpoints(body, bundleURL, pageURL) {
			c.writer.RecordJSEndpoint(ep)
		}
	}
}

// sameScopeHost reports whether rawURL's host is in scope (nil
// scope = no host is in scope — fail-closed).
func (c *Crawler) sameScopeHost(rawURL string) bool {
	if c.scope == nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return c.scope.HostAllowed(u.Hostname())
}

// drain reads the three event streams until all three channels
// close, the context ends, or the crawler stops it (stopCh).
// A channel close while the crawl is still running sets the
// stream-cut flag: the browser died / the driver closed on its
// own, and the crawl ends with what was captured. The stop
// signal is the crawler's own end of run — it is NOT a cut.
// On stop / ctx end the drain first takes a non-blocking pass
// over the buffers, so events that arrived before the stop are
// never lost to a select race. The drain never writes a row
// itself — every row goes through maybeRecord, which applies
// the scope guard and the Classify path (D-A).
func (c *Crawler) drain(ctx context.Context, stopCh <-chan struct{}) {
	netCh := c.driver.NetworkEvents()
	respCh := c.driver.ResponseEvents()
	sinkCh := c.driver.SinkEvents()
	netClosed, respClosed, sinkClosed := false, false, false
	for !(netClosed && respClosed && sinkClosed) {
		select {
		case <-ctx.Done():
			c.drainBuffered(netCh, respCh, sinkCh)
			return
		case <-stopCh:
			c.drainBuffered(netCh, respCh, sinkCh)
			return
		case ev, ok := <-netCh:
			if !ok {
				netClosed = true
				c.mu.Lock()
				c.streamCut = true
				c.mu.Unlock()
				continue
			}
			c.maybeRecord(ev)
		case ev, ok := <-respCh:
			if !ok {
				respClosed = true
				continue
			}
			c.maybePairResponse(ev)
		case ev, ok := <-sinkCh:
			if !ok {
				sinkClosed = true
				continue
			}
			c.recordSink(ev)
		}
	}
}

// drainBuffered takes one non-blocking pass over the three
// channels, processing whatever is already buffered. It is the
// stop/ctx-end path: without it, a select that picks the stop
// case while network events are still buffered would drop them.
// A channel observed closed here still counts as a cut stream:
// the close happened while the crawl was running (the crawler
// never closes the driver while the drain runs — the clean
// shutdown close happens after the drain exits). Channels are
// set to nil once observed closed, so a closed-but-empty
// channel can never spin the loop (a closed channel is always
// ready — selecting on it again would busy-loop forever).
func (c *Crawler) drainBuffered(netCh <-chan NetworkEvent, respCh <-chan ResponseEvent, sinkCh <-chan SinkEvent) {
	for netCh != nil || respCh != nil || sinkCh != nil {
		select {
		case ev, ok := <-netCh:
			if !ok {
				netCh = nil
				c.mu.Lock()
				c.streamCut = true
				c.mu.Unlock()
				continue
			}
			c.maybeRecord(ev)
		case ev, ok := <-respCh:
			if !ok {
				respCh = nil
				continue
			}
			c.maybePairResponse(ev)
		case ev, ok := <-sinkCh:
			if !ok {
				sinkCh = nil
				continue
			}
			c.recordSink(ev)
		default:
			return
		}
	}
}

// recordSink feeds one sink event through the tracker and writes
// the pair when it is new.
func (c *Crawler) recordSink(ev SinkEvent) {
	if c.tracker.Record(ev) {
		pairs := c.tracker.Pairs()
		c.writer.RecordSink(pairs[len(pairs)-1])
	}
}

// maybeRecord turns one network event into a RecordedRequest row
// — or drops it. The scope guard runs first (an out-of-scope
// XHR is NOT recorded, the same assertion as R1 §3.10, on
// browser traffic); then the row is built by synthesising an
// http.Request and calling intercept.Classify (D-A: reuses the
// R1 redaction / ParamClasses / AuthType / StateChanging
// derivation instead of a second implementation). A POST from a
// click can only exist when clicks ran, and clicks need
// --approve — but the guard here does not trust that: a POST
// event with no approval behind it is still recorded, because
// the event is evidence the browser made it; the approval gate
// controls what the driver DOES, not what the record shows.
func (c *Crawler) maybeRecord(ev NetworkEvent) {
	if ev.URL == "" || ev.Method == "" {
		c.writer.CountSkipped()
		return
	}
	u, err := url.Parse(ev.URL)
	if err != nil || u.Hostname() == "" {
		c.writer.CountSkipped()
		return
	}
	if c.scope == nil {
		c.writer.CountSkipped()
		return
	}
	// Fix-all 2026-12-03 gap 6: the request cap. The drain is
	// a single goroutine, so the Count check is exact — the
	// row count never exceeds MaxRequests. The event is
	// dropped (counted as skipped); the page walk sees the
	// capped flag on its next page and stops.
	if c.writer.Count() >= c.opts.MaxRequests {
		if c.setCapped() {
			fmt.Printf("browse: request cap reached (%d rows) — further requests are not recorded\n", c.opts.MaxRequests)
		}
		c.writer.CountSkipped()
		return
	}
	dec := intercept.DecideScope(c.scope, u.Hostname(), u.Path, ev.Method)
	if !dec.Record {
		c.writer.CountSkipped()
		return
	}
	req, err := http.NewRequest(ev.Method, ev.URL, strings.NewReader(string(ev.Body)))
	if err != nil {
		c.writer.CountSkipped()
		return
	}
	for k, v := range ev.Headers {
		req.Header.Set(k, v)
	}
	// Classify with a nil distinct hook: the browser run has no
	// cross-request value registry, so the enum class never
	// fires here (classifyParam needs a distinct count of 1..8)
	// — conservative, and recorded in REPORT.md D-A. ID-like /
	// free-text / file classes still apply.
	rec := intercept.Classify(req, ev.Body, nil)
	rowID := c.writer.RecordRequest(rec)
	c.recordEndpointKey(ev.Method, u)
	// Fix-all 2026-12-03 gap 6: progress every 1000 rows, so
	// a long crawl is never silent. (Count is exact here: the
	// drain is a single goroutine, so the multiple is hit
	// exactly once.)
	if n := c.writer.Count(); n%1000 == 0 && n > 0 {
		fmt.Printf("browse: %d requests recorded\n", n)
	}
	c.mu.Lock()
	if ev.CDPRequestID != "" {
		c.byCDP[ev.CDPRequestID] = rowID
		// The response may have arrived before the request
		// event (the drain selects across channels, so
		// cross-channel order is not preserved): pair it now
		// instead of dropping it.
		if status, ok := c.pending[ev.CDPRequestID]; ok {
			delete(c.pending, ev.CDPRequestID)
			c.mu.Unlock()
			c.writer.RecordResponse(rowID, status)
			c.mu.Lock()
		}
	}
	c.mu.Unlock()
	if ev.IsNavigation {
		c.writer.RecordRoute(rec.Host, rec.Path)
	}
	if ev.ResourceType == "xhr" || ev.ResourceType == "fetch" {
		c.writer.RecordXHR(rec.Method, rec.Host, rec.Path)
	}
	if ev.Status != 0 {
		c.writer.RecordResponse(rowID, ev.Status)
	}
}

// maybePairResponse writes the response summary for a request
// recorded earlier (paired by CDP request id). A response for an
// unknown or out-of-scope request is dropped — the writer only
// ever pairs rows it wrote. A response that arrives before its
// request event is parked in pending and paired when the request
// lands (the drain selects across channels, so cross-channel
// order is not guaranteed).
func (c *Crawler) maybePairResponse(ev ResponseEvent) {
	if ev.CDPRequestID == "" {
		return
	}
	c.mu.Lock()
	rowID := c.byCDP[ev.CDPRequestID]
	if rowID == "" {
		c.pending[ev.CDPRequestID] = ev.Status
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	c.writer.RecordResponse(rowID, ev.Status)
}

func (c *Crawler) result() *CrawlResult {
	sum := c.writer.Snapshot()
	c.mu.Lock()
	cut := c.streamCut
	capped := c.capped
	endpoints := make([]string, 0, len(c.endpoints))
	for k := range c.endpoints {
		endpoints = append(endpoints, k)
	}
	c.mu.Unlock()
	sort.Strings(endpoints)
	role := ""
	if c.opts.Auth != nil {
		role = c.opts.Auth.Role
	}
	return &CrawlResult{
		Requests:       sum.RequestsRecorded,
		Routes:         sum.DistinctRoutes,
		XHREndpoints:   sum.DistinctXHREndpoints,
		Sinks:          sum.DistinctSinks,
		JSCandidates:   sum.DistinctJSCandidates,
		Skipped:        sum.SkippedOutOfScope,
		StreamCut:      cut || sum.StreamCut,
		Capped:         capped,
		Navigated:      c.navigatedOK,
		BasesAttempted: c.basesAttempted,
		AuthRole:       role,
		Endpoints:      endpoints,
	}
}

// recordEndpointKey adds one distinct endpoint key (method +
// host + path + sorted param NAMES; values never recorded).
func (c *Crawler) recordEndpointKey(method string, u *url.URL) {
	names := make([]string, 0)
	for name := range u.Query() {
		names = append(names, name)
	}
	sort.Strings(names)
	key := strings.ToUpper(method) + " " + strings.ToLower(u.Hostname()) + u.Path
	if len(names) > 0 {
		key += "?" + strings.Join(names, ",")
	}
	c.mu.Lock()
	if c.endpoints == nil {
		c.endpoints = map[string]bool{}
	}
	c.endpoints[key] = true
	c.mu.Unlock()
}
