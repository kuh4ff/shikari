package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/debugger"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// ChromedpDriver is the BrowserDriver backed by chromedp v0.24
// (DESIGN.md §10.3.1, D-B: latest, smallest footprint, maintained
// in 2026). It drives the system Chrome over CDP; it never
// downloads a browser. All event handling happens in Listen's
// callback, which must return fast (chromedp rule): the callback
// only translates the CDP event and pushes it onto a buffered
// channel — no commands, no blocking work.
//
// Versions (verified 2026-12-02, gap-fix): the laptop runs
// Chrome 158.0.8127.89 and new110 embeds chromedp v0.24.1 /
// cdproto v0.160.12 (`go version -m` on the dist binary) —
// the v140 skew this comment used to record has flipped
// direction and is closed. The Page/Network/Runtime/Debugger
// domains R6 uses are stable across versions; the live-Chrome
// run remains the laptop-gate proof (DESIGN Appendix B).
type ChromedpDriver struct {
	chromePath string
	// profileDir is the --user-data-dir. Empty means "fresh
	// temp profile" (created in Start, removed in Close).
	// Non-empty means the operator's own profile (--profile):
	// never removed, never created by us.
	profileDir  string
	ownProfile  bool
	freshDir    string
	allocCtx    context.Context
	allocCancel context.CancelFunc
	ctx         context.Context
	cancel      context.CancelFunc
	netCh       chan NetworkEvent
	respCh      chan ResponseEvent
	sinkCh      chan SinkEvent
	mu          sync.Mutex
	inFlight    map[string]struct{}
	closed      bool
	started     bool
	chansClosed bool
	// observed counts pushNetwork calls since Start (F2).
	observed int
	// stderrBuf collects Chrome's stderr via CombinedOutput
	// (F3), bounded to the last 64 KiB.
	stderrBuf *boundedBuffer
	// runDir (SetRunDir) is where chrome-stderr.log lands and
	// where the fresh profile is preserved on a failed /
	// zero-event run (F3). Empty keeps the old behaviour.
	runDir string
	// chromeVer is the resolved Chrome version, logged at
	// Start (F4).
	chromeVer string
}

// boundedBuffer keeps the last max bytes written (gap-fix F3:
// Chrome stderr is bounded to the last 64 KiB so a chatty
// browser cannot grow memory without bound).
type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// NewChromedpDriver returns a ChromedpDriver for chromePath with
// the given profile dir. profileDir "" means a fresh temp profile
// per run (the default); a non-empty profileDir is the operator's
// own Chrome profile and must only be passed with his explicit
// say per run (DESIGN.md §10.5 — the CLI prints a warning).
func NewChromedpDriver(chromePath, profileDir string) *ChromedpDriver {
	return &ChromedpDriver{
		chromePath: chromePath,
		profileDir: profileDir,
		ownProfile: profileDir != "",
		netCh:      make(chan NetworkEvent, 1024),
		respCh:     make(chan ResponseEvent, 1024),
		sinkCh:     make(chan SinkEvent, 256),
		inFlight:   map[string]struct{}{},
	}
}

// SetRunDir tells the driver where to write chrome-stderr.log
// and, on a failed/zero-event run, where to preserve the fresh
// profile (gap-fix F3). Empty (the default) keeps the old
// behaviour: stderr is dropped and the fresh profile is removed
// on Close. Call before Start (cmdBrowse does).
func (d *ChromedpDriver) SetRunDir(dir string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.runDir = dir
}

// ObservedEvents reports how many network events the driver has
// observed since Start (gap-fix F2).
func (d *ChromedpDriver) ObservedEvents() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.observed
}

// Start launches headless Chrome with a fresh profile (or the
// operator's profile dir), enables the Network/Page/Runtime/
// Debugger domains, installs the sink-instrumentation script on
// every new document, and arms the event listener. The listener
// is armed before any navigation, so no event is lost.
func (d *ChromedpDriver) Start(ctx context.Context) error {
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return fmt.Errorf("browser: chromedp driver already started")
	}
	d.mu.Unlock()

	profileDir := d.profileDir
	if !d.ownProfile {
		dir, err := DefaultProfileDir()
		if err != nil {
			return fmt.Errorf("browser: fresh profile dir: %w", err)
		}
		d.mu.Lock()
		d.freshDir = dir
		d.mu.Unlock()
		profileDir = dir
	}

	// Gap-fix F3: capture Chrome's stderr (bounded, last 64 KiB)
	// — it carries the exact abort reason when a navigation or
	// the renderer dies silently.
	d.mu.Lock()
	d.stderrBuf = &boundedBuffer{max: 64 * 1024}
	d.mu.Unlock()
	allocOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(d.chromePath),
		chromedp.Headless,
		chromedp.UserDataDir(profileDir),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.CombinedOutput(d.stderrBuf),
	)
	// Gap-fix F4: resolve + log the Chrome version once (a bare
	// `chrome --version` probe; a failure leaves "unknown" and
	// never fails Start — the version is a diagnostic, not a gate).
	vctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(vctx, d.chromePath, "--version").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" {
			d.mu.Lock()
			d.chromeVer = v
			d.mu.Unlock()
		}
	}
	if d.chromeVer != "" {
		fmt.Printf("browser: Chrome version %s\n", d.chromeVer)
	} else {
		fmt.Printf("browser: Chrome version unknown (could not run %s --version)\n", d.chromePath)
	}
	d.allocCtx, d.allocCancel = chromedp.NewExecAllocator(ctx, allocOpts...)
	d.ctx, d.cancel = chromedp.NewContext(d.allocCtx)
	// Browser-death watchdog: chromedp cancels the allocator
	// context when the browser loses its connection (process
	// exit / crash, allocate.go: browser.LostConnection) —
	// unless the close was graceful. Closing the event
	// channels then is what the crawl driver reads as a cut
	// stream (the run ends with what was captured). A graceful
	// shutdown at the end of a crawl cancels the contexts too,
	// but by then the drain has already exited on the crawler's
	// stop signal, so the close is a no-op for it.
	go func() {
		<-d.allocCtx.Done()
		d.closeChans()
	}()

	// Arm the listener FIRST: Listen starts the browser and
	// opens the target when there is none yet, and events that
	// arrive before the first Run would otherwise be lost.
	if err := chromedp.Listen(d.ctx, d.onEvent); err != nil {
		d.Close()
		return fmt.Errorf("browser: chrome launch/CDP failed: %w - next step: %s", err, ClassifyChromeLaunchError(err.Error()))
	}
	// Enable the domains R6 uses + install the sink script.
	// chromedp already enables Runtime/Network/Page at target
	// init; the explicit enables below make the requirement
	// visible and version-robust, and Debugger is enabled so
	// the sink domain pair (Runtime + Debugger, DESIGN §10.3)
	// is live for future breakpoint-based pairing.
	err := chromedp.Do(d.ctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, page.Enable, page.EnableParams{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, runtime.Enable, cdp.Empty{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, debugger.Enable, debugger.EnableParams{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
			Source: sinkInstrumentationJS,
		}); err != nil {
			return err
		}
		return nil
	}))
	if err != nil {
		d.Close()
		return fmt.Errorf("browser: enable CDP domains: %w", err)
	}
	// Gap-fix F4: log the CDP target identity the listener is
	// attached to — a listener/target mismatch (domains enabled
	// on a dead tab while navigation happens elsewhere) shows
	// up here as a target that never navigates. Best-effort.
	if targets, err := chromedp.Targets(d.ctx); err == nil {
		for _, tg := range targets {
			if tg.Type == "page" {
				fmt.Printf("browser: CDP target %s url=%s\n", tg.TargetID, tg.URL)
				break
			}
		}
	}
	d.mu.Lock()
	d.started = true
	d.mu.Unlock()
	return nil
}

// onEvent translates one CDP event into a driver event. It runs
// on chromedp's read loop: it must return fast, run no command,
// and never panic — so it only copies fields and pushes onto
// buffered channels (a full channel drops the event and counts
// it as lost, it never blocks the page).
func (d *ChromedpDriver) onEvent(ev any) {
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		if e.Request == nil {
			return
		}
		var body []byte
		for _, ent := range e.Request.PostDataEntries {
			body = append(body, ent.Bytes...)
		}
		d.mu.Lock()
		d.inFlight[string(e.RequestID)] = struct{}{}
		d.mu.Unlock()
		d.pushNetwork(NetworkEvent{
			CDPRequestID: string(e.RequestID),
			Method:       e.Request.Method,
			URL:          e.Request.URL,
			Headers:      headerMap(e.Request.Headers),
			Body:         body,
			ResourceType: string(e.Type),
			IsNavigation: e.Type == network.ResourceTypeDocument,
		})
	case *network.EventResponseReceived:
		if e.Response == nil {
			return
		}
		d.pushResponse(ResponseEvent{
			CDPRequestID: string(e.RequestID),
			Status:       int(e.Response.Status),
			URL:          e.Response.URL,
		})
	case *network.EventLoadingFinished:
		d.mu.Lock()
		delete(d.inFlight, string(e.RequestID))
		d.mu.Unlock()
	case *network.EventLoadingFailed:
		d.mu.Lock()
		delete(d.inFlight, string(e.RequestID))
		d.mu.Unlock()
	case *runtime.EventConsoleAPICalled:
		d.onConsole(e)
	}
}

// onConsole parses the sink-instrumentation reports: the injected
// script logs "[SHIKARI-SINK] {json}" to the console whenever a
// tainted source value reaches a sink (sinks.go). Anything else
// the page logs is ignored — the console is the page's, not ours.
func (d *ChromedpDriver) onConsole(e *runtime.EventConsoleAPICalled) {
	for _, arg := range e.Args {
		s, ok := remoteString(arg)
		if !ok {
			continue
		}
		if ev, ok := ParseSinkConsole(s); ok {
			d.pushSink(ev)
		}
	}
}

// remoteString extracts a string from a console argument: a JSON
// string value first, else the object's string description.
// It reports false when the argument carries no usable string.
func remoteString(obj *runtime.RemoteObject) (string, bool) {
	if obj == nil {
		return "", false
	}
	if len(obj.Value) > 0 {
		var s string
		if err := json.Unmarshal([]byte(obj.Value), &s); err == nil {
			return s, true
		}
	}
	if obj.Description != "" {
		return obj.Description, true
	}
	return "", false
}

func (d *ChromedpDriver) pushNetwork(ev NetworkEvent) {
	d.mu.Lock()
	closed := d.closed
	d.observed++
	d.mu.Unlock()
	if closed {
		return
	}
	select {
	case d.netCh <- ev:
	default:
		// Buffer full: drop, never block the page's read loop.
	}
}

func (d *ChromedpDriver) pushResponse(ev ResponseEvent) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return
	}
	select {
	case d.respCh <- ev:
	default:
	}
}

func (d *ChromedpDriver) pushSink(ev SinkEvent) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return
	}
	select {
	case d.sinkCh <- ev:
	default:
	}
}

// inFlightCount is the number of requests the browser has started
// and not finished (used by WaitIdle).
func (d *ChromedpDriver) inFlightCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.inFlight)
}

// runCtx returns the context CDP actions must run on: a child of the
// driver's chromedp context (d.ctx), cancelled when the caller's ctx
// ends, so Ctrl-C or a timeout still aborts a hung navigation.
//
// Fixround 4 (2026-12-02): Navigate, Links, ClickLink and ScriptURLs
// ran chromedp.Do/Run on the CALLER's ctx - the plain
// signal.NotifyContext from cmd_browse, which carries no chromedp
// target. chromedp v0.24.1 initContextBrowser then returns
// ErrInvalidContext ("invalid context") on EVERY live navigation,
// while the MockDriver (which ignores ctx) kept all unit tests
// green. CDP actions must run on d.ctx; the child keeps caller
// cancellation. Start already uses d.ctx (Listen, domain enables);
// WaitIdle takes no CDP action (it only watches ctx.Done), so it
// keeps the caller's ctx as-is.
func (d *ChromedpDriver) runCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	d.mu.Lock()
	base := d.ctx
	d.mu.Unlock()
	if base == nil {
		return ctx, func() {}
	}
	cctx, cancel := context.WithCancel(base)
	if ctx == nil {
		return cctx, cancel
	}
	stop := context.AfterFunc(ctx, cancel)
	return cctx, func() {
		stop()
		cancel()
	}
}

func (d *ChromedpDriver) Navigate(ctx context.Context, url string) error {
	if err := d.requireStarted(); err != nil {
		return err
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	if err := chromedp.Do(rctx, chromedp.Navigate(url)); err != nil {
		return err
	}
	// Gap-fix F4: log where the tab actually landed — a
	// listener/target mismatch shows up here as location.href
	// staying about:blank (or the previous page) after a
	// "successful" Navigate. Best-effort: a read failure never
	// fails the navigation itself.
	if href, err := chromedp.Run(rctx, chromedp.Evaluate[string](`document.location.href`)); err == nil {
		fmt.Printf("browser: navigated %s -> %s\n", url, href)
	}
	return nil
}

// WaitIdle blocks until no request is in flight for at least
// quietFor, or until timeout. It polls the in-flight set the
// Listen callback maintains — no extra CDP traffic.
func (d *ChromedpDriver) WaitIdle(ctx context.Context, timeout, quietFor time.Duration) error {
	if err := d.requireStarted(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	quietSince := time.Now()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if d.inFlightCount() == 0 {
				if time.Since(quietSince) >= quietFor {
					// Gap-fix F2: a page that never started is
					// quiet from the first tick — zero observed
					// events means the wait certified nothing.
					if d.ObservedEvents() == 0 {
						return ErrZeroEvents
					}
					return nil
				}
			} else {
				quietSince = time.Now()
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("browser: network did not go idle within %s (%d request(s) still in flight)", timeout, d.inFlightCount())
			}
		}
	}
}

func (d *ChromedpDriver) Links(ctx context.Context) ([]string, error) {
	if err := d.requireStarted(); err != nil {
		return nil, err
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	links, err := chromedp.Run(rctx, chromedp.Evaluate[[]string](
		`Array.from(document.querySelectorAll('a[href]')).map(function(a){return a.getAttribute('href');})`,
	))
	if err != nil {
		return nil, fmt.Errorf("browser: read links: %w", err)
	}
	if links == nil {
		return []string{}, nil
	}
	return links, nil
}

// ClickLink clicks the anchor whose href attribute equals href.
// A real click (not a navigation) so JS-routed links fire their
// handlers. When no such anchor exists it falls back to a plain
// navigation to the resolved URL — a link the page renders but
// the query missed is still a route worth recording.
func (d *ChromedpDriver) ClickLink(ctx context.Context, href string) (bool, error) {
	if err := d.requireStarted(); err != nil {
		return false, err
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	expr := ` (function(h){var as=document.querySelectorAll('a[href]');for(var i=0;i<as.length;i++){if(as[i].getAttribute('href')===h){as[i].click();return true;}}return false;})` +
		`(` + strconvQuote(href) + `)`
	clicked, err := chromedp.Run(rctx, chromedp.Evaluate[bool](expr))
	if err != nil {
		return false, fmt.Errorf("browser: click link: %w", err)
	}
	if clicked {
		return true, nil
	}
	// No anchor matched (e.g. the DOM changed since Links ran):
	// fall back to navigating to the href resolved against the
	// current page URL.
	cur, err := chromedp.Run(rctx, chromedp.Evaluate[string](`document.location.href`))
	if err != nil {
		return false, fmt.Errorf("browser: click link fallback: %w", err)
	}
	target := resolveLink(cur, href)
	if target == "" {
		return false, nil
	}
	if err := d.Navigate(ctx, target); err != nil {
		return false, err
	}
	return true, nil
}

func (d *ChromedpDriver) ScriptURLs(ctx context.Context) ([]string, error) {
	if err := d.requireStarted(); err != nil {
		return nil, err
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	srcs, err := chromedp.Run(rctx, chromedp.Evaluate[[]string](
		`Array.from(document.scripts).map(function(s){return s.src;}).filter(function(u){return !!u;})`,
	))
	if err != nil {
		return nil, fmt.Errorf("browser: read script urls: %w", err)
	}
	if srcs == nil {
		return []string{}, nil
	}
	return srcs, nil
}

func (d *ChromedpDriver) NetworkEvents() <-chan NetworkEvent   { return d.netCh }
func (d *ChromedpDriver) ResponseEvents() <-chan ResponseEvent { return d.respCh }
func (d *ChromedpDriver) SinkEvents() <-chan SinkEvent         { return d.sinkCh }

func (d *ChromedpDriver) requireStarted() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started {
		return fmt.Errorf("browser: driver not started — call Start first")
	}
	if d.closed {
		return fmt.Errorf("browser: driver closed")
	}
	return nil
}

// closeChans closes the three event channels exactly once.
// It is called by Close and by the browser-death watchdog;
// either may fire first, and a second call is a no-op.
func (d *ChromedpDriver) closeChans() {
	d.mu.Lock()
	if d.chansClosed {
		d.mu.Unlock()
		return
	}
	d.chansClosed = true
	d.mu.Unlock()
	close(d.netCh)
	close(d.respCh)
	close(d.sinkCh)
}

// Close stops the browser, closes the event channels, and
// removes the fresh profile dir (an operator's own profile dir
// is never removed). Idempotent.
// Gap-fix F3: on a failed/zero-event run the fresh profile is
// PRESERVED under <runDir>/chrome-profile/ instead of deleted,
// and Chrome's stderr is drained to <runDir>/chrome-stderr.log
// (bounded, last 64 KiB) with its tail printed — the two pieces
// of evidence that would identify the trigger used to be
// discarded here. On a run that observed traffic the old
// behaviour stands (fresh profile removed).
func (d *ChromedpDriver) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	freshDir := d.freshDir
	runDir := d.runDir
	observed := d.observed
	failed := !d.started
	stderrTail := ""
	if d.stderrBuf != nil {
		stderrTail = d.stderrBuf.String()
	}
	d.mu.Unlock()

	if d.cancel != nil {
		d.cancel()
	}
	if d.allocCancel != nil {
		d.allocCancel()
	}
	d.closeChans()
	// Chrome's stderr is worth saving whenever there is any
	// (a successful run's log is small and benign); the tail
	// is printed only on a failed/zero-event run, below.
	if runDir != "" && stderrTail != "" {
		_ = os.WriteFile(filepath.Join(runDir, "chrome-stderr.log"), []byte(stderrTail), 0o644)
	}
	if freshDir != "" {
		if runDir != "" && (failed || observed == 0) {
			dest := filepath.Join(runDir, "chrome-profile")
			if err := os.Rename(freshDir, dest); err != nil {
				// The browser may still hold files while it
				// exits: the dir stays where it is, and the
				// path is printed — evidence is never deleted
				// to cover a failed move.
				fmt.Printf("browser: could not preserve fresh profile %s (still on disk): %s\n", freshDir, err)
			} else {
				fmt.Printf("browser: fresh profile preserved at %s (failed/zero-event run)\n", dest)
			}
		} else {
			_ = os.RemoveAll(freshDir)
		}
	}
	if (failed || observed == 0) && stderrTail != "" {
		tail := stderrTail
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		fmt.Printf("browser: Chrome stderr tail (failed/zero-event run):\n%s\n", tail)
	}
	return nil
}

// strconvQuote renders s as a double-quoted Go/JS string literal
// (used to inline the href into the click expression). The href
// comes from the page's own DOM, not the operator, and quoting
// keeps a quote inside it from breaking out of the JS string.
func strconvQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// SetAuthCookies implements AuthInjector (lane B): injects the
// own-account cookies via CDP Network.setCookies before the
// first navigation. Chrome enforces domain/path scoping from
// here — a cookie for example.com never rides to another host.
// Values are never logged.
func (d *ChromedpDriver) SetAuthCookies(ctx context.Context, cookies []AuthCookie) error {
	if err := d.requireStarted(); err != nil {
		return err
	}
	params := make([]*network.CookieParam, 0, len(cookies))
	for _, c := range cookies {
		p := &network.CookieParam{
			Name: c.Name, Value: c.Value, URL: c.URL,
			Domain: c.Domain, Path: c.Path,
			Secure: c.Secure, HTTPOnly: c.HTTPOnly,
		}
		switch strings.ToLower(c.SameSite) {
		case "strict":
			p.SameSite = network.CookieSameSiteStrict
		case "lax":
			p.SameSite = network.CookieSameSiteLax
		case "none":
			p.SameSite = network.CookieSameSiteNone
		}
		params = append(params, p)
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	return chromedp.Do(rctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, network.SetCookies, network.SetCookiesParams{Cookies: params})
		return err
	}))
}

// SetExtraHeaders implements AuthInjector (lane B): Bearer/CSRF
// headers via CDP Network.setExtraHTTPHeaders. The AuthPlan
// leak guard already refused multi-host plans; these headers
// ride every request in this crawl, which is exactly the
// own-account API behaviour being reproduced. Values never
// logged.
func (d *ChromedpDriver) SetExtraHeaders(ctx context.Context, headers map[string]string) error {
	if err := d.requireStarted(); err != nil {
		return err
	}
	h := network.Headers{}
	for k, v := range headers {
		h[k] = v
	}
	rctx, cancel := d.runCtx(ctx)
	defer cancel()
	return chromedp.Do(rctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: h})
		return err
	}))
}
