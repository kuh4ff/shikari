// Package browser is SHIKARI R6 (DESIGN.md §10): headless-browser
// crawling + DOM sink tracking + JS-bundle endpoint extraction.
//
// The CDP layer sits behind the BrowserDriver interface (DESIGN.md
// §10.3.1) so unit tests mock it and the library choice is
// replaceable. The chromedp-backed implementation lives in this
// file; the crawl driver (crawl.go), sink tracker (sinks.go) and
// JS-bundle extractor (jsendpoints.go) only ever talk to the
// interface. Chrome itself is user-installed and never downloaded
// by R6: when no Chrome binary is found, ResolveChromePath fails
// with an error naming the missing binary and the run stops —
// never a silent fallback to static crawling (§10.3.1).
package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// NetworkEvent is one request the browser made, as observed on the
// CDP Network domain. It is the raw material the crawl driver
// turns into a RecordedRequest (crawl.go); it carries no verdict
// and no redaction — redaction happens in intercept.Classify when
// the row is built, never here.
type NetworkEvent struct {
	// CDPRequestID is the opaque CDP request id, used only to
	// pair a later response status with this request. It is
	// never written to requests.jsonl.
	CDPRequestID string
	Method       string
	URL          string
	Headers      map[string]string
	Body         []byte
	// ResourceType is the CDP resource type ("xhr", "fetch",
	// "document", "script", ...). Empty when the driver does
	// not know it.
	ResourceType string
	// IsNavigation is true for the main-frame document request
	// (a rendered route), false for sub-resources.
	IsNavigation bool
	// Status is the HTTP response status once observed (0 when
	// no response has arrived yet). Filled in by the driver on
	// the paired response event, never guessed.
	Status int
}

// ResponseEvent pairs a response status with a request the driver
// already emitted. The crawl driver uses it to write a response
// summary for the recorded row (R1 shape, responses.jsonl).
type ResponseEvent struct {
	CDPRequestID string
	Status       int
	URL          string
}

// SinkEvent is one source→sink flow the page instrumentation
// reported (sinks.go): a tainted source value reached a DOM sink.
// Value is a short preview of the sunk string, already truncated
// by the reporter; the tracker redacts it before storage.
type SinkEvent struct {
	Source  string // e.g. "location.hash", "postMessage", "localStorage"
	Sink    string // e.g. "innerHTML", "document.write", "eval"
	PageURL string
	Value   string
}

// BrowserDriver is the CDP layer behind an interface (DESIGN.md
// §10.3.1). The crawl driver drives a page through it; the
// MockDriver in this package implements it for tests with no
// Chrome at all. A driver streams its network + sink events on
// channels for the whole crawl: the crawl driver drains them
// until the driver is closed, and a cut stream ends the crawl
// with what was captured — never with invented rows.
type BrowserDriver interface {
	// Start launches the browser (fresh profile unless a profile
	// dir was given at construction) and arms the event stream.
	// It must be called before any other method.
	Start(ctx context.Context) error
	// Navigate loads url in the current tab and returns once the
	// navigation was issued (not once the page is idle — use
	// WaitIdle for that).
	Navigate(ctx context.Context, url string) error
	// WaitIdle blocks until no request is in flight for at least
	// quietFor, or until timeout. A driver that cannot observe
	// in-flight requests returns nil immediately.
	WaitIdle(ctx context.Context, timeout, quietFor time.Duration) error
	// ObservedEvents reports how many network events the driver
	// has observed since Start (gap-fix F2: a crawl that
	// navigates "successfully" yet observes zero events is a
	// failed page, not an idle one).
	ObservedEvents() int
	// Links returns the hrefs of the anchors on the current page
	// (as written in the DOM, unresolved).
	Links(ctx context.Context) ([]string, error)
	// ClickLink clicks the anchor whose href attribute is href
	// (a real click, so JS-routed links fire their handlers). It
	// reports false when no such anchor exists on the page.
	ClickLink(ctx context.Context, href string) (bool, error)
	// ScriptURLs returns the src URLs of the scripts on the
	// current page (empty srcs dropped).
	ScriptURLs(ctx context.Context) ([]string, error)
	// NetworkEvents streams every request the browser makes,
	// from Start until Close. The channel closes when the
	// driver is closed or the browser dies.
	NetworkEvents() <-chan NetworkEvent
	// ResponseEvents streams response statuses, paired by
	// CDPRequestID with the NetworkEvents stream.
	ResponseEvents() <-chan ResponseEvent
	// SinkEvents streams source→sink flows the page
	// instrumentation reports, from Start until Close.
	SinkEvents() <-chan SinkEvent
	// Close stops the browser and closes the event channels.
	// It is idempotent.
	Close() error
}

// ErrZeroEvents is returned by WaitIdle when the wait ends
// having observed zero network events since Start (gap-fix
// F2): the page never started, so the quiet wait certified
// nothing. The crawler treats it as a failed page, not an
// idle one; a plain idle timeout is still ignored.
var ErrZeroEvents = errors.New("browser: network idle with 0 requests observed (page may never have loaded)")

// ErrNoChrome is returned when no Chrome binary can be found.
// The error text names the binary that is missing (DESIGN.md
// §10.3.1: a clear error, never a silent fallback).
var ErrNoChrome = errors.New("browser: no Chrome binary found")

// chromeBinaryNames are the executable names looked up on PATH
// (all platforms) before the platform candidate paths below.
var chromeBinaryNames = []string{
	"google-chrome",
	"google-chrome-stable",
	"chrome",
	"chromium",
	"chromium-browser",
}

// chromeRunnable reports whether path actually runs as a
// browser binary: `--version` must exit 0 within a few seconds.
// Existence is not enough — Ubuntu's /usr/bin/chromium-browser
// is a shell stub that exits 1 with "requires the chromium snap
// to be installed" when the snap is absent. ResolveChromePath
// used to return that stub as a found Chrome, so browse/setup
// claimed Chrome present and every live navigation died at
// Start (suite 25 Dec 2026: TestNavigateUsesBrowserContext /
// TestNavigateRespectsCallerCancel failed instead of skipping
// on a Chrome-less machine, breaking the skip-never-fail rule).
// Output text is not required (wrapper scripts may print
// nothing); a non-zero exit or a hang means not runnable.
func chromeRunnable(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, "--version").Run() == nil
}

// ResolveChromePath finds the Chrome binary to drive. An explicit
// path (the --chrome flag, or CHROME_PATH) wins and must exist as
// an executable file that actually runs (chromeRunnable).
// Otherwise the lookup is, in order: PATH (the names above),
// then the platform's install locations, resolved from
// environment variables — never a hardcoded
// "C:\Program Files\..." path (blueprints §7 Windows trap: the
// path has spaces and lives wherever the user installed Chrome).
// Candidates that exist but do not run (snap stubs) are skipped,
// never returned as a found Chrome. The returned path is
// absolute. When nothing runnable is found the error wraps
// ErrNoChrome and lists what was looked for.
func ResolveChromePath(explicit string) (string, error) {
	if explicit != "" {
		if fi, err := os.Stat(explicit); err != nil || fi.IsDir() {
			return "", fmt.Errorf("%w: explicit --chrome path %q does not exist or is not a file", ErrNoChrome, explicit)
		}
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", fmt.Errorf("%w: explicit --chrome path %q: %w", ErrNoChrome, explicit, err)
		}
		if !chromeRunnable(abs) {
			return "", fmt.Errorf("%w: explicit --chrome path %q exists but does not run (--version failed; a snap stub is not Chrome)", ErrNoChrome, explicit)
		}
		return abs, nil
	}
	if env := strings.TrimSpace(os.Getenv("CHROME_PATH")); env != "" {
		return ResolveChromePath(env)
	}
	for _, name := range chromeBinaryNames {
		if p, err := exec.LookPath(name); err == nil {
			abs, err := filepath.Abs(p)
			if err != nil {
				abs = p
			}
			if chromeRunnable(abs) {
				return abs, nil
			}
		}
	}
	for _, cand := range chromeCandidatePaths() {
		if cand == "" {
			continue
		}
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && chromeRunnable(cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%w: looked for %s on PATH and in the platform install locations (%s) - without Chrome, auth capture (browser login), browse/JS recon and therefore IDOR cannot run; %s",
		ErrNoChrome, strings.Join(chromeBinaryNames, ", "), runtime.GOOS, ChromeInstallGuidance(runtime.GOOS))
}

// chromeCandidatePaths returns the platform install locations for
// Chrome, built from environment variables (Windows) or fixed
// well-known paths (macOS). Linux has no install-location list:
// PATH is the lookup there. Every entry may contain spaces; call
// sites must pass the path as one argv element, never split it.
func chromeCandidatePaths() []string {
	switch runtime.GOOS {
	case "windows":
		// %ProgramFiles%, %ProgramFiles(x86)% and %LocalAppData%
		// are the three roots Chrome installs under. Each is
		// read from the environment, never hardcoded to a
		// drive letter.
		roots := []string{
			os.Getenv("ProgramFiles"),
			os.Getenv("ProgramFiles(x86)"),
			os.Getenv("LocalAppData"),
		}
		out := []string{}
		for _, r := range roots {
			if r == "" {
				continue
			}
			out = append(out, filepath.Join(r, "Google", "Chrome", "Application", "chrome.exe"))
		}
		return append(out, chromeUserCacheCandidates()...)
	case "darwin":
		return append([]string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}, chromeUserCacheCandidates()...)
	default:
		// Linux install locations PATH may miss (NEXT20): the
		// official .deb lands in /opt/google/chrome, snap in
		// /snap/bin. chromeRunnable still rejects stubs.
		out := []string{
			"/opt/google/chrome/chrome",
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/usr/bin/chromium",
			"/usr/lib/chromium/chromium",
			"/usr/lib/chromium-browser/chromium-browser",
			"/opt/chromium/chrome",
			"/snap/bin/chromium",
		}
		return append(out, chromeUserCacheCandidates()...)
	}
}

// chromeUserCacheCandidates finds per-user browser caches a
// user may already have (NEXT32 Lane C: Playwright Chromium
// sat in the VM cache while doctor WARNed no Chrome and
// CHROME_PATH had to be given by hand): Playwright
// (~/.cache/ms-playwright, $PLAYWRIGHT_BROWSERS_PATH) and
// Puppeteer (~/.cache/puppeteer) downloads, newest first.
// Existence is not enough - ResolveChromePath still runs
// chromeRunnable on each. Truly absent stays an honest WARN.
func chromeUserCacheCandidates() []string {
	var roots []string
	if v := strings.TrimSpace(os.Getenv("PLAYWRIGHT_BROWSERS_PATH")); v != "" {
		roots = append(roots, v)
	}
	cacheHome := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME"))
	if cacheHome == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cacheHome = filepath.Join(home, ".cache")
		}
	}
	if cacheHome != "" {
		roots = append(roots, filepath.Join(cacheHome, "ms-playwright"), filepath.Join(cacheHome, "puppeteer"))
	}
	patterns := []string{
		"chromium-*/chrome-linux/chrome",
		"chromium-*/chrome-linux64/chrome",
		"chromium_headless_shell-*/chrome-linux/headless_shell",
		"chromium_headless_shell-*/chrome-linux64/headless_shell",
		"chrome/*/chrome-linux64/chrome",
		"chrome-headless-shell/*/chrome-headless-shell-linux64/chrome-headless-shell",
		"chromium-*/chrome-win/chrome.exe",
		"chromium-*/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
	}
	var out []string
	seen := map[string]bool{}
	for _, root := range roots {
		for _, pat := range patterns {
			matches, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat)))
			sort.Sort(sort.Reverse(sort.StringSlice(matches)))
			for _, m := range matches {
				if !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		}
	}
	return out
}

// DefaultProfileDir returns the fresh-profile directory for a
// headless run: a new temp dir under os.TempDir() (on the laptop
// that is %TEMP%, e.g. D:\tools\temp — never a hardcoded /tmp/).
// The caller owns the dir and removes it on close.
func DefaultProfileDir() (string, error) {
	return os.MkdirTemp("", "shikari-browse-*")
}

// headerMap converts CDP Headers (map[string]any — values are
// strings or string slices) to a flat map[string]string for the
// NetworkEvent. Non-string values are stringified; a value that
// cannot be stringified is dropped, never faked.
func headerMap(h map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		switch t := v.(type) {
		case string:
			out[k] = t
		case []any:
			parts := []string{}
			for _, p := range t {
				if s, ok := p.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				out[k] = strings.Join(parts, ", ")
			}
		case []string:
			out[k] = strings.Join(t, ", ")
		}
	}
	return out
}

// isSameHost reports whether rawURL parses and its host equals
// host (case-insensitive, port-insensitive via Hostname()).
func isSameHost(rawURL, host string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), host)
}

// resolveLink resolves href (as written in the DOM) against the
// page URL. An unparseable href resolves to "".
func resolveLink(pageURL, href string) string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

// httpClientForBundles is the client jsendpoints.go uses to fetch
// JS bundles: short timeout, no redirect following into another
// host is enforced by the caller (scope guard), redirects are
// not followed at all — a bundle URL that redirects is skipped,
// not chased.
func httpClientForBundles() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// ---- MockDriver (tests) ----

// MockDriver is a scripted BrowserDriver for tests: no Chrome, no
// network. The test feeds network/response/sink events through
// EmitNetwork / EmitResponse / EmitSink, sets the link/script
// answers, then closes the driver — closing the channels, which
// is what the crawl driver treats as "stream cut". Clicks and
// navigations are recorded for assertions (e.g. the approval-gate
// control: zero clicks without --approve).
type MockDriver struct {
	mu        sync.Mutex
	netCh     chan NetworkEvent
	respCh    chan ResponseEvent
	sinkCh    chan SinkEvent
	links     []string
	scripts   []string
	clicked   []string
	navigated []string
	closed    bool
	// observed counts EmitNetwork calls (gap-fix F2).
	observed int
	// IdleWait is the error WaitIdle returns (nil = idle at once).
	IdleWait error
	// StartErr is the error Start returns (nil = started).
	StartErr error
	// NavigateErr is the error Navigate returns (nil = navigated).
	// Gap-fix F6: the Navigate-error regression test sets it.
	NavigateErr error
	// ClickErr is the error ClickLink returns after recording
	// the click (nil = clicked).
	ClickErr error
}

// NewMockDriver returns a MockDriver with buffered event
// channels (buffer 64: a test can emit a burst before the crawl
// driver starts draining without deadlocking).
func NewMockDriver() *MockDriver {
	return &MockDriver{
		netCh:  make(chan NetworkEvent, 64),
		respCh: make(chan ResponseEvent, 64),
		sinkCh: make(chan SinkEvent, 64),
	}
}

// SetLinks sets the answer Links returns.
func (m *MockDriver) SetLinks(links []string) { m.mu.Lock(); defer m.mu.Unlock(); m.links = links }

// SetScripts sets the answer ScriptURLs returns.
func (m *MockDriver) SetScripts(scripts []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scripts = scripts
}

// EmitNetwork queues one network event. It is a no-op after Close.
func (m *MockDriver) EmitNetwork(ev NetworkEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.observed++
	m.netCh <- ev
}

// ObservedEvents reports how many network events the test emitted
// (gap-fix F2).
func (m *MockDriver) ObservedEvents() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.observed
}

// EmitResponse queues one response event. It is a no-op after Close.
func (m *MockDriver) EmitResponse(ev ResponseEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.respCh <- ev
}

// EmitSink queues one sink event. It is a no-op after Close.
func (m *MockDriver) EmitSink(ev SinkEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.sinkCh <- ev
}

// Clicked returns the hrefs ClickLink was called with, in order.
func (m *MockDriver) Clicked() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.clicked...)
}

// Navigated returns the URLs Navigate was called with, in order.
func (m *MockDriver) Navigated() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.navigated...)
}

func (m *MockDriver) Start(ctx context.Context) error { return m.StartErr }

func (m *MockDriver) Navigate(ctx context.Context, url string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.navigated = append(m.navigated, url)
	return m.NavigateErr
}

func (m *MockDriver) WaitIdle(ctx context.Context, timeout, quietFor time.Duration) error {
	return m.IdleWait
}

func (m *MockDriver) Links(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.links...), nil
}

func (m *MockDriver) ClickLink(ctx context.Context, href string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clicked = append(m.clicked, href)
	if m.ClickErr != nil {
		return false, m.ClickErr
	}
	return true, nil
}

func (m *MockDriver) ScriptURLs(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.scripts...), nil
}

func (m *MockDriver) NetworkEvents() <-chan NetworkEvent   { return m.netCh }
func (m *MockDriver) ResponseEvents() <-chan ResponseEvent { return m.respCh }
func (m *MockDriver) SinkEvents() <-chan SinkEvent         { return m.sinkCh }

// Close closes all three event channels (the stream-cut signal
// the crawl driver watches for) and is idempotent.
func (m *MockDriver) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	close(m.netCh)
	close(m.respCh)
	close(m.sinkCh)
	return nil
}
