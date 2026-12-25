package core

// Wave5 P0: global per-host rate limiting + 429 circuit breaker.
//
// Root cause of the 19:02 flood: the limiter was per-Client
// (time.Tick), so N hunters/tools each got their own 5/s and
// the aggregate hammered one host; a 429 changed nothing.
// Now: one shared per-host token bucket across ALL clients in
// the process, Retry-After honoured, exponential backoff with
// jitter pausing the host lane, and a circuit breaker after
// consecutive 429s (fast-fail, no network) with a single slow
// half-open probe after cooldown. Other hosts/lanes continue.

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Rate caps. The 5/sec hard cap protects an external program
// (and the operator's IP) — it applies to every non-loopback
// host even if scope Validate was skipped. A loopback host is
// the operator's own machine (twin/lab): the scope's explicit
// rate is honoured up to a sanity cap instead of being silently
// clamped to 5. The clamp made every loopback fixture that set
// RateLimitPerSec: 100 (171 tests, incl. modules/pack's
// aggressive-cap proof: ~2580 probes) run at 5/sec and blow the
// 600s package timeout (suite16212), and a twin lab hunt crawl
// the same way. Default scope rate stays 5 everywhere; only an
// explicitly configured loopback rate goes faster, and the 429
// breaker below still pauses a loopback lane that pushes back.
const (
	MaxExternalRatePerSec = 5
	MaxLoopbackRatePerSec = 1000
)

// IsLoopbackHost reports whether host is localhost or a
// loopback IP (127.0.0.0/8, ::1). A hostname that merely
// resolves to loopback is NOT loopback here: the gate keys on
// the literal host, so DNS can never widen the allowance.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// MaxRatePerSecForHost is the hard cap for one host.
func MaxRatePerSecForHost(host string) int {
	if IsLoopbackHost(host) {
		return MaxLoopbackRatePerSec
	}
	return MaxExternalRatePerSec
}

func clampGateRate(host string, rate int) int {
	if cap := MaxRatePerSecForHost(host); rate > cap {
		return cap
	}
	return rate
}

var ErrCircuitOpen = errors.New("rate-limit circuit open for host (repeated 429): lane paused, no request sent")

type hostGateState struct {
	mu             sync.Mutex
	nextSlot       time.Time
	ratePerSec     int
	consecutive429 int
	pausedUntil    time.Time
	breakerUntil   time.Time
	halfOpenProbe  bool
	halfOpenAt     time.Time
	successStreak  int
	penalized      bool // true after a 429 until ramp re-reaches cap
	subReserved    int  // lane B: req/sec reserved by subprocess leases (same budget)
	endpointCounts map[string]int
}

var (
	hostGatesMu sync.Mutex
	hostGates   = map[string]*hostGateState{}
)

// tunable for tests
var (
	backoffBase        = 2 * time.Second
	backoffCap         = 60 * time.Second
	breakerThreshold   = 5
	breakerCooldown    = 60 * time.Second
	rateLimitEventHook func(host, detail string)
)

func gateFor(host string, rate int) *hostGateState {
	// Host keys are case/dot-insensitive: EXAMPLE.com and
	// example.com are ONE lane, never two 5/sec budgets.
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	rate = clampGateRate(host, rate) // hard cap even if scope Validate was skipped
	hostGatesMu.Lock()
	g, ok := hostGates[host]
	if !ok {
		g = &hostGateState{}
		hostGates[host] = g
	}
	hostGatesMu.Unlock()
	if rate > 0 {
		// ratePerSec is read under g.mu everywhere else;
		// write it under the same lock (was a data race).
		// The most recent explicit scope rate wins. The old
		// strictest-wins rule never raised the rate again, so
		// one earlier scope (or test) at a low rate permanently
		// capped every later hunt of the same host in the
		// process — the same stale-cap bug the exact subprocess
		// lease already had to fix. Safety is unchanged where
		// it matters: one shared bucket per host, and every
		// non-loopback request still hard-capped at 5/sec.
		g.mu.Lock()
		g.ratePerSec = rate
		g.mu.Unlock()
	}
	return g
}

// hostGateWait blocks until this host's next slot (global
// token bucket + 429 pause), or fast-fails when the breaker
// is open. Half-open: after cooldown exactly one probe passes.
func hostGateWait(host string, rate int) error {
	return hostGateWaitCtx(context.Background(), host, rate)
}

// hostGateWaitCtx is hostGateWait with cancellation: a 429 pause
// can hold a lane up to 300s, and hunt stop must not wait it
// out. Cancelling while waiting consumes no slot (nextSlot is
// only advanced on pass) and sends nothing.
func hostGateWaitCtx(ctx context.Context, host string, rate int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	g := gateFor(host, rate)
	for {
		g.mu.Lock()
		now := time.Now()
		if now.Before(g.breakerUntil) {
			until := g.breakerUntil
			g.mu.Unlock()
			return fmt.Errorf("%w: %s until %s", ErrCircuitOpen, host, until.Format("15:04:05"))
		}
		if g.consecutive429 >= breakerThreshold {
			if !g.halfOpenProbe || time.Since(g.halfOpenAt) > 30*time.Second {
				// cooldown elapsed: allow one slow probe
				g.halfOpenProbe = true
				g.halfOpenAt = now
				g.mu.Unlock()
				return nil
			}
			// A probe is already in flight (or failed without
			// a success report): fast-fail, never fall through
			// to the normal slot and silently reopen the lane.
			g.mu.Unlock()
			return fmt.Errorf("%w: %s (half-open probe pending)", ErrCircuitOpen, host)
		}
		waitUntil := g.nextSlot
		if g.pausedUntil.After(waitUntil) {
			waitUntil = g.pausedUntil
		}
		if !now.Before(waitUntil) {
			// Lane B aggregate cap: a subprocess lease holding the
			// whole budget pauses the in-process lane too. Wait
			// (breaker still re-checked each loop), never burst.
			if g.ratePerSec > 0 && g.ratePerSec-g.subReserved <= 0 {
				g.mu.Unlock()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(200 * time.Millisecond):
				}
				continue
			}
			interval := time.Second
			if g.ratePerSec > 0 {
				// Normal state: full scope cap, jitter-smoothed
				// (same average speed, no burst spikes). Only
				// after a 429 does the lane ramp back up
				// 1-2-3-4-5 below cap (hold under what the host
				// tolerates). A permanent slow-start taxed every
				// hunt 1/s and starved deep probers.
				// Lane B: subprocess reservations come out of the
				// same budget, so core + subprocess <= cap.
				effRate := g.ratePerSec - g.subReserved
				if g.penalized {
					ramp := 1 + g.successStreak/5
					if ramp >= g.ratePerSec {
						g.penalized = false
					} else if ramp < effRate {
						effRate = ramp
					}
				}
				if effRate < 1 {
					effRate = 1
				}
				interval = time.Second / time.Duration(effRate)
				jitter := time.Duration(rand.Int63n(int64(interval/5)+1)) - interval/10
				interval += jitter
			}
			g.nextSlot = now.Add(interval)
			g.mu.Unlock()
			return nil
		}
		wait := time.Until(waitUntil)
		g.mu.Unlock()
		if wait > 5*time.Second {
			wait = 5 * time.Second // long pause: slices re-check breaker
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// hostGateReport records an outcome. 429: backoff pause grows
// exponentially (Retry-After wins when larger), breaker opens
// at threshold. Success resets.
func hostGateReport(host string, status int, retryAfter string) {
	g := gateFor(host, 0)
	g.mu.Lock()
	defer g.mu.Unlock()
	if status != 429 {
		if status > 0 && status < 400 {
			g.consecutive429 = 0
			g.halfOpenProbe = false
			g.successStreak++
		} else if g.halfOpenProbe {
			// Probe failed (5xx / transport): re-open the
			// breaker for another cooldown instead of
			// leaving the lane half-open forever.
			g.halfOpenProbe = false
			if until := time.Now().Add(breakerCooldown); until.After(g.breakerUntil) {
				g.breakerUntil = until
			}
		}
		return
	}
	g.consecutive429++
	g.halfOpenProbe = false
	g.successStreak = 0 // ramp resets: hold under tolerated rate
	g.penalized = true
	backoff := backoffBase << (g.consecutive429 - 1)
	if backoff > backoffCap || backoff <= 0 {
		backoff = backoffCap
	}
	if ra := parseRetryAfter(retryAfter); ra > backoff {
		backoff = ra
	}
	jitter := time.Duration(rand.Int63n(int64(backoff/4) + 1))
	pause := backoff + jitter
	// Pauses only ever extend: a later, smaller backoff must
	// not shorten a Retry-After pause already in force.
	if until := time.Now().Add(pause); until.After(g.pausedUntil) {
		g.pausedUntil = until
	}
	if g.consecutive429 >= breakerThreshold {
		if until := time.Now().Add(breakerCooldown); until.After(g.breakerUntil) {
			g.breakerUntil = until
		}
	}
	if rateLimitEventHook != nil {
		rateLimitEventHook(host, fmt.Sprintf("429 from %s (x%d consecutive): lane paused %s%s",
			host, g.consecutive429, pause.Round(time.Second),
			map[bool]string{true: ", circuit breaker OPEN - lane stopped, other lanes continue", false: ""}[g.consecutive429 >= breakerThreshold]))
	}
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	// Cap at 5 minutes: a hostile/huge Retry-After must not
	// pause a lane for years (or overflow time.Duration).
	const maxRetryAfter = 300 * time.Second
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		if secs > 300 {
			return maxRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := time.Parse(time.RFC1123, v); err == nil {
		if d := time.Until(t); d > 0 {
			if d > maxRetryAfter {
				return maxRetryAfter
			}
			return d
		}
	}
	return 0
}

// --- single-source request counters ---

type RequestCounters struct {
	Requests  int64 `json:"requests"`
	Errors4xx int64 `json:"errors_4xx"`
	Rate429   int64 `json:"rate_429"`
	Blocked   int64 `json:"blocked_circuit_open"`
	// ToolRequestsEstimate is subprocess traffic (granted rate x
	// elapsed), labelled estimate - never merged into Requests.
	ToolRequestsEstimate int64 `json:"tool_requests_estimate"`
}

var (
	ctrRequests atomic.Int64
	ctr4xx      atomic.Int64
	ctr429      atomic.Int64
	ctrBlocked  atomic.Int64
	ctrToolReq  atomic.Int64
)

// Counters is THE source of truth for request counts (TUI,
// stats and report read this, never parallel tallies).
func Counters() RequestCounters {
	return RequestCounters{ctrRequests.Load(), ctr4xx.Load(), ctr429.Load(), ctrBlocked.Load(), ctrToolReq.Load()}
}

func resetCountersForTest() {
	ctrRequests.Store(0)
	ctr4xx.Store(0)
	ctr429.Store(0)
	ctrBlocked.Store(0)
	ctrToolReq.Store(0)
	hostGatesMu.Lock()
	hostGates = map[string]*hostGateState{}
	hostGatesMu.Unlock()
	getCacheMu.Lock()
	getCache = map[string]getCacheEntry{}
	getCacheMu.Unlock()
}

// HumanToolError: one plain sentence for panels; raw error
// stays in logs only.
func HumanToolError(tool string, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "PermissionError") || strings.Contains(msg, "permission denied") || strings.Contains(msg, "Access is denied"):
		return tool + " could not run (permission denied) - lane skipped, see log for raw error"
	case strings.Contains(msg, "executable file not found") || strings.Contains(msg, "no such file"):
		return tool + " is not installed - lane skipped (shikari ondemand " + tool + ")"
	case strings.Contains(msg, "deadline") || strings.Contains(msg, "timeout"):
		return tool + " timed out - lane skipped, other lanes continue"
	case errors.Is(err, ErrCircuitOpen):
		return tool + " paused: target is rate-limiting (429) - lane stopped to protect the program/IP"
	default:
		return tool + " failed - lane skipped, see log for raw error"
	}
}

// Per-endpoint budget: one path template cannot eat the whole
// hunt (param-miner wordlist tail). Prioritised callers send
// high-value probes first; the tail is cut by budget, stated.
var endpointBudgetPerPath = 300

func endpointBudgetCheck(host, path string) error {
	g := gateFor(host, 0)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.endpointCounts == nil {
		g.endpointCounts = map[string]int{}
	}
	g.endpointCounts[path]++
	if g.endpointCounts[path] > endpointBudgetPerPath {
		return fmt.Errorf("endpoint budget exhausted for %s%s (%d requests): tail cut, lane moves on", host, path, endpointBudgetPerPath)
	}
	return nil
}

// GET dedup cache: identical GETs within TTL are served from
// cache instead of re-hitting the host (same coverage, fewer
// requests). Only 200 GETs, short TTL, bounded size.
type getCacheEntry struct {
	result *Result
	at     time.Time
}

var (
	getCacheMu  sync.Mutex
	getCache    = map[string]getCacheEntry{}
	getCacheTTL = 60 * time.Second
)

func cloneResult(r *Result) *Result {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Headers != nil {
		cp.Headers = r.Headers.Clone()
	}
	return &cp
}

func getCacheLookup(url string) (*Result, bool) {
	getCacheMu.Lock()
	defer getCacheMu.Unlock()
	e, ok := getCache[url]
	if !ok || time.Since(e.at) > getCacheTTL {
		return nil, false
	}
	// Clone: callers mutating Body/Headers must not corrupt
	// the shared cache entry (or race other readers).
	return cloneResult(e.result), true
}

func getCacheStore(url string, r *Result) {
	if r == nil || r.Status != 200 {
		return
	}
	getCacheMu.Lock()
	defer getCacheMu.Unlock()
	if len(getCache) > 512 {
		getCache = map[string]getCacheEntry{}
	}
	getCache[url] = getCacheEntry{cloneResult(r), time.Now()}
}
