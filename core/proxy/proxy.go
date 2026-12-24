// Pool is the proxy rotation pool (Resilience Phase A DESIGN.md §2.3,
// Phase C §1): the list of configured proxies plus each proxy's
// health state. Select returns the proxy for the next request
// (health-weighted round-robin, §1.2); a proxy that failed goes
// into exponential cooldown and is skipped until the cooldown
// expires, then gets ONE lazy revalidation request before it
// rejoins (§1.3). A nil *Pool, or a pool with no proxies, means
// "direct connection" — Select returns nil and the caller must
// not change anything about the request.
//
// Rotation triggers (§1.2): R1 rotateEvery boundary, R2
// rate-limit/ip-reputation (Session.Next → RotateForReason),
// R3 transport error (doLimit → ReportFailure), R4 health-check
// failure (CheckAll / lazy revalidation), R5 3+ consecutive 429s
// on the current proxy (mid-window switch, no boundary wait).
// Every actual rotation is recorded in the rotation log and
// emitted as a proxy_rotated event (recordRotation — the single
// emission point, so no rotation point can forget it).
package proxy

import (
	"net/http"
	"net/url"
	"sync"
	"time"

	"shikari/core/events"
)

// maxCooldown is the exponential-cooldown cap (§1.4): a proxy is
// never cooled for longer than 1 hour, so it can always come back.
const maxCooldown = 3600 * time.Second

// maxWindow is how many recent outcomes the per-proxy score
// window keeps (§1.2: last 20 outcomes).
const maxWindow = 20

// maxRotations is the rotation-log bound (§1.6): only the last
// 200 rotations are kept (in memory and in proxy-stats.json).
const maxRotations = 200

// deadFails is the consecutive-failure count at which a proxy's
// Snapshot status becomes "dead" (§1.6).
const deadFails = 5

// storm429s is the consecutive-429 count that makes a 429 storm
// (§1.2 R5, §1.4): the proxy cools down and the next Select
// switches away mid-window.
const storm429s = 3

// Rotation reasons (the proxy_rotated event's closed Verdict set,
// §1.6). A single 429 is NOT here: it only records `limited`
// (ReportLimited) and never cools a proxy on its own.
const (
	ReasonRotateEvery  = "rotate-every"
	ReasonRateLimit    = "rate-limit"
	ReasonIPReputation = "ip-reputation"
	ReasonTransportErr = "transport-error"
	ReasonHealthCheck  = "health-check"
)

// proxyState is one proxy plus its health (§1.2).
type proxyState struct {
	url       *url.URL
	raw       string // as configured (userinfo kept in memory only)
	coolUntil time.Time
	fails     int // consecutive failures (transport error, 429-storm, health-check failure)
	// Score state (§1.2, new in Phase C):
	requests  int       // requests served through this proxy (this hunt)
	ok        int       // 2xx/3xx/4xx/5xx responses (the proxy worked)
	limited   int       // 429 responses seen through this proxy
	lastUsed  time.Time // last request sent through this proxy
	lastFail  time.Time // last failure (transport error or 429-storm)
	window    []bool    // last 20 outcomes: true = ok, false = limited/error
	consec429 int       // consecutive 429s on this proxy (R5 + storm detection)
	// needsRevalidation is set when the proxy enters cooldown and
	// cleared when it rejoins: a cooled proxy whose coolUntil
	// passed gets ONE test request before rejoining (§1.3 lazy
	// revalidation). No test request is ever sent for a proxy
	// that never cooled down.
	needsRevalidation bool
	// coolReason is the reason this proxy is cooling (one of the
	// Reason* constants, "" when not cooling). It feeds the
	// rotation event when Select switches away to direct because
	// the current proxy cooled down.
	coolReason string
}

// RotationRecord is one rotation for the audit trail (§1.6):
// from/to are redacted hosts ("" when direct is one side),
// reason is one of the Reason* constants, targetType is the
// target class ("unknown" when the caller does not know it).
// JSON tags are the C2 contract: the log array lives under
// "rotation_log" in proxy-stats.json (never "rotations" —
// that is the Snapshot's rotation COUNT), and the timestamp
// rides under "ts" (an RFC3339 string, which C2 reads as a
// string field).
type RotationRecord struct {
	From       string    `json:"from"`
	To         string    `json:"to"`
	Reason     string    `json:"reason"`
	TargetType string    `json:"target_type"`
	TS         time.Time `json:"ts"`
}

// ProxySnapshot is the pool state for the TUI + audit (§1.6).
// Field names are the contract with the C2 agent (which reads
// these shapes for the proxy detail dialog); JSON tags are
// snake_case. CoolUntil is a time.Time: the zero value
// (0001-01-01T00:00:00Z) means "not cooling" — the DESIGN's
// "JSON me (empty string) hota hai" is NOT implemented literally, because
// an empty string does not unmarshal back into a time.Time;
// consumers must treat the zero time as "not cooling".
type ProxySnapshot struct {
	Total     int          `json:"total"`     // configured proxies
	Healthy   int          `json:"healthy"`   // not in cooldown (Pool.Healthy)
	Active    string       `json:"active"`    // current proxy host (redacted — host only)
	Rotations int          `json:"rotations"` // rotations this hunt (R1–R5)
	Requests  int          `json:"requests"`  // requests served through any proxy this hunt
	Direct    int          `json:"direct"`    // requests that went direct (pool empty / all cooling)
	Proxies   []ProxyState `json:"proxies"`   // per proxy
}

// ProxyState is one proxy's snapshot row (§1.6). Host is the
// redacted host only, never credentials. Status is "healthy" /
// "cooling" / "dead" (dead = fails >= 5).
type ProxyState struct {
	Host      string    `json:"host"`
	Score     int       `json:"score"`      // §1.2 score (0–100)
	Requests  int       `json:"requests"`   // requests through this proxy
	OK        int       `json:"ok"`         // 2xx/3xx/4xx/5xx (proxy worked)
	Limited   int       `json:"limited"`    // 429s
	Fails     int       `json:"fails"`      // consecutive failures
	CoolUntil time.Time `json:"cool_until"` // zero when not cooling
	Status    string    `json:"status"`     // "healthy" / "cooling" / "dead"
}

// Pool is safe for concurrent use (the HTTP client calls
// Select from the request path).
type Pool struct {
	mu          sync.Mutex
	proxies     []*proxyState
	rotateEvery int
	cooldown    time.Duration
	now         func() time.Time // tests only; nil = time.Now
	requests    int              // requests in the current rotation window (reset by Rotate)
	next        int              // round-robin tie-break pointer (index of the next candidate to try first)
	current     int              // index of the proxy the last Select chose (-1 = direct / none yet)
	// forceNext is set by Rotate(): the next Select takes the
	// rotation branch immediately (and clears it), so a forced
	// rotation lands on the new proxy at once instead of
	// waiting for the next rotateEvery boundary.
	forceNext bool
	// Health-check config (§1.3): the URL to GET ("" = no health
	// checking — CheckAll and lazy revalidation are skipped) and
	// its timeout.
	healthCheckURL     string
	healthCheckTimeout time.Duration
	// Per-class overrides (§1.5), copied from the config at New.
	overrides map[string]ClassRotation
	// windowRotateEvery / windowCooldownMult are the effective
	// values for the CURRENT rotation window: set by
	// RotateFor(targetType) from that class's overrides (or the
	// globals when the class has none). A hunt on one target
	// type keeps one class's cadence for the whole window;
	// Select never rewrites them (the doLimit path does not
	// know the class — that threading is C4's §5.5 work).
	windowRotateEvery  int
	windowCooldownMult int
	// Cumulative counters for the Snapshot (§1.6).
	served      int              // requests served through any proxy this hunt
	direct      int              // Select calls that fell back to direct
	rotations   int              // rotations this hunt (R1–R5)
	rotationLog []RotationRecord // last maxRotations rotations
	// pendingReason / pendingTargetType are set by
	// RotateForReason and consumed by the next Select's rotation
	// branch: the rotation event then carries the real reason
	// and target type the Session knew (rate-limit vs
	// ip-reputation, e-commerce vs unknown). Empty pendingReason
	// means "no forced rotation pending" (R1 boundary / R5).
	pendingReason     string
	pendingTargetType string
	// OnRotate, when set, fires (after the pool lock is
	// released, so the hook may call back into the Pool — e.g.
	// WriteStatsFile → Snapshot) after every rotation, with
	// the cumulative rotation count. main.go sets it to write
	// proxy-stats.json every 50 rotations. Nil = no hook.
	OnRotate func(totalRotations int)
}

// New builds a pool from a loaded config. A nil config, a
// disabled config, or an empty proxy list yields a pool with
// no proxies (direct connection — Select returns nil).
func New(cfg *Config) *Pool {
	p := &Pool{
		rotateEvery:        DefaultRotateEvery,
		cooldown:           DefaultCooldownSec * time.Second,
		now:                time.Now,
		current:            -1,
		healthCheckTimeout: DefaultHealthCheckTimeout * time.Second,
		overrides:          map[string]ClassRotation{},
		windowCooldownMult: 1,
	}
	p.windowRotateEvery = p.rotateEvery
	if cfg == nil || !cfg.Enabled {
		return p
	}
	if cfg.RotateEvery > 0 {
		p.rotateEvery = cfg.RotateEvery
		p.windowRotateEvery = p.rotateEvery
	}
	if cfg.CooldownSec > 0 {
		p.cooldown = time.Duration(cfg.CooldownSec) * time.Second
	}
	if cfg.HealthCheckURL != "" {
		p.healthCheckURL = cfg.HealthCheckURL
	}
	if cfg.HealthCheckTimeoutSec > 0 {
		p.healthCheckTimeout = time.Duration(cfg.HealthCheckTimeoutSec) * time.Second
	}
	for class, ov := range cfg.RotationByClass {
		p.overrides[class] = ov
	}
	for _, raw := range cfg.Proxies {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		// Auth from the auth map (user:pass for this host)
		// lands in the URL's userinfo when the URL has none.
		if u.User == nil {
			if cred, ok := cfg.Auth[u.Hostname()]; ok && cred != "" {
				if parts := splitCred(cred); len(parts) == 2 {
					u.User = url.UserPassword(parts[0], parts[1])
				}
			}
		}
		p.proxies = append(p.proxies, &proxyState{url: u, raw: raw})
	}
	return p
}

func splitCred(cred string) []string {
	for i := 0; i < len(cred); i++ {
		if cred[i] == ':' {
			return []string{cred[:i], cred[i+1:]}
		}
	}
	return nil
}

// Len returns the number of configured proxies.
func (p *Pool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.proxies)
}

// Healthy returns how many proxies are currently usable
// (not in cooldown). A proxy past its coolUntil but not yet
// revalidated counts as healthy here — Select revalidates it
// before use (§1.3), so this is a count, not a guarantee.
func (p *Pool) Healthy() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	n := 0
	for _, px := range p.proxies {
		if now.After(px.coolUntil) {
			n++
		}
	}
	return n
}

// HealthCheckURL returns the configured health-check URL (""
// when none — health checking is off).
func (p *Pool) HealthCheckURL() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthCheckURL
}

func (p *Pool) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// score is the §1.2 health-weighted score for one proxy (0–100).
// Caller holds p.mu. 0 while cooling; 100 when never used (a new
// proxy gets a chance); otherwise 100*okRate - 25*consec429
// (consec429 capped at 4, floor at 0), where okRate is the ok
// fraction over the last-20 outcome window.
func (p *Pool) score(px *proxyState, now time.Time) int {
	if !now.After(px.coolUntil) {
		return 0
	}
	if len(px.window) == 0 {
		return 100
	}
	okCount := 0
	for _, ok := range px.window {
		if ok {
			okCount++
		}
	}
	okRate := float64(okCount) / float64(len(px.window))
	penalty := px.consec429
	if penalty > 4 {
		penalty = 4
	}
	s := int(100*okRate) - 25*penalty
	if s < 0 {
		s = 0
	}
	return s
}

// cooldownFor is the §1.4 exponential cooldown for a proxy with
// `fails` consecutive failures BEFORE this one: base * mult *
// 2^fails, capped at 3600s. fails=0 → base, fails=1 → 2x base,
// fails=2 → 4x base. The caller increments px.fails after
// computing it, so the first failure cools for exactly the base
// (600s default) and a success resets fails to 0 (base again).
func (p *Pool) cooldownFor(fails, mult int) time.Duration {
	if mult < 1 {
		mult = 1
	}
	d := p.cooldown * time.Duration(mult)
	for i := 0; i < fails; i++ {
		d *= 2
		if d >= maxCooldown {
			return maxCooldown
		}
	}
	if d > maxCooldown {
		return maxCooldown
	}
	return d
}

// effectiveRotateEvery is the rotateEvery for a class (§1.5):
// the class override when set (> 0), else the global value.
// "unknown" (or an unconfigured class) always yields the global.
func (p *Pool) effectiveRotateEvery(class string) int {
	if ov, ok := p.overrides[class]; ok && ov.RotateEvery > 0 {
		return ov.RotateEvery
	}
	return p.rotateEvery
}

// effectiveCooldownMult is the cooldown multiplier for a class
// (§1.5): the class override when set (> 0). The second return
// is false when the class has no override — the caller then
// keeps the current window multiplier instead of resetting it.
func (p *Pool) effectiveCooldownMult(class string) (int, bool) {
	if ov, ok := p.overrides[class]; ok && ov.CooldownMultiplier > 0 {
		return ov.CooldownMultiplier, true
	}
	return 0, false
}

// coolLocked puts px into exponential cooldown (caller holds
// p.mu) and returns the cooldown applied: cooldown from the
// pre-increment fails count, then fails++, coolUntil set,
// revalidation armed. reason is one of the Reason* constants
// (why the proxy cooled).
func (p *Pool) coolLocked(px *proxyState, now time.Time, reason string) time.Duration {
	d := p.cooldownFor(px.fails, p.windowCooldownMult)
	px.coolUntil = now.Add(d)
	px.fails++
	px.lastFail = now
	px.needsRevalidation = true
	px.coolReason = reason
	return d
}

// recordOutcome appends one outcome to px's last-20 window
// (caller holds p.mu).
func recordOutcome(px *proxyState, ok bool) {
	px.window = append(px.window, ok)
	if len(px.window) > maxWindow {
		px.window = px.window[len(px.window)-maxWindow:]
	}
}

// markFresh resets a proxy to "never used" (caller holds p.mu):
// a successful health check (§1.3) makes its score 100 again.
// The cumulative requests counter is kept (it is audit, not
// score state).
func markFresh(px *proxyState) {
	px.fails = 0
	px.ok = 0
	px.limited = 0
	px.consec429 = 0
	px.window = nil
	px.coolUntil = time.Time{}
	px.needsRevalidation = false
	px.coolReason = ""
}

// hostOf returns the redacted host of proxies[i] ("" when i is
// out of range — i.e. direct / none). Caller holds p.mu.
func (p *Pool) hostOf(i int) string {
	if i < 0 || i >= len(p.proxies) {
		return ""
	}
	return p.proxies[i].url.Host
}

// recordRotation logs one actual proxy switch and emits the
// proxy_rotated event (caller holds p.mu). from/to are redacted
// hosts ("" = direct). It is the single emission point for
// R1–R5: Select calls it whenever the chosen proxy differs
// from the current one, so no rotation path can forget the
// event. The caller passes hookFn/hookTotal through so the
// OnRotate hook fires after the lock is released (see Select).
func (p *Pool) recordRotation(from, to, reason, targetType string, hookFn *func(int), hookTotal *int) {
	rec := RotationRecord{
		From:       from,
		To:         to,
		Reason:     reason,
		TargetType: targetType,
		TS:         p.clock(),
	}
	p.rotationLog = append(p.rotationLog, rec)
	if len(p.rotationLog) > maxRotations {
		p.rotationLog = p.rotationLog[len(p.rotationLog)-maxRotations:]
	}
	p.rotations++
	*hookFn = p.OnRotate
	*hookTotal = p.rotations
	events.Emit(events.ProxyRotated(from, to, reason, targetType))
}

// Select returns the proxy URL for the next request, or nil
// for a direct connection (no pool, no proxies, or every
// proxy in cooldown — the request still goes out, direct,
// rather than failing the hunt for lack of a proxy).
//
// Health-weighted round-robin (§1.2): on a rotation boundary
// (every windowRotateEvery requests, 0 = every request) or a
// forced rotation, the highest-score healthy proxy wins; ties
// break in round-robin order from the `next` pointer
// (deterministic — no math/rand, no wall-clock seed). Within a
// window the current proxy keeps serving, UNLESS it hit 3+
// consecutive 429s (R5) — then the highest-score proxy takes
// over at once. A cooled proxy whose coolUntil passed is
// lazily revalidated first (§1.3): one test GET, success →
// fresh (score 100), failure → doubled cooldown.
func (p *Pool) Select() *url.URL {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	var hookFn func(int)
	hookTotal := 0
	chosen := p.selectLocked(&hookFn, &hookTotal)
	p.mu.Unlock()
	if hookFn != nil {
		hookFn(hookTotal)
	}
	return chosen
}

// selectLocked is Select with the lock held. It may release and
// re-acquire the lock once, around the lazy-revalidation test
// requests (network I/O must never hold the pool lock). The
// revalidation runs before any selection, so the selection
// below always sees fresh state.
func (p *Pool) selectLocked(hookFn *func(int), hookTotal *int) *url.URL {
	if len(p.proxies) == 0 {
		p.direct++
		return nil
	}
	// Lazy revalidation (§1.3): every cooled proxy whose
	// coolUntil passed gets ONE test request before rejoining.
	// Skipped entirely when no health-check URL is configured
	// (the default in tests and in configs without one) — the
	// proxy then rejoins on cooldown expiry, as before.
	if p.healthCheckURL != "" {
		now := p.clock()
		var toTest []*proxyState
		for _, px := range p.proxies {
			if px.needsRevalidation && now.After(px.coolUntil) {
				toTest = append(toTest, px)
			}
		}
		if len(toTest) > 0 {
			p.mu.Unlock()
			results := make([]bool, len(toTest))
			for i, px := range toTest {
				results[i] = p.testProxy(px.url)
			}
			p.mu.Lock()
			now = p.clock()
			for i, px := range toTest {
				if results[i] {
					markFresh(px)
				} else {
					p.coolLocked(px, now, ReasonHealthCheck)
				}
			}
		}
	}
	now := p.clock()
	p.requests++
	cur := p.current
	curValid := cur >= 0 && cur < len(p.proxies)
	// Rotation branch: forced (Rotate), boundary, first-ever
	// pick (no current proxy), or R5 (current proxy at 3+
	// consecutive 429s — switch mid-window, no boundary wait).
	rotate := p.forceNext || !curValid
	if !rotate && p.windowRotateEvery <= 0 {
		rotate = true
	}
	if !rotate && (p.requests-1)%p.windowRotateEvery == 0 {
		rotate = true
	}
	if !rotate && curValid && p.proxies[cur].consec429 >= storm429s {
		rotate = true
	}
	if rotate {
		reason := ReasonRotateEvery
		targetType := "unknown"
		if p.pendingReason != "" {
			reason = p.pendingReason
			targetType = p.pendingTargetType
		} else if curValid && p.proxies[cur].consec429 >= storm429s {
			reason = ReasonRateLimit
		}
		p.pendingReason = ""
		p.pendingTargetType = ""
		p.forceNext = false
		best := p.bestCandidate(now)
		if best < 0 {
			// Every proxy cooling: direct. That IS a switch
			// away from the current proxy when there was one.
			if curValid {
				p.recordRotation(p.hostOf(cur), "", p.currentCoolReason(cur, reason), targetType, hookFn, hookTotal)
				p.current = -1
			}
			p.direct++
			return nil
		}
		p.next = (best + 1) % len(p.proxies)
		// A rotation is a SWITCH: the first-ever pick (no
		// current proxy, nothing served, nothing direct yet)
		// is an initial selection, not R1–R5 — no event.
		// A later pick after a direct period IS a switch
		// (direct -> proxy, from "").
		if best != cur && (curValid || p.served > 0 || p.direct > 0) {
			p.recordRotation(p.hostOf(cur), p.proxies[best].url.Host, reason, targetType, hookFn, hookTotal)
		}
		p.current = best
		p.proxies[best].lastUsed = now
		p.proxies[best].requests++
		p.served++
		return p.proxies[best].url
	}
	// Same-window: the current proxy keeps serving — unless it
	// cooled down since (transport error / storm / health
	// check), in which case the next healthy proxy takes over.
	if curValid && now.After(p.proxies[cur].coolUntil) {
		p.proxies[cur].lastUsed = now
		p.proxies[cur].requests++
		p.served++
		return p.proxies[cur].url
	}
	// Current proxy cooling (or invalid): fall through to the
	// next healthy proxy in round-robin order. A forced
	// rotation never lands here (it takes the branch above).
	for i := 0; i < len(p.proxies); i++ {
		j := (cur + 1 + i) % len(p.proxies)
		if j == cur {
			continue
		}
		if now.After(p.proxies[j].coolUntil) {
			reason := p.currentCoolReason(cur, ReasonTransportErr)
			targetType := "unknown"
			if p.pendingReason != "" {
				reason = p.pendingReason
				targetType = p.pendingTargetType
				p.pendingReason = ""
				p.pendingTargetType = ""
			}
			p.next = (j + 1) % len(p.proxies)
			if j != cur && (curValid || p.served > 0 || p.direct > 0) {
				p.recordRotation(p.hostOf(cur), p.proxies[j].url.Host, reason, targetType, hookFn, hookTotal)
			}
			p.current = j
			p.proxies[j].lastUsed = now
			p.proxies[j].requests++
			p.served++
			return p.proxies[j].url
		}
	}
	// Nothing healthy: direct.
	if curValid {
		reason := p.currentCoolReason(cur, ReasonTransportErr)
		targetType := "unknown"
		if p.pendingReason != "" {
			reason = p.pendingReason
			targetType = p.pendingTargetType
			p.pendingReason = ""
			p.pendingTargetType = ""
		}
		p.recordRotation(p.hostOf(cur), "", reason, targetType, hookFn, hookTotal)
		p.current = -1
	}
	p.direct++
	return nil
}

// bestCandidate returns the index of the highest-score healthy
// proxy (caller holds p.mu), or -1 when every proxy is cooling.
// Ties break in round-robin order from the `next` pointer:
// the first best score encountered from `next` wins, so equal
// scores rotate deterministically.
func (p *Pool) bestCandidate(now time.Time) int {
	best := -1
	bestScore := -1
	for i := 0; i < len(p.proxies); i++ {
		idx := (p.next + i) % len(p.proxies)
		if !now.After(p.proxies[idx].coolUntil) {
			continue
		}
		if s := p.score(p.proxies[idx], now); s > bestScore {
			bestScore = s
			best = idx
		}
	}
	return best
}

// currentCoolReason returns the reason the current proxy is
// cooling (its recorded coolReason), or fallback when it is
// not cooling / there is no current proxy. Caller holds p.mu.
func (p *Pool) currentCoolReason(cur int, fallback string) string {
	if cur >= 0 && cur < len(p.proxies) && p.proxies[cur].coolReason != "" {
		return p.proxies[cur].coolReason
	}
	return fallback
}

// testProxy sends ONE GET to the health-check URL through px
// (§1.3): any 2xx/3xx/4xx response means the proxy works
// (TCP+TLS+proxy handshake done — a 403/429 from the health
// endpoint still proves the proxy); a transport error, timeout
// or 5xx means it failed. No payload, no headers beyond the
// defaults, no credentials in the request. Called WITHOUT the
// pool lock held.
func (p *Pool) testProxy(pxURL *url.URL) bool {
	timeout := p.healthCheckTimeout
	if timeout <= 0 {
		timeout = DefaultHealthCheckTimeout * time.Second
	}
	hc := &http.Client{
		Timeout:   timeout,
		Transport: TransportFor(pxURL),
	}
	resp, err := hc.Get(p.healthCheckURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

// CheckAll runs the startup health check (§1.3): ONE GET to
// health_check_url per configured proxy, 10s timeout by
// default. A proxy that answers 2xx/3xx/4xx is healthy (fresh
// score 100); a transport error / timeout / 5xx cools it down
// (exponential cooldown, fails++) and yields one warning line
// (host only, never credentials). All proxies failing never
// fails the hunt — the pool is effectively empty and the hunt
// goes direct. No health-check URL configured (or an empty
// pool) returns nil immediately. Best-effort by design: it
// returns warnings, never an error.
//
// NOTE (deviation from DESIGN §1.3): the design says the check
// "passes through the scope guard + limiter as a normal
// request". The Pool has no scope/limiter handle (core would
// be an import cycle), so CheckAll sends a bare GET; the
// scope check happens in main.go (checkProxyPoolHealth) BEFORE
// CheckAll runs, and the check is one GET per proxy, bounded
// by the pool size — it never paces the hunt's own requests.
func (p *Pool) CheckAll() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if len(p.proxies) == 0 || p.healthCheckURL == "" {
		p.mu.Unlock()
		return nil
	}
	proxies := make([]*proxyState, len(p.proxies))
	copy(proxies, p.proxies)
	p.mu.Unlock()
	var warnings []string
	for _, px := range proxies {
		if p.testProxy(px.url) {
			p.mu.Lock()
			markFresh(px)
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		d := p.coolLocked(px, p.clock(), ReasonHealthCheck)
		warnings = append(warnings, "proxy "+px.url.Host+" health-check failed — cooling down "+d.String())
		p.mu.Unlock()
	}
	return warnings
}

// Current returns the URL of the proxy the last Select chose
// (the proxy serving the current window), or nil when the last
// Select went direct / no Select has run. The WAF Session uses
// it to cool the proxy a 429 came from (§1.4). The returned
// *url.URL is the pool's own pointer — callers must not mutate
// it (Report* only compare by String()).
func (p *Pool) Current() *url.URL {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current < 0 || p.current >= len(p.proxies) {
		return nil
	}
	return p.proxies[p.current].url
}

// Rotate advances the rotation to the next healthy proxy, so
// the next request goes out on a different proxy (Resilience
// Phase B: on a 429 the current IP is limited, so the next
// request must use a new IP). No-op on a nil/empty pool
// (direct connection) or when every proxy is in cooldown
// (the next Select goes direct, the pool's existing fallback).
// It sets a force flag so the next Select takes the rotation
// branch immediately instead of waiting for the next
// rotateEvery boundary — the forced rotation starts a new
// window on the new proxy. Reason recorded is "rate-limit"
// (the historical caller: a 429); callers that know better
// use RotateForReason.
func (p *Pool) Rotate() {
	p.RotateFor("unknown")
}

// RotateFor is Rotate for a target class (§1.5 + §5.5): the
// forced rotation applies the class's overrides (rotate_every
// governs the new window's cadence, cooldown_multiplier the
// cooldowns inside it). "unknown" or a class with no override
// uses the global values. The rotation event is emitted by the
// next Select (which knows the proxy actually chosen) with
// reason "rate-limit" and this target type.
func (p *Pool) RotateFor(targetType string) {
	p.RotateForReason(targetType, ReasonRateLimit)
}

// RotateForReason is RotateFor with an explicit rotation reason
// (one of the Reason* constants — the WAF Session passes
// "rate-limit" or "ip-reputation" from the signal it saw).
// The pending reason/target-type are consumed by the next
// Select's rotation branch; if no Select ever runs, no event
// is emitted (no rotation actually happened).
func (p *Pool) RotateForReason(targetType, reason string) {
	if p == nil {
		return
	}
	if targetType == "" {
		targetType = "unknown"
	}
	if reason == "" {
		reason = ReasonRateLimit
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.proxies) == 0 {
		return
	}
	now := p.clock()
	// The current proxy is the last one picked.
	cur := p.current
	if cur < 0 || cur >= len(p.proxies) {
		cur = (p.next - 1 + len(p.proxies)) % len(p.proxies)
	}
	for i := 1; i <= len(p.proxies); i++ {
		idx := (cur + i) % len(p.proxies)
		if now.After(p.proxies[idx].coolUntil) {
			p.next = idx
			p.forceNext = true
			// A new window on the new proxy: reset the
			// request counter so it serves a full
			// rotateEvery window before the next rotation.
			p.requests = 0
			// Class-aware window (§1.5): the new window
			// runs on this class's cadence / multiplier.
			p.windowRotateEvery = p.effectiveRotateEvery(targetType)
			if mult, ok := p.effectiveCooldownMult(targetType); ok {
				p.windowCooldownMult = mult
			}
			p.pendingReason = reason
			p.pendingTargetType = targetType
			return
		}
	}
	// All in cooldown — leave next alone.
}

// ReportFailure puts the proxy into exponential cooldown (§1.4):
// the next Select skips it. A connection error, a timeout, or
// a 429-storm all count — the pool never hammers a dead proxy.
// The cooldown is base * 2^fails (fails counted BEFORE this
// one), capped at 3600s; a later success resets fails to 0.
func (p *Pool) ReportFailure(u *url.URL) {
	p.ReportFailureFor(u, "unknown")
}

// ReportFailureFor is ReportFailure for a target class (§1.5):
// the class's cooldown_multiplier (when one is configured)
// governs this cooling and the window it opens; a class with
// no override keeps the current window multiplier.
func (p *Pool) ReportFailureFor(u *url.URL, class string) {
	if p == nil || u == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, px := range p.proxies {
		if px.url.String() == u.String() {
			if mult, ok := p.effectiveCooldownMult(class); ok {
				p.windowCooldownMult = mult
			}
			p.coolLocked(px, p.clock(), ReasonTransportErr)
			return
		}
	}
}

// ReportLimited records a 429 seen through the proxy (§1.2 R5,
// §1.4): limited++, window false, consecutive-429s++. A single
// 429 cools NOTHING (it may be ordinary rate limiting). At 3+
// consecutive 429s the proxy is in a storm: it cools down
// (exponential, fails++) and the next Select switches away
// mid-window — the R5 switch.
func (p *Pool) ReportLimited(u *url.URL) {
	p.ReportLimitedFor(u, "unknown")
}

// ReportLimitedFor is ReportLimited for a target class (§1.5):
// same class-multiplier rule as ReportFailureFor.
func (p *Pool) ReportLimitedFor(u *url.URL, class string) {
	if p == nil || u == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, px := range p.proxies {
		if px.url.String() == u.String() {
			px.limited++
			recordOutcome(px, false)
			px.consec429++
			px.lastFail = p.clock()
			if px.consec429 >= storm429s {
				if mult, ok := p.effectiveCooldownMult(class); ok {
					p.windowCooldownMult = mult
				}
				p.coolLocked(px, p.clock(), ReasonRateLimit)
			}
			return
		}
	}
}

// ReportSuccess records a response the proxy delivered (§1.4):
// any 2xx/3xx/4xx/5xx counts — the proxy worked (TCP+TLS+proxy
// handshake done, a response came back); only a 429 is
// different (ReportLimited) and only a transport error is a
// failure (ReportFailure). It clears the failure count (the
// proxy is healthy again), records ok++ + a true window
// outcome, and resets the consecutive-429 count — so `fails`
// is finally READ (by the cooldown rule), not write-only.
func (p *Pool) ReportSuccess(u *url.URL) {
	if p == nil || u == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, px := range p.proxies {
		if px.url.String() == u.String() {
			px.fails = 0
			px.ok++
			px.consec429 = 0
			px.needsRevalidation = false
			px.coolReason = ""
			recordOutcome(px, true)
			return
		}
	}
}

// Snapshot returns the pool state for the TUI + audit (§1.6).
// Safe on a nil pool (zero snapshot, no proxies).
func (p *Pool) Snapshot() ProxySnapshot {
	if p == nil {
		return ProxySnapshot{Proxies: []ProxyState{}}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	snap := ProxySnapshot{
		Total:     len(p.proxies),
		Rotations: p.rotations,
		Requests:  p.served,
		Direct:    p.direct,
		Active:    p.hostOf(p.current),
		Proxies:   make([]ProxyState, 0, len(p.proxies)),
	}
	for _, px := range p.proxies {
		cooling := !now.After(px.coolUntil)
		status := "healthy"
		if px.fails >= deadFails {
			status = "dead"
		} else if cooling {
			status = "cooling"
		}
		if !cooling {
			snap.Healthy++
		}
		snap.Proxies = append(snap.Proxies, ProxyState{
			Host:      px.url.Host,
			Score:     p.score(px, now),
			Requests:  px.requests,
			OK:        px.ok,
			Limited:   px.limited,
			Fails:     px.fails,
			CoolUntil: px.coolUntil,
			Status:    status,
		})
	}
	return snap
}

// RotationLog returns a copy of the rotation log (last 200
// rotations, oldest first). Safe on a nil pool.
func (p *Pool) RotationLog() []RotationRecord {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]RotationRecord, len(p.rotationLog))
	copy(out, p.rotationLog)
	return out
}

// Rotations returns the cumulative rotation count this hunt.
func (p *Pool) Rotations() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rotations
}

// Hosts returns the configured proxy hosts (redacted: host
// only, never credentials) for status display.
func (p *Pool) Hosts() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.proxies))
	for _, px := range p.proxies {
		out = append(out, px.url.Host)
	}
	return out
}
