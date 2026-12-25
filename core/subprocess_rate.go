package core

// Lane B (2026-12-17): subprocess aggregate rate budget.
//
// Root cause (flow-tools audit B18): the global per-host gate only
// governed in-process HTTP. Subprocess scanners (nuclei, dalfox, ...)
// carried their own rate flags, so parallel lanes could each run at
// the scope cap and the aggregate hammered one host at N x cap; a
// subprocess 429 never reached the gate, and tool requests were not
// counted at all.
//
// Fix: a subprocess lane RESERVES rate from the same per-host budget
// the core client uses. hostGateState.subReserved is subtracted from
// the core client's effective rate (ratelimit_wave5.go), and leases
// for one host can never sum above that host's recorded scope cap. A lane that cannot get even 1 req/sec waits (bounded by
// its context) instead of bursting past the cap. A subprocess 429 is
// fed back through hostGateReport, so backoff/breaker apply to every
// lane, and tool traffic is counted as a labelled estimate, never
// merged into the exact in-process request count.

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// SubprocessLease is one granted slice of a host's rate budget.
// Rate is the granted req/sec the subprocess must put in its own
// rate flag. Release returns the slice; it is idempotent.
type SubprocessLease struct {
	Rate  int
	hosts []string
	once  sync.Once
}

// HostsFromURLs extracts the distinct lower-cased hostnames from
// target URLs, sorted (stable lock order for multi-host leases).
// subprocessBreakerWait bounds how long a subprocess lease
// waits out an open 429 circuit before failing fast with
// ErrCircuitOpen (Lane L). Tunable for tests.
var subprocessBreakerWait = 90 * time.Second

func HostsFromURLs(urls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range urls {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// clampRateForHosts bounds a scope rate by the strictest host
// cap in the set: any non-loopback host keeps the 5/sec hard
// cap; an all-loopback set (twin/lab) honours the explicit
// scope rate up to the loopback sanity cap, matching gateFor —
// otherwise recording a clamped 5 here would drag a loopback
// hunt's gate back down to 5/sec.
func clampRateForHosts(rate int, hosts []string) int {
	if rate < 1 {
		return 1
	}
	capRate := MaxLoopbackRatePerSec
	for _, h := range hosts {
		if c := MaxRatePerSecForHost(h); c < capRate {
			capRate = c
		}
	}
	if rate > capRate {
		return capRate
	}
	return rate
}

// AcquireSubprocessRate reserves up to desired req/sec on EVERY host
// in hosts, bounded by this run's scope cap (scopeRate, hard-capped
// per host by clampRateForHosts and recorded on the gate, same rule
// as gateFor). The grant is the minimum
// free slice across hosts, at least 1: if any host has no free
// slice the call waits until one frees or ctx ends. If a host's
// 429 circuit breaker is open the call fails fast with
// ErrCircuitOpen - a subprocess must not launch into a paused lane.
//
// With no hosts (nothing target-facing to reserve against) the
// desired rate is granted unreserved.
func AcquireSubprocessRate(ctx context.Context, hosts []string, scopeRate, desired int) (*SubprocessLease, error) {
	return acquireSubprocessRate(ctx, hosts, scopeRate, desired, false, true)
}

// AcquireSubprocessRateExact is AcquireSubprocessRate for a tool whose
// argv rate flag is already fixed (katana -rl N, ffuf -rate N, arjun
// --rate-limit N): a partial grant cannot be honoured by rewriting
// argv at the choke point, so the lease waits until the FULL desired
// slice is free on every host. Aggregate rate therefore never exceeds
// the cap; parallel subprocess lanes serialise instead of bursting.
func AcquireSubprocessRateExact(ctx context.Context, hosts []string, rate int) (*SubprocessLease, error) {
	return acquireSubprocessRate(ctx, hosts, rate, rate, true, false)
}

// AcquireSubprocessRateArgv is the partial-grant lease for a tool
// whose rate comes from its own argv (fair lease, lane D): grant
// the free slice (at least 1, caller rewrites argv to the grant),
// but NEVER record the argv rate as the host scope cap. A slow
// tool (naabu rate-low fragment -rate 2) recording cap=2 made
// every later rate-5 tool on that host clamp to 2 forever
// (strictest-wins gate), erasing strategy rate variation and
// silently slowing the hunt. A real scope cap recorded earlier
// by the core client / AcquireSubprocessRate still bounds the
// grant; with none recorded, the argv rate itself is the bound.
func AcquireSubprocessRateArgv(ctx context.Context, hosts []string, rate int) (*SubprocessLease, error) {
	return acquireSubprocessRate(ctx, hosts, rate, rate, false, false)
}

func acquireSubprocessRate(ctx context.Context, hosts []string, scopeRate, desired int, exact, recordCap bool) (*SubprocessLease, error) {
	uniq := map[string]bool{}
	var hs []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !uniq[h] {
			uniq[h] = true
			hs = append(hs, h)
		}
	}
	sort.Strings(hs)
	capRate := clampRateForHosts(scopeRate, hs)
	if desired < 1 {
		desired = capRate
	}
	if desired > capRate {
		desired = capRate
	}
	if len(hs) == 0 {
		return &SubprocessLease{Rate: desired}, nil
	}
	waitStart := time.Now()
	gates := make([]*hostGateState, len(hs))
	// Exact leases carry the TOOL's argv rate, not the scope cap:
	// recording it via gateFor would let a slow tool (naabu
	// rate-low fragment -rate 2) lower the host's recorded cap,
	// after which every rate-5 tool exact-waits the full bound
	// and never launches. Only a real scope cap (non-exact path /
	// core client) may record the cap.
	gateRate := 0
	if recordCap {
		gateRate = capRate
	}
	for i, h := range hs {
		gates[i] = gateFor(h, gateRate)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("subprocess rate budget: %w (hosts %s busy at aggregate cap; %s)", err, strings.Join(hs, ","), reservedSummary(gates, hs, capRate))
		}
		for _, g := range gates {
			g.mu.Lock()
		}
		now := time.Now()
		free := desired
		minHostCap := 0
		breakerHost := ""
		for i, g := range gates {
			if now.Before(g.breakerUntil) {
				breakerHost = hs[i]
			}
			hostCap := g.ratePerSec
			if hostCap <= 0 {
				hostCap = capRate
			}
			if minHostCap == 0 || hostCap < minHostCap {
				minHostCap = hostCap
			}
			if f := hostCap - g.subReserved; f < free {
				free = f
			}
		}
		// An exact slice larger than the recorded scope cap can
		// never fit, even with every lease released: fail fast
		// naming the cap instead of waiting out the bound.
		if exact && desired > minHostCap {
			for _, g := range gates {
				g.mu.Unlock()
			}
			return nil, fmt.Errorf("subprocess rate budget: tool argv rate %d req/sec exceeds host cap %d req/sec (hosts %s); tool not launched", desired, minHostCap, strings.Join(hs, ","))
		}
		if breakerHost != "" {
			for _, g := range gates {
				g.mu.Unlock()
			}
			// Lane L: bounded cooldown wait instead of instant
			// fail. A transient 429 circuit (60s cooldown) must
			// not permanently kill nuclei/afrog-class lanes that
			// arrive during it; waiting respects the breaker
			// (nothing launches into a paused lane) and the
			// caller's ctx plus subprocessBreakerWait bound it.
			if time.Since(waitStart) > subprocessBreakerWait {
				return nil, fmt.Errorf("%w: %s (subprocess lane not launched after %s cooldown wait)", ErrCircuitOpen, breakerHost, subprocessBreakerWait)
			}
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%w: %s (subprocess lane not launched; wait cancelled: %v)", ErrCircuitOpen, breakerHost, ctx.Err())
			case <-time.After(250 * time.Millisecond):
			}
			continue
		}
		if free >= 1 && (!exact || free >= desired) {
			for _, g := range gates {
				g.subReserved += free
			}
			for _, g := range gates {
				g.mu.Unlock()
			}
			return &SubprocessLease{Rate: free, hosts: hs}, nil
		}
		for _, g := range gates {
			g.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("subprocess rate budget: %w (hosts %s busy at aggregate cap; %s)", ctx.Err(), strings.Join(hs, ","), reservedSummary(gates, hs, capRate))
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// reservedSummary names the live reservation per host so a
// budget-blocked tool's reason says who holds the cap and how
// much, instead of a bare deadline (tools-run lane D).
func reservedSummary(gates []*hostGateState, hs []string, capRate int) string {
	var parts []string
	for i, g := range gates {
		g.mu.Lock()
		hostCap := g.ratePerSec
		if hostCap <= 0 {
			hostCap = capRate
		}
		parts = append(parts, fmt.Sprintf("%s reserved %d/%d req/sec", hs[i], g.subReserved, hostCap))
		g.mu.Unlock()
	}
	return strings.Join(parts, ", ")
}

// Release returns the reserved slice to every host budget.
func (l *SubprocessLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		for _, h := range l.hosts {
			g := gateFor(h, 0)
			g.mu.Lock()
			g.subReserved -= l.Rate
			if g.subReserved < 0 {
				g.subReserved = 0
			}
			g.mu.Unlock()
		}
	})
}

// SubprocessReserved reports the req/sec currently reserved by
// subprocess lanes on host (tests / diagnostics; not a counter).
func SubprocessReserved(host string) int {
	g := gateFor(strings.ToLower(strings.TrimSpace(host)), 0)
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.subReserved
}

// OutputHas429 reports whether subprocess output shows the target
// rate-limiting it. Deliberately context-bound patterns: a bare
// "429" substring (template ids, byte counts) must not pause a lane.
func OutputHas429(output string) bool {
	low := strings.ToLower(output)
	for _, pat := range []string{
		"too many requests",
		"status code: 429",
		"status_code\":429",
		"status_code\": 429",
		"http 429",
		"http/1.1 429",
		"http/2 429",
		"(429)",
		"[429]",
		" 429 ",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

// ReportSubprocessOutcome feeds a subprocess result back into the
// global gate: a 429 in the tool output pauses/backoffs every lane
// for those hosts, exactly like an in-process 429. Returns true
// when a 429 was reported.
func ReportSubprocessOutcome(hosts []string, output string) bool {
	if !OutputHas429(output) {
		return false
	}
	for _, h := range hosts {
		hostGateReport(strings.ToLower(strings.TrimSpace(h)), 429, "")
	}
	return true
}

// AddToolRequestsEstimate records subprocess traffic as an ESTIMATE
// (granted rate x elapsed, capped by the caller). It is reported in
// its own counter field, never merged into the exact request count.
func AddToolRequestsEstimate(n int64) {
	if n > 0 {
		ctrToolReq.Add(n)
	}
}
