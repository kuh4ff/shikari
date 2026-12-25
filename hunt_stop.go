package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"shikari/core"
)

// Hunt-stop caller (remaining Lane C, 2026-12-19).
//
// Before this, core.Client.Ctx / WithContext had no caller:
// CLI Ctrl+C killed the process mid-request (torn journal,
// orphaned external-tool children) and the TUI stop path exited
// without cancelling the scan goroutine's in-flight work.
//
// Now every hunt-path client is built by huntClient(), which
// installs ONE process-wide cancellable context:
//   - first Ctrl+C / SIGTERM cancels it: in-flight HTTP requests
//     abort, rate-gate waits return, and external-tool runners
//     (parented on core.HuntContext) kill their subprocess.
//   - the hunt then unwinds through its normal error paths so
//     checkpoints/journal stay consistent.
//   - a second Ctrl+C, or a hunt that has not unwound within
//     huntStopGrace, force-exits 130 -- stop must mean stop.
//   - TUI q-detach is NOT a stop: the scan re-executes as a
//     detached child (fresh process, fresh context) and only
//     the in-process copy is cancelled so traffic never doubles.
//   - TUI Ctrl+C / [Stop hunt] calls cancelHunt() explicitly
//     (raw-mode terminals deliver no SIGINT) and waits bounded
//     for the scan goroutine to wind down before returning.
const huntStopGrace = 20 * time.Second

var (
	huntStopOnce   sync.Once
	huntStopCtx    context.Context
	huntStopCancel context.CancelFunc
)

func huntStopContext() context.Context {
	huntStopOnce.Do(func() {
		huntStopCtx, huntStopCancel = context.WithCancel(context.Background())
		core.SetHuntContext(huntStopCtx)
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			fmt.Fprintln(os.Stderr, "\nstop requested: cancelling in-flight requests and tool subprocesses (Ctrl+C again to force-exit)")
			huntStopCancel()
			select {
			case <-sigCh:
				fmt.Fprintln(os.Stderr, "force-exit on second stop signal")
				os.Exit(130)
			case <-time.After(huntStopGrace):
				fmt.Fprintln(os.Stderr, "hunt did not unwind after stop; force-exiting")
				os.Exit(130)
			}
		}()
	})
	return huntStopCtx
}

// huntClient builds a hunt-path client carrying the stop context.
func huntClient(s *core.Scope) *core.Client {
	return core.NewClient(s).WithContext(huntContext())
}

// cancelHunt cancels the in-process hunt (TUI stop / detach).
// It never force-exits: the caller owns process lifetime.
func cancelHunt() {
	_ = huntStopContext()
	if huntStopCancel != nil {
		huntStopCancel()
	}
}

// --- Hunt deadline (suitefix-D, 25 Dec 2026) ---
//
// Root cause of the human lab hunt rc124: there was NO overall
// hunt deadline. Each deep runner had its own 10m soft / 15m
// hard watchdog, sqli-deep and xss-deep run once PER stored
// session (4 sessions = 4x), and the payloads step cap was
// 60m — so a twin-lab hunt at the scope rate limit (5/s)
// legitimately probed for ~9 minutes inside sqli-deep alone
// (events.jsonl: 300 req/min, heartbeat progress throughout —
// slow, not hung) and the external 600s timeout killed it.
// Worse, unwind was broken: deepOpts replaced opts.Ctx with
// the watchdog step context (parented on Background), so a
// stop signal cancelled the hunt client but NOT the deep
// runner's loop/request context — requests kept flying ~15s
// after SIGTERM and the 20s grace force-exited (rc130/124,
// no candidates merge, no report path).
//
// Fix: an explicit hunt deadline (--hunt-timeout <dur> or
// SHIKARI_HUNT_TIMEOUT_SEC) arms ONE context derived from the
// stop context. The hunt client, core subprocess context and
// every deep runner (via mergeContexts in deepOpts) share it,
// so deadline/stop cancels in-flight requests AND the loops
// between probes. Steps not yet started skip by name
// ("hunt-deadline"), partial candidates merge, and cmdHunt
// returns normally (rc0) so validate/report still run. The
// deadline is opt-in: unset keeps today's per-step watchdogs
// as the only bounds (a default cap would truncate legit
// long hunts the user explicitly started).
var (
	huntDeadlineCtx context.Context
	huntDeadlineAt  time.Time
	huntDeadlineDur time.Duration
)

// huntContext is the context hunt work must derive from: the
// deadline context while a deadline is armed, else the stop
// context.
func huntContext() context.Context {
	if huntDeadlineCtx != nil {
		return huntDeadlineCtx
	}
	return huntStopContext()
}

// armHuntDeadline arms the hunt deadline and returns a disarm
// func (cmdHunt defers it, so auto/TUI phases after the hunt
// in the same process get the plain stop context back).
func armHuntDeadline(d time.Duration) func() {
	ctx, cancel := context.WithTimeout(huntStopContext(), d)
	huntDeadlineCtx = ctx
	huntDeadlineDur = d
	huntDeadlineAt = time.Now().Add(d)
	core.SetHuntContext(ctx)
	return func() {
		cancel()
		huntDeadlineCtx = nil
		huntDeadlineAt = time.Time{}
		huntDeadlineDur = 0
		core.SetHuntContext(huntStopContext())
	}
}

// huntDeadlineExceeded reports whether an armed deadline has
// fired (false when no deadline is armed).
func huntDeadlineExceeded() bool {
	return huntDeadlineCtx != nil && huntDeadlineCtx.Err() != nil
}

// huntRemaining returns the time left before the deadline and
// whether a deadline is armed at all.
func huntRemaining() (time.Duration, bool) {
	if huntDeadlineCtx == nil {
		return 0, false
	}
	return time.Until(huntDeadlineAt), true
}

// mergeContexts returns a context cancelled when EITHER parent
// is cancelled. Deep runners need this: the watchdog step
// context (per-runner timeout) and the hunt context
// (stop/deadline) are independent roots, and honouring only
// one was the unwind bug above.
func mergeContexts(a, b context.Context) context.Context {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	ctx, cancel := context.WithCancel(a)
	stop := context.AfterFunc(b, cancel)
	context.AfterFunc(ctx, func() { stop() })
	return ctx
}

// parseHuntTimeout resolves --hunt-timeout <dur> (flag wins)
// or SHIKARI_HUNT_TIMEOUT_SEC. 0 = no overall deadline. An
// invalid value is an error, never silently ignored: a human
// who typed a bound expects the hunt to honour it.
func parseHuntTimeout(args []string) (time.Duration, error) {
	if v := flagVal(args, "--hunt-timeout", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("hunt: --hunt-timeout %q: %w (use e.g. 90s, 10m, 2h)", v, err)
		}
		if d <= 0 || d > 12*time.Hour {
			return 0, fmt.Errorf("hunt: --hunt-timeout %s out of range (1s-12h)", d)
		}
		return d, nil
	}
	if v := os.Getenv("SHIKARI_HUNT_TIMEOUT_SEC"); v != "" {
		var n int
		if _, err := fmt.Sscan(v, &n); err != nil || n <= 0 || n > 12*3600 {
			return 0, fmt.Errorf("hunt: SHIKARI_HUNT_TIMEOUT_SEC=%q out of range (1-43200 seconds)", v)
		}
		return time.Duration(n) * time.Second, nil
	}
	return 0, nil
}
