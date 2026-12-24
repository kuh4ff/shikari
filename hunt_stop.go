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
	return core.NewClient(s).WithContext(huntStopContext())
}

// cancelHunt cancels the in-process hunt (TUI stop / detach).
// It never force-exits: the caller owns process lifetime.
func cancelHunt() {
	_ = huntStopContext()
	if huntStopCancel != nil {
		huntStopCancel()
	}
}
