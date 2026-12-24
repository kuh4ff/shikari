package core

import (
	"context"
	"sync"
)

// Hunt-stop context registry (remaining Lane C, 2026-12-19).
//
// Client.Ctx and Client.WithContext existed, but no caller ever
// set a cancellable context: Ctrl+C killed the process abruptly
// and external tool children were orphaned. The root package now
// installs one process-wide hunt context (signal-driven) here;
// HTTP clients carry it via WithContext and external-tool runners
// parent their timeout contexts on HuntContext(), so an explicit
// stop cancels in-flight requests AND tool subprocesses.
//
// Default (never installed, e.g. unit tests, library use) is
// context.Background(): behaviour is unchanged until a hunt
// entry point installs the stop context. This registry never
// widens scope, rate or approval: it only carries cancellation.
var (
	huntCtxMu sync.RWMutex
	huntCtx   context.Context
)

// SetHuntContext installs the process-wide hunt-stop context.
// Called once by the hunt entry points; later calls replace it
// (a detached child is a fresh process and installs its own).
func SetHuntContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	huntCtxMu.Lock()
	huntCtx = ctx
	huntCtxMu.Unlock()
}

// HuntContext returns the installed hunt-stop context, or
// context.Background() when none was installed.
func HuntContext() context.Context {
	huntCtxMu.RLock()
	defer huntCtxMu.RUnlock()
	if huntCtx != nil {
		return huntCtx
	}
	return context.Background()
}

// HuntStopped reports whether the hunt-stop context is done.
func HuntStopped() bool {
	select {
	case <-HuntContext().Done():
		return true
	default:
		return false
	}
}
