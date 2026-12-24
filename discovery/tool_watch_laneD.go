package discovery

// Lane C (22 Dec 2026): the per-tool watcher that used to
// live here (lane D/B, naabu/nmap/sigsubs proof) moved to
// the shared core/toolwatch package so external, orchestrate
// and in-process lanes run the SAME watcher instead of flat
// timeouts. These wrappers keep the discovery names/signatures
// (and their tests) byte-compatible; behaviour is toolwatch's:
// normal-duration + silent-window stall kill, output/CPU/file
// progress, soft extension to the hard cap, partial harvest.

import (
	"context"
	"strings"
	"time"

	"shikari/core/toolwatch"
)

// DefaultToolStall is toolwatch.DefaultStallWindow.
const DefaultToolStall = toolwatch.DefaultStallWindow

func toolBaseName(name string) string { return toolwatch.BaseName(name) }

func normalDurationFor(name string, soft time.Duration) time.Duration {
	return toolwatch.NormalSilentFor(name, nil, soft)
}

func stallWindow(soft time.Duration) time.Duration {
	return toolwatch.StallWindowFor(soft)
}

func earliestStallKill(name string, soft time.Duration) time.Duration {
	return toolwatch.EarliestStallKill(name, nil, soft)
}

// toolActivity is toolwatch.Sample (Bytes/CPUMillis used here;
// FileBytes/Requests ride along for the shared watcher).
type toolActivity = toolwatch.Sample

// toolWatchResult is toolwatch.Verdict (Reason/Extended here;
// Reason may now also be "hard-cap", which ports.go treats
// as timeout with the verdict named in the note).
type toolWatchResult = toolwatch.Verdict

func watchTool(ctx context.Context, cancel context.CancelFunc, name string,
	soft time.Duration, sample func() toolActivity) (stop func() toolWatchResult) {
	return toolwatch.Watch(ctx, cancel, toolwatch.Profile{
		Tool: name, Soft: soft,
	}, sample)
}

func watchToolBound(ctx context.Context, cancel context.CancelFunc, name string,
	soft, normal, window time.Duration, sample func() toolActivity) (stop func() toolWatchResult) {
	return toolwatch.WatchBound(ctx, cancel, name, soft, normal, window, sample)
}

// parsedRecordCount counts non-empty output lines: the partial
// harvest size a timeout/stall kill actually recovered.
func parsedRecordCount(out []byte) int {
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}
