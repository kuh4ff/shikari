package discovery

// Lane C: silent-by-design exemption moved to core/toolwatch
// (SilentByDesign / NormalSilentFor); wrappers keep the
// discovery names and tests. watchToolArgv now also passes
// argv so toolwatch can parse -o output files as a progress
// signal at this choke point too.

import (
	"context"
	"time"

	"shikari/core/toolwatch"
)

func silentByDesign(tool string, argv []string) bool {
	return toolwatch.SilentByDesign(tool, argv)
}

func normalDurationForArgv(name string, argv []string, soft time.Duration) time.Duration {
	return toolwatch.NormalSilentFor(name, argv, soft)
}

func watchToolArgv(ctx context.Context, cancel context.CancelFunc, name string,
	argv []string, soft time.Duration, sample func() toolActivity) (stop func() toolWatchResult) {
	return watchToolArgvHard(ctx, cancel, name, argv, soft, 0, sample)
}

// watchToolArgvHard is watchToolArgv with an explicit hard cap
// (next3 enrichment crawlers: hard == soft, no extension).
// hard<=0 keeps the toolwatch default (1.5x soft).
func watchToolArgvHard(ctx context.Context, cancel context.CancelFunc, name string,
	argv []string, soft, hard time.Duration, sample func() toolActivity) (stop func() toolWatchResult) {
	return toolwatch.Watch(ctx, cancel, toolwatch.Profile{
		Tool: name, Argv: argv, Soft: soft, HardCap: hard,
	}, sample)
}
