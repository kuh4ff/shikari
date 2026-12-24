package main

import (
	"context"
	"fmt"
	"os"

	"shikari/core/payloads"
)

// cmdPayloads: `shikari payloads fetch [--yes]` downloads the
// registry-mapped PayloadsAllTheThings subset (MIT) from upstream
// GitHub at a pinned commit, SHA-256 verified, into the per-user
// cache. Explicit consent only: without --yes it prints what would
// happen and downloads nothing. `shikari payloads status` reports
// cache state. Payload contents are never printed.
func cmdPayloads(args []string) error {
	if len(args) == 0 {
		fmt.Println("usage: shikari payloads fetch [--yes] | shikari payloads status")
		return nil
	}
	switch args[0] {
	case "status":
		if payloads.CachedAvailable() {
			fmt.Printf("payloads: cached subset ready at %s (commit %s)\n", payloads.CacheRoot(), payloads.PinnedCommit[:12])
		} else {
			fmt.Println("payloads: not fetched yet — run `shikari payloads fetch --yes` (one-time ~22 MB upstream download, 261 KB kept, SHA-256 verified). Without it payload mode is named-degraded; built-in magic payloads still run.")
		}
		return nil
	case "fetch":
		yes := false
		for _, a := range args[1:] {
			if a == "--yes" || a == "-y" {
				yes = true
			}
		}
		if !yes {
			fmt.Printf("would download %s\n(pinned commit %s, archive + per-file SHA-256 verified, only mapped files kept, into %s)\nRe-run with --yes to consent. Nothing downloaded.\n", payloads.FetchURL, payloads.PinnedCommit[:12], payloads.CacheRoot())
			return nil
		}
		res, err := payloads.Fetch(context.Background(), nil)
		if err != nil {
			return err
		}
		if res.AlreadyCached {
			fmt.Printf("payloads: already cached at %s (%d files)\n", res.Root, res.FilesFetched)
		} else {
			fmt.Printf("payloads: fetched %d files (%d bytes kept) to %s, SHA-256 verified\n", res.FilesFetched, res.BytesFetched, res.Root)
		}
		return nil
	default:
		fmt.Fprintf(os.Stderr, "unknown payloads subcommand %q\nusage: shikari payloads fetch [--yes] | shikari payloads status\n", args[0])
		return fmt.Errorf("unknown payloads subcommand")
	}
}
