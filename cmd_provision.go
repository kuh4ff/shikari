package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"shikari/core/provision"
)

// cmdProvision: `shikari provision fetch [--yes]` downloads
// the pinned wordlists (SecLists subset, MIT) + nuclei
// templates subset (http/dast/helpers, MIT) from upstream
// GitHub at pinned commits, SHA-256 verified, into the
// per-user cache. Explicit consent only: without --yes it
// prints what would happen and downloads nothing.
// `shikari provision status` reports cache state. These are
// the wordlist/template inputs the tuned multiflow scan
// flows (ffuf/arjun/nuclei/dnsx.f5) stamp at execution;
// without them those flows stay named provision-missing
// argv-gap, never guessed.
func cmdProvision(args []string) error {
	if len(args) == 0 {
		fmt.Println("usage: shikari provision fetch [--yes] | shikari provision status")
		return nil
	}
	switch args[0] {
	case "status":
		st := provision.GetStatus()
		if st.Ready() {
			fmt.Printf("provision: ready at %s (wordlists %s; nuclei templates %d ids, commits seclists %s + nuclei-templates %s)\n",
				st.Root, strings.Join(st.WordlistsReady, ","),
				st.TemplateCount, provision.SecListsCommit[:12],
				provision.NucleiTemplatesCommit[:12])
		} else {
			fmt.Printf("provision: not fetched yet (missing wordlists: %s; templates ready: %v) — run `shikari provision fetch --yes` (one-time ~11 MB upstream download, SHA-256 verified). Without it ffuf/arjun/nuclei/dnsx-brute multiflow flows stay named provision-missing argv-gap.\n",
				strings.Join(st.WordlistsMiss, ","), st.TemplatesReady)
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
			fmt.Printf("would download:\n")
			for _, f := range provision.WordlistFiles {
				fmt.Printf("  %s\n", provision.WordlistFetchURL(f))
			}
			fmt.Printf("  %s\n(pinned commits seclists %s + nuclei-templates %s, per-file + archive SHA-256 verified, only http/dast/helpers template subsets kept, into %s)\nRe-run with --yes to consent. Nothing downloaded.\n",
				provision.NucleiTemplatesFetchURL,
				provision.SecListsCommit[:12],
				provision.NucleiTemplatesCommit[:12],
				provision.CacheRoot())
			return nil
		}
		res, err := provision.Fetch(context.Background(), nil)
		if err != nil {
			return err
		}
		if res.AlreadyCached {
			fmt.Printf("provision: already cached at %s (%d wordlists, %d template ids)\n",
				res.Root, res.Wordlists, res.TemplateIDs)
		} else {
			fmt.Printf("provision: fetched %d wordlists + %d template files (%d template ids, %d bytes kept) to %s, SHA-256 verified\n",
				res.Wordlists, res.TemplateFiles, res.TemplateIDs, res.BytesKept, res.Root)
		}
		return nil
	default:
		fmt.Fprintf(os.Stderr, "unknown provision subcommand %q\nusage: shikari provision fetch [--yes] | shikari provision status\n", args[0])
		return fmt.Errorf("unknown provision subcommand")
	}
}
