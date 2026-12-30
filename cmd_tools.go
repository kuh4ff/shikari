// `shikari tools` — bundled recon-tools management.
//
//	shikari tools list [--category X] [--installed|--missing]
//	shikari tools install <name|category:<cat>|all> [--yes]
//	shikari tools verify [--name X]
//	shikari tools status
//	shikari tools dir
//
// Installs never run a tool whose catalog entry is missing, and
// `install all` asks for confirmation unless --yes is given.
// Wiring (main.go) is NOT in this file: the integration step adds
// the `case "tools"` line to main's switch. This file only
// defines cmdTools; it does not touch hunt, auto or discover.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"shikari/core/keys"
	"shikari/core/preflight"
	"shikari/tools"
)

const toolsUsage = `Usage: shikari tools <list|install|verify|status|repair|dir|pipelines|contracts>

Bundled recon-tools management (tools/catalog.json, embedded in
the binary; SHIKARI_TOOLS_CATALOG overrides the path).
Binaries resolve bundled-dir FIRST, then $SHIKARI_TOOLS_DIR,
~/workspace/bin, ~/bin, the exe dir, then PATH — a tool in the
bundled dir works from a fresh directory with no PATH setup.
  tools list [--category X] [--installed|--missing] [--credential-status]
            table: name, category, binary, method, status
            (installed via <source> / missing).
            --credential-status switches to the credential table
            (cred-lane Batch 2): name, needs-key (yes/no),
            key (ok/missing/invalid/expired/quota_exhausted/
            unknown), install status, unlocks (one line, §1).
            The key column is the STORED/cached status only —
            listing tools never makes a network call.
  tools install <name...> [category:<cat>] [all] [--yes]
            install one or more tools (every name given is
            installed, distinct; unknown names fail loudly
            before anything installs), a category, or everything.
            ` + "`all`" + ` asks for confirmation unless --yes.
            Never installs a tool with no catalog entry.
  tools verify [--name X]
            run --version/--help on every tool (or one) and
            report ok + the version line.
  tools status [--repair]
            counts (total / installed-verified / missing /
            linux-only, per category), the bundled dir path and
            its free space. READ-ONLY by default (wave8): no
            repair, no manifest prune. --repair runs the full
            auto-repair first (plan/71); tools repair is the
            explicit repair command. Linux-only catalog
            entries (platforms exclude this OS) are counted
            separately as linux-only, never as missing (plan/81):
            catalog 152 = 111 web-pipeline + 41 non-web by
            design; linux-only web gap is 17 (lane E4/F1).
  tools repair
            run the full auto-repair pass now: every manifest
            entry whose binary is gone is reinstalled from its
            recorded source (bounded: 10 repairs / 10 min),
            and tools present on disk but missing from the
            manifest are recorded. Prints one line per outcome.
  tools dir
            print the bundled dir path.
  tools contracts [name]
            wave9 Phase 2 output contracts for all 152 catalog
            tools: lane (windows/wsl), produces/consumes asset
            kinds, parser, routing, install trigger, or the
            manual-only justification. With a name, one tool's
            full contract + on-demand install plan (official
            source, checksum policy, approval, WSL blocked state).
  tools pipelines [name]
            per-tool pipeline definitions (tools/pipelines.json):
            with no name, one line per web-pipeline tool
            (name, phases, verified/unverified invocations,
            empty-output behaviour); with a name, the full
            definition: invocations, parse spec, downstream,
            fallback/skip. Non-web tools are listed as excluded
            with their reason, never as pipelines.
`

// cmdTools runs `shikari tools <subcommand>`.
func cmdTools(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(toolsUsage)
		return nil
	}
	switch args[0] {
	case "list":
		return cmdToolsList(args[1:])
	case "install":
		return cmdToolsInstall(args[1:])
	case "verify":
		return cmdToolsVerify(args[1:])
	case "status":
		return cmdToolsStatus(args[1:])
	case "repair":
		return cmdToolsRepair()
	case "dir":
		fmt.Println(tools.BundledDir())
		if g := toolsPathGuidance(); g != "" {
			fmt.Println(g)
		}
		return nil
	case "pipelines":
		return cmdToolsPipelines(args[1:])
	case "contracts":
		return cmdToolsContracts(args[1:])
	default:
		return fmt.Errorf("unknown tools subcommand %q\n\n%s", args[0], toolsUsage)
	}
}

// cmdToolsPipelines prints per-tool pipeline definitions from
// tools/pipelines.json (plan/67): the whole web pipeline as a
// table, or one tool's full definition. A name that is a non-web
// tool prints its exclusion reason instead of a pipeline.
func cmdToolsPipelines(args []string) error {
	p, err := tools.LoadPipelines()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		fmt.Printf("per-tool pipelines: %d web-pipeline tools, %d non-web excluded (catalog %d; executed counts use the %d denominator)\n",
			p.TotalWebPipeline, p.TotalNonWebExcluded, tools.CatalogToolsTotal, tools.WebPipelineTools)
		fmt.Printf("%-18s %-22s %-10s %s\n", "name", "phases", "flags", "empty")
		for _, pipe := range p.Tools {
			phases := map[string]bool{}
			verified, total := 0, 0
			for _, inv := range pipe.Invocations {
				phases[inv.Phase] = true
				total++
				if inv.FlagsVerified {
					verified++
				}
			}
			var ph []string
			for _, want := range []string{"discover", "hunt", "validate"} {
				if phases[want] {
					ph = append(ph, want)
				}
			}
			empty := pipe.Empty.Action
			if pipe.Empty.Action == "fallback" {
				empty += ":" + pipe.Empty.Fallback
			}
			fmt.Printf("%-18s %-22s %d/%d ok   %s\n", pipe.Name, strings.Join(ph, ","), verified, total, empty)
		}
		return nil
	}
	name := args[0]
	if pipe, ok := p.PipelineFor(name); ok {
		fmt.Printf("pipeline %s (%s, %s)\n  purpose: %s\n  inputs: %s\n  outputs: %s\n  downstream: %s\n",
			pipe.Name, pipe.Binary, pipe.Category, pipe.Purpose, pipe.Inputs, pipe.Outputs, strings.Join(pipe.Downstream, ", "))
		for _, inv := range pipe.Invocations {
			ver := "UNVERIFIED"
			if inv.FlagsVerified {
				ver = "verified"
			}
			fmt.Printf("  %s/%s [%s]: %s %s  (stdin: %s)\n    %s\n",
				inv.Phase, inv.Variant, ver, pipe.Binary, strings.Join(inv.Argv, " "), inv.Stdin, inv.Verification)
		}
		fmt.Printf("  parse: %s -> %s (fields: %s; parser: %s)\n  empty: %s",
			pipe.Parse.Format, pipe.Parse.Artifact, strings.Join(pipe.Parse.Fields, ", "), pipe.Parse.Parser, pipe.Empty.Action)
		if pipe.Empty.Action == "fallback" {
			fmt.Printf(" -> %s", pipe.Empty.Fallback)
		}
		fmt.Printf(" — %s\n  notes: %s\n", pipe.Empty.Reason, pipe.Notes)
		return nil
	}
	if ex, ok := p.Excluded(name); ok {
		fmt.Printf("%s is %s, not a web-pipeline tool — excluded from web hunts.\n  reason: %s\n", ex.Name, ex.Class, ex.Reason)
		return nil
	}
	return fmt.Errorf("no pipeline or exclusion for %q", name)
}

func cmdToolsList(args []string) error {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return err
	}
	if w := tools.CatalogStalenessWarning(); w != "" {
		fmt.Println(w)
	}
	category := flagVal(args, "--category", "")
	onlyInstalled := hasFlag(args, "--installed")
	onlyMissing := hasFlag(args, "--missing")
	// Cred-lane Batch 2 (§6): --credential-status switches to
	// the credential table. The key column reuses the §1 table
	// (core/preflight) as its data source and shows the
	// stored/cached status only — no network call, so listing
	// stays fast even with 253 tools.
	credStatus := hasFlag(args, "--credential-status")
	var credStore *keys.Store
	if credStatus {
		var err error
		credStore, err = loadKeysStore(args)
		if err != nil {
			return fmt.Errorf("tools list: cannot load credential store: %v", err)
		}
	}
	if credStatus {
		fmt.Printf("%-16s %-9s %-16s %-12s %s\n", "name", "needs-key", "key", "status", "unlocks")
	} else {
		fmt.Printf("%-16s %-14s %-14s %-16s %s\n", "name", "category", "binary", "method", "status")
	}
	// Plan/88: one batched WSL presence check for all linux-only
	// tools, so the list does not spawn one WSL call per tool.
	wslDistro, wslOK := tools.WSLAvailable()
	var wslPresent map[string]bool
	if wslOK {
		var linuxBins []string
		for i := range cat.Tools {
			if !cat.Tools[i].SupportsCurrentOS() {
				linuxBins = append(linuxBins, cat.Tools[i].Binary)
			}
		}
		wslPresent = tools.WSLPresentBatch(wslDistro, linuxBins)
	}
	shown := 0
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if category != "" && t.Category != category {
			continue
		}
		if credStatus {
			// Credential table: one compact row per tool
			// (name, needs-key, key, install status, unlocks).
			// The --installed/--missing filters still apply.
			tc := preflight.CredentialStatus(credStore, t.Name)
			needs := "no"
			if tc.NeedsKey {
				needs = "yes"
			}
			short := "unsupported"
			installed := false
			if t.SupportsCurrentOS() {
				if _, _, ok := tools.Resolve(t.Binary); ok {
					installed = true
				}
			}
			if onlyInstalled && !installed {
				continue
			}
			if onlyMissing && installed {
				continue
			}
			if t.SupportsCurrentOS() {
				short = "missing"
				if installed {
					short = "installed"
				}
			}
			fmt.Printf("%-16s %-9s %-16s %-12s %s\n", t.Name, needs, tc.Key, short, tc.Unlocks)
			shown++
			continue
		}
		// Linux-only on this OS is neither installed nor missing
		// (plan/81): a same-named Windows binary (nslookup.exe,
		// curl.exe, ...) is not the catalog tool, so Resolve
		// must not promote it to "installed". The buckets match
		// `tools status`: installed / missing / linux-only.
		if !t.SupportsCurrentOS() {
			if onlyInstalled || onlyMissing {
				continue
			}
			// Plan/88: dynamic execution. A linux-only tool is
			// runnable when WSL has a distro; when there is no
			// WSL the tool itself warns to install WSL or Linux.
			status := t.PlatformReason(runtime.GOOS) + " \u2014 " + tools.WSLWarning()
			if wslOK {
				status = tools.WSLStatusLine(wslDistro, wslPresent[t.Binary], t)
			}
			if p, src, ok := tools.Resolve(t.Binary); ok {
				status += "; native binary present via " + src + " (" + p + ") — runnable, but not catalog-installed"
			}
			fmt.Printf("%-16s %-14s %-14s %-16s %s\n", t.Name, t.Category, t.Binary, t.Method, status)
			shown++
			continue
		}
		p, src, ok := tools.Resolve(t.Binary)
		if onlyInstalled && !ok {
			continue
		}
		if onlyMissing && ok {
			continue
		}
		status := "missing"
		if ok {
			status = "installed via " + src + " (" + p + ")"
		}
		fmt.Printf("%-16s %-14s %-14s %-16s %s\n", t.Name, t.Category, t.Binary, t.Method, status)
		shown++
	}
	fmt.Printf("\ntools list: %d tool(s) shown (catalog %s, %d total)\n", shown, tools.CatalogPath(), len(cat.Tools))
	fmt.Println("missing a tool? install it with: shikari tools install <name>  (or category:<cat>, or all)")
	return nil
}

func cmdToolsInstall(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: shikari tools install <name|category:<cat>|all> [--yes] (see `shikari tools list`)")
	}
	if w := tools.CatalogStalenessWarning(); w != "" {
		fmt.Println(w)
	}
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return err
	}
	// fix1624: every non-flag arg is a target. Previously only
	// args[0] installed and the rest were silently ignored.
	// Backend audit: unknown flags were silently ignored too
	// (tools install sqlmap --yse installed anyway), and
	// category:/wsl: targets were not validated up front, so
	// a multi-target run installed the early targets before
	// failing on a typo'd later one. Strict parse + validate
	// EVERY target before anything installs.
	var targets []string
	seenT := map[string]bool{}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if a != "--yes" {
				return fmt.Errorf("tools install: unknown flag %q (only --yes is accepted) - nothing installed", a)
			}
			continue
		}
		if !seenT[a] {
			seenT[a] = true
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("usage: shikari tools install <name|category:<cat>|all> [--yes] (see `shikari tools list`)")
	}
	yes := hasFlag(args, "--yes")
	if yes {
		// --yes is also consent for the per-user Go bootstrap
		// fallback (pinned official Go tarball, SHA-256
		// verified, no sudo) when a go tool has no prebuilt
		// route and no system Go. Without --yes it is never
		// fetched silently; the error names the re-run.
		tools.SetGoBootstrapConsent(true)
	}
	for _, t := range targets {
		if err := validateToolsInstallTarget(cat, t); err != nil {
			return err
		}
	}
	if len(targets) > 1 {
		failed := 0
		for _, t := range targets {
			sub := []string{t}
			if yes {
				sub = append(sub, "--yes")
			}
			if err := cmdToolsInstall(sub); err != nil {
				fmt.Printf("fail target %s: %s\n", t, err)
				failed++
			}
		}
		fmt.Printf("tools install: %d target(s) distinct, %d ok, %d failed\n", len(targets), len(targets)-failed, failed)
		if failed > 0 {
			return fmt.Errorf("%d target(s) failed to install", failed)
		}
		return nil
	}
	target := targets[0]
	// Lane F: wsl:core | wsl:all | wsl:category:<cat> auto-
	// installs the linux-only pack INSIDE the WSL distro
	// (approval = this explicit command; --yes not required
	// for core/category, required for wsl:all like install all).
	if strings.HasPrefix(target, "wsl:") {
		pack := strings.TrimPrefix(target, "wsl:")
		if pack == "all" && !yes {
			fmt.Println("tools install wsl:all installs every linux-only tool inside WSL - re-run with --yes after checking disk (disk guard still applies)")
			return nil
		}
		res, err := tools.InstallWSLPack(context.Background(), tools.WSLPackOptions{
			Pack: pack,
			Progress: func(ev tools.WSLInstallEvent) {
				if ev.Tool != "" {
					fmt.Printf("[%s] %s: %s\n", ev.Status, ev.Tool, ev.Detail)
				} else {
					fmt.Printf("[%s] %s\n", ev.Status, ev.Detail)
				}
			},
		})
		if err != nil {
			return err
		}
		fmt.Printf("tools install wsl:%s: %d planned = %d already + %d installed + %d failed/blocked (distinct, distro %s)\n",
			pack, res.Planned, res.Already, res.Installed, res.Planned-res.Already-res.Installed, res.Distro)
		if res.Already+res.Installed < res.Planned {
			return fmt.Errorf("%d linux tool(s) failed/blocked - re-run to resume", res.Planned-res.Already-res.Installed)
		}
		return nil
	}
	var entries []*tools.Tool
	switch {
	case target == "all":
		for i := range cat.Tools {
			entries = append(entries, &cat.Tools[i])
		}
		if !yes {
			reader := bufio.NewReader(os.Stdin)
			confirmed := false
			for attempt := 0; attempt < 2 && !confirmed; attempt++ {
				fmt.Printf("install all %d tool(s) from the catalog into %s? [y/N] ", len(entries), tools.BundledDir())
				line, _ := reader.ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans == "y" || ans == "yes" {
					confirmed = true
				} else if attempt == 0 && ans != "" && ans != "n" && ans != "no" {
					fmt.Println("not recognised - type y or yes to install, or n to abort.")
				}
			}
			if !confirmed {
				fmt.Println("install all: aborted")
				return nil
			}
			// Interactive install-all confirmation is consent
			// for the per-user Go bootstrap fallback too.
			tools.SetGoBootstrapConsent(true)
		}
	case strings.HasPrefix(target, "category:"):
		want := strings.TrimPrefix(target, "category:")
		for i := range cat.Tools {
			if cat.Tools[i].Category == want {
				entries = append(entries, &cat.Tools[i])
			}
		}
		if len(entries) == 0 {
			return fmt.Errorf("no tools in category %q", want)
		}
	default:
		entry := cat.Lookup(target)
		if entry == nil {
			return fmt.Errorf("no such tool %q in the catalog (%s) — never installs a tool whose catalog entry is missing", target, tools.CatalogPath())
		}
		entries = append(entries, entry)
	}
	// NEXT32: direct install names what will download +
	// disk preflight BEFORE the first byte (explicit command,
	// still no blank screen).
	{
		var names []string
		for _, e := range entries {
			names = append(names, e.Name)
			src := e.Package
			if e.Repo != "" {
				src = e.Repo
			}
			fmt.Printf("plan %s (%s): %s -> %s\n", e.Name, e.Method, src, tools.BundledDir())
		}
		fmt.Println(tools.PlanPreflightLine(names))
	}
	failed := 0
	for _, e := range entries {
		res, err := tools.Install(e.Name)
		if err != nil {
			fmt.Printf("fail %s (%s): %s\n", e.Name, e.Method, err)
			failed++
			continue
		}
		note := ""
		if res.Note != "" {
			note = " — " + res.Note
		}
		fmt.Printf("ok %s (%s): %s -> %s%s\n", res.Name, res.Method, res.Status, res.Path, note)
	}
	fmt.Printf("tools install: %d ok, %d failed\n", len(entries)-failed, failed)
	if failed > 0 {
		return fmt.Errorf("%d tool(s) failed to install", failed)
	}
	return nil
}

// validateToolsInstallTarget checks one install target
// against the catalog without installing anything: plain
// name, all, category:<known>, wsl:<core|all|tier1|tier2|
// category:<known>|list:<names>|tool name>.
func validateToolsInstallTarget(cat *tools.Catalog, t string) error {
	knownCategory := func(want string) bool {
		for i := range cat.Tools {
			if cat.Tools[i].Category == want {
				return true
			}
		}
		return false
	}
	switch {
	case t == "all":
		return nil
	case strings.HasPrefix(t, "category:"):
		want := strings.TrimPrefix(t, "category:")
		if want == "" || !knownCategory(want) {
			return fmt.Errorf("no tools in category %q - nothing installed; fix the name and re-run", want)
		}
		return nil
	case strings.HasPrefix(t, "wsl:"):
		pack := strings.TrimPrefix(t, "wsl:")
		switch {
		case pack == "core" || pack == "all" || pack == "tier1" || pack == "tier2":
			return nil
		case strings.HasPrefix(pack, "category:"):
			want := strings.TrimPrefix(pack, "category:")
			if want == "" || !knownCategory(want) {
				return fmt.Errorf("wsl pack %q: no tools in category %q - nothing installed", pack, want)
			}
			return nil
		case strings.HasPrefix(pack, "list:"):
			names := strings.Split(strings.TrimPrefix(pack, "list:"), ",")
			for _, n := range names {
				if n = strings.TrimSpace(n); n == "" || cat.Lookup(n) == nil {
					return fmt.Errorf("wsl pack list: no catalog tool %q - nothing installed", n)
				}
			}
			return nil
		default:
			if cat.Lookup(pack) == nil {
				return fmt.Errorf("wsl pack %q: no catalog tool with that name (use core, all, category:<cat>, or a tool name) - nothing installed", pack)
			}
			return nil
		}
	default:
		if cat.Lookup(t) == nil {
			return fmt.Errorf("no such tool %q in the catalog (%s) - nothing installed; fix the name and re-run", t, tools.CatalogPath())
		}
		return nil
	}
}

func cmdToolsVerify(args []string) error {
	name := flagVal(args, "--name", "")
	if name != "" {
		res := tools.VerifyTool(name)
		if res.OK {
			fmt.Printf("ok %s: %s (%s via %s)\n", res.Name, res.Version, res.Path, res.Source)
			return nil
		}
		fmt.Printf("fail %s: %s\n", res.Name, res.Error)
		return fmt.Errorf("verification failed for %q", name)
	}
	results, err := tools.VerifyAll()
	if err != nil {
		return err
	}
	okCount, unsupportedCount := 0, 0
	for _, r := range results {
		if r.OK {
			fmt.Printf("ok %-16s %s (%s via %s)\n", r.Name, r.Version, r.Path, r.Source)
			okCount++
		} else if r.Unsupported {
			fmt.Printf("linux-only %-16s %s\n", r.Name, r.Error)
			unsupportedCount++
		} else {
			fmt.Printf("fail %-16s %s\n", r.Name, r.Error)
		}
	}
	fmt.Printf("\ntools verify: %d ok, %d failed, %d linux-only (of %d catalog tools)\n", okCount, len(results)-okCount-unsupportedCount, unsupportedCount, len(results))
	// Prune the stale manifest entries (plan/82 §10c): tools
	// that resolve but fail verification are present-but-broken
	// (kxss, enum4linux-ng) and the manifest must stop claiming
	// they are installed. A prune failure is a warning only —
	// the verification verdict above stands on its own.
	if pruned, perr := tools.PruneManifest(); perr != nil {
		fmt.Printf("tools verify: warning: stale-manifest prune failed: %s\n", perr)
	} else if len(pruned) > 0 {
		word := "entries"
		if len(pruned) == 1 {
			word = "entry"
		}
		fmt.Printf("tools verify: pruned %d stale manifest %s: %s\n", len(pruned), word, strings.Join(pruned, ", "))
	}
	if failed := len(results) - okCount - unsupportedCount; failed > 0 {
		return fmt.Errorf("%d tool(s) failed verification (linux-only tools are not failures; install missing ones with `shikari tools install <name>`)", failed)
	}
	return nil
}

// cmdToolsRepair runs the full auto-repair pass on demand
// (plan/71): reinstall every manifest entry whose binary is
// gone, from its recorded source, bounded and logged. It also
// bootstraps the manifest from disk when none exists yet.
func cmdToolsRepair() error {
	rep, err := tools.Repair(tools.DefaultRepairOptions())
	if err != nil {
		return err
	}
	fmt.Println(tools.RepairLine(rep))
	for _, o := range rep.Outcomes {
		fmt.Printf("  %s %s (%s): %s\n", o.Action, o.Name, o.Method, o.Detail)
	}
	if rep.Failed > 0 {
		return fmt.Errorf("%d tool(s) failed to repair", rep.Failed)
	}
	return nil
}

func cmdToolsStatus(args []string) error {
	// Wave8: status is read-only unless --repair is explicit.
	// --no-repair stays accepted (now the default).
	fmt.Fprintln(os.Stderr, "tools status: verifying every resolving binary (--version/--help, 10s + one 30s retry per slow tool)...")
	st, err := tools.StatusOptsProgress(!hasFlag(args, "--repair"), func(done, total int, name string) {
		fmt.Fprintf(os.Stderr, "  verified %d/%d %s\n", done, total, name)
	})
	if err != nil {
		return err
	}
	if st.CatalogWarning != "" {
		fmt.Println(st.CatalogWarning)
	}
	if st.RepairErr != "" {
		fmt.Printf("tools repair: pass failed: %s\n", st.RepairErr)
	} else if st.Repair != nil {
		fmt.Println(tools.RepairLine(st.Repair))
		for _, o := range st.Repair.Outcomes {
			fmt.Printf("  %s %s (%s): %s\n", o.Action, o.Name, o.Method, o.Detail)
		}
	}
	fmt.Printf("tools status: %d catalog total = %d installed-verified + %d missing (this OS) + %d linux-only + %d broken", st.Total, st.Installed, st.Missing, st.Unsupported, st.Broken)
	if st.Broken > 0 {
		fmt.Printf(" (broken = resolve but fail --version/--help, not counted as installed)")
	}
	if st.Unsupported > 0 {
		fmt.Printf(" (linux-only cannot run on %s - Linux ELF/.deb binaries, not installable here", runtime.GOOS)
		if st.NativeUnsupported > 0 {
			fmt.Printf("; %d of them resolve+verify natively today", st.NativeUnsupported)
		}
		fmt.Printf(")")
	}
	fmt.Println()
	for _, c := range st.Categories {
		fmt.Printf("  %-14s %d installed, %d missing", c.Category, c.Installed, c.Missing)
		if c.Broken > 0 {
			fmt.Printf(", %d broken", c.Broken)
		}
		fmt.Println()
	}
	if len(st.BrokenTools) > 0 {
		fmt.Println("broken tools:")
		for _, b := range st.BrokenTools {
			fmt.Printf("  %-16s %s\n", b.Name, b.Reason)
		}
	}
	if st.PruneErr != "" {
		fmt.Printf("tools status: warning: stale-manifest prune failed: %s\n", st.PruneErr)
	} else if len(st.Pruned) > 0 {
		word := "entries"
		if len(st.Pruned) == 1 {
			word = "entry"
		}
		fmt.Printf("tools status: pruned %d stale manifest %s: %s\n", len(st.Pruned), word, strings.Join(st.Pruned, ", "))
	}
	if len(st.Reconciled) > 0 {
		fmt.Printf("tools status: registered %d present-but-unregistered verified tool(s) in installed.json: %s\n", len(st.Reconciled), strings.Join(st.Reconciled, ", "))
	}
	if st.ReconcileErr != "" {
		fmt.Printf("tools status: warning: manifest reconcile failed: %s\n", st.ReconcileErr)
	}
	for _, e := range tools.LoadInstallState() {
		if e.State == "partial" || e.State == "failed" {
			part := ""
			if e.PartPath != "" {
				part = " part=" + e.PartPath
			}
			fmt.Printf("install-state %s %s: %s%s (resume: shikari tools install %s --yes)\n", e.State, e.Name, e.Detail, part, e.Name)
		}
	}
	fmt.Printf("bundled dir: %s\n", st.BundledDir)
	if st.FreeErr != "" {
		fmt.Printf("free space: unknown (%s)\n", st.FreeErr)
	} else {
		fmt.Printf("free space: %d MB\n", st.FreeBytes/(1024*1024))
	}
	fmt.Println("resolution order:")
	for _, l := range tools.ResolutionOrderLabels() {
		fmt.Printf("  %s\n", l)
	}
	return nil
}

// cmdToolsContracts prints wave9 Phase 2 contracts: census + one
// line per tool, or one tool's full contract + install plan.
func cmdToolsContracts(args []string) error {
	all, err := tools.Contracts()
	if err != nil {
		return err
	}
	cen, err := tools.ValidateContracts(all)
	if err != nil {
		return err
	}
	distro, wslOK := tools.WSLAvailable()
	if len(args) > 0 {
		c, ok, err := tools.ContractByName(args[0])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("tools contracts: %q not in catalog", args[0])
		}
		plan := tools.PlanInstall(c, distro)
		fmt.Printf("%s [%s] lane=%s pack=%s category=%s flow=%s\n", c.Name, c.Label(), c.Lane, c.Pack, c.Category, c.FlowClass)
		fmt.Printf("  consumes=%v produces=%v parser=%s granularity=%s approve=%s\n", c.Consumes, c.Produces, c.Parser, c.Granularity, c.ApproveGate)
		fmt.Printf("  routing=%v fields=%v rate_flag=%q deps=%v\n", c.Routing, c.RoutingField, c.RateFlag, c.Deps)
		if c.ManualJust != "" {
			fmt.Printf("  manual-only: %s - %s\n", c.ManualJust, c.ManualNote)
		}
		fmt.Printf("  install: method=%s trigger=%s source=%s\n", plan.Method, plan.Trigger, plan.OfficialSource)
		fmt.Printf("  checksum: %s\n  target=%s approval_required=%v auto_run=%v %s\n",
			plan.ChecksumPolicy, plan.TargetDir, plan.ApprovalRequired, plan.AutoRun, plan.Blocked)
		return nil
	}
	fmt.Printf("tool contracts: %d total, %d distinct, feeds-hunt %d, manual-only %d, unlabelled %d\n",
		cen.Total, cen.Distinct, cen.FeedsHunt, cen.Manual, cen.Unlabelled)
	fmt.Printf("lanes: either %d, windows %d, wsl %d (wsl distro %q available=%v)\n",
		cen.EitherLane, cen.WindowsLane, cen.WSLLane, distro, wslOK)
	for _, c := range all {
		fmt.Printf("%-22s %-28s lane=%-7s pack=%-6s produces=%v trigger=%s\n",
			c.Name, c.Label(), c.Lane, c.Pack, c.Produces, c.Trigger)
	}
	return nil
}
