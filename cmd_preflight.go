// `shikari discover|hunt|validate` credential pre-flight hook
// (cred-lane Phase 2, Batch 2; DESIGN.md §3.4–§3.5, §6).
//
// At run start — before the first request — each API tool the
// run is about to use gets its credential resolved (store →
// env → the tool's own config file, via core/preflight on
// keys.ToolConfigResolver — Batch 3) and validated (cached
// verdict reused when fresh, else the §1 lightweight
// endpoint). The compact table prints to stdout, the same data is written as
// JSON to preflight-credentials.json next to the run outputs
// (the §6 run-manifest hook — no --json run flag exists in this
// tree yet, so the file IS the manifest), and --require-keys
// turns a missing/invalid/expired key into a hard error before
// the run starts.
//
// Per-tool, not global: discover pre-flights asnmap + uncover
// (8 providers) + cloudlist; hunt pre-flights wpscan + nuclei;
// validate pre-flights interactsh-client (PDCP) only when an
// h07_ssrf candidate exists, else the table is empty and no
// credential is validated. A run that only needs wpscan never
// blocks on a missing Shodan key.
//
// Wiring (main.go) is NOT in this file: the integration step
// adds the three hook calls (cmdDiscover, cmdHunt, cmdValidate).
// This file only defines the hook; it does not touch the
// runners themselves — the runners still decide whether a tool
// runs (WordPress fingerprint for wpscan, scope checks, ...);
// pre-flight only reports the credential verdict and, under
// --require-keys, refuses the run.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/preflight"
	"shikari/core/provision"
	"shikari/tools"
)

// runCredentialPreflight runs the pre-flight for a command
// (discover/hunt), prints the table, writes the JSON manifest
// under outDir, and — when --require-keys is passed — returns a
// hard error before the run starts if a missing/invalid/expired
// key blocks a tool the run would use. Without the flag the run
// continues degraded/skipped per tool (the table is the record).
func runCredentialPreflight(cmd string, args []string, outDir string) (*preflight.Report, error) {
	return runPreflight(cmd, args, preflight.SpecsForCommand(cmd, false), outDir)
}

// runValidatePreflight is the validate hook: specs depend on
// the candidates (interactsh-client only when an h07_ssrf
// candidate exists). With no SSRF candidate the table is empty
// and nothing is validated.
func runValidatePreflight(args []string, cands []core.Candidate) (*preflight.Report, error) {
	hasSSRF := false
	for _, cd := range cands {
		if cd.Module == "h07_ssrf" {
			hasSSRF = true
			break
		}
	}
	return runPreflight("validate", args, preflight.SpecsForCommand("validate", hasSSRF), ".")
}

func runPreflight(cmd string, args []string, specs []preflight.ToolSpec, outDir string) (*preflight.Report, error) {
	st, err := loadKeysStore(args)
	if err != nil {
		// A malformed store is a real error — but pre-flight
		// must never fail a run that needs no credential at
		// all. With no specs, report the empty table and go on.
		if len(specs) == 0 {
			rep := &preflight.Report{Command: cmd, GeneratedAt: time.Now().Format(time.RFC3339), Rows: []preflight.Row{}}
			preflight.PrintTable(os.Stdout, rep)
			return rep, nil
		}
		return nil, fmt.Errorf("pre-flight: cannot load credential store: %v", err)
	}
	eng := preflight.New(st, keysValidator)
	// Batch 3: the full §3.1 chain — store → env → the tool's
	// own config file. New defaults to the Batch 1 resolver
	// (store → env); the tool-config leg is wired here, so the
	// engine never hardcodes it and a tool-config key
	// pre-flights as present (validated live, never cached).
	eng.Resolver = keys.ToolConfigResolver{Store: st}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	rep, err := eng.Check(ctx, cmd, specs)
	if err != nil {
		return nil, fmt.Errorf("pre-flight: %v", err)
	}
	rep.RequireKeys = hasFlag(args, "--require-keys")
	preflight.PrintTable(os.Stdout, rep)
	// JSON manifest (best-effort: a write failure is a warning,
	// never a run failure — the table already printed).
	manifest := filepath.Join(outDir, "preflight-credentials.json")
	if err := writePreflightManifestMerged(manifest, rep); err != nil {
		fmt.Printf("pre-flight: warning: could not write %s: %s\n", manifest, core.Redact(err.Error()))
	}
	if rep.RequireKeys {
		if err := rep.RequireKeysError(); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// printToolsRunPreflight is the tools-run lane D start-of-run
// queue: approve-gated tools that will NOT run without explicit
// approval, missing binaries with their install command, and
// WSL-missing linux tools with their apt command -- printed
// BEFORE the hunt, never discovered as silent skips in the
// report afterwards. Counts are distinct tools; manual/
// never-auto and linux-only-without-WSL rows are excluded from
// the missing queue (they are not this run's to fix).
func printToolsRunPreflight(args []string) {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return
	}
	contracts := map[string]tools.ToolContract{}
	if all, err := tools.Contracts(); err == nil {
		for _, c := range all {
			contracts[strings.ToLower(c.Name)] = c
		}
	}
	payloadArmed := (hasFlag(args, "--payloads") || autoApproveOn(args)) && approveHas(args, "payloads")
	var approveQueue, missing, wslMissing []string
	distro, wslOK := tools.WSLAvailable()
	var wslBins []string
	wslByBinary := map[string]string{}
	for _, t := range cat.Tools {
		c, has := contracts[strings.ToLower(t.Name)]
		manual := has && (!c.FeedsHunt || c.Trigger == "never-auto" || c.Trigger == "manual")
		if manual {
			continue
		}
		if !t.SupportsCurrentOS() {
			if wslOK {
				wslBins = append(wslBins, t.Binary)
				wslByBinary[t.Binary] = t.Name
			}
			continue
		}
		if _, _, ok := tools.Resolve(t.Binary); !ok {
			missing = append(missing, t.Name+" (install: shikari tools install "+t.Name+")")
			continue
		}
		if has && c.ApproveGate != "" && c.ApproveGate != "none" {
			if autoApproveOn(args) {
				continue // --auto-approve grants every gate class this run
			}
			if c.ApproveGate == "payload" && payloadArmed {
				continue
			}
			approveQueue = append(approveQueue, t.Name+" ["+c.ApproveGate+"]")
		}
	}
	if wslOK && len(wslBins) > 0 {
		present := tools.WSLPresentBatch(distro, wslBins)
		for _, b := range wslBins {
			if !present[b] {
				name := wslByBinary[b]
				hint := ""
				if t := tools.LookupTool(name); t != nil {
					hint = tools.WSLInstallHint(distro, t)
				}
				wslMissing = append(wslMissing, name+" ("+hint+")")
			}
		}
	}
	sort.Strings(approveQueue)
	sort.Strings(missing)
	sort.Strings(wslMissing)
	fmt.Printf("tools preflight: approve-gated not running without approval: %d distinct tool(s)%s\n", len(approveQueue), queueSuffix(approveQueue))
	if len(approveQueue) > 0 && !payloadArmed {
		fmt.Println("  next action: re-run with --payloads --approve payloads for payload-class tools; exploit-class needs its explicit --approve <class>-exploit (one value per run)")
	}
	fmt.Printf("tools preflight: missing binaries (blocked, not covered): %d distinct tool(s)%s\n", len(missing), queueSuffix(missing))
	// Hunt-next5: WSL is a Windows concept; on Linux this
	// line printed "linux-only tools blocked" on a Linux
	// hunt where they were running natively. Windows only.
	if wslOK {
		fmt.Printf("tools preflight: WSL (%s) missing linux tools: %d distinct tool(s)%s\n", distro, len(wslMissing), queueSuffix(wslMissing))
	} else if runtime.GOOS == "windows" {
		fmt.Println("tools preflight: WSL not available -- linux-only tools blocked; " + tools.WSLWarning())
	}
	// Hunt-next5: wordlist/template provision was the silent
	// root blocker for ffuf/gobuster/feroxbuster/nuclei/arjun
	// in the lab hunt and the hunt never named the consent
	// command. Name it once, download nothing here.
	if st := provision.GetStatus(); !st.Ready() {
		// Hunt-next7: wordlist flows fall back to hunt-derived
		// corpus terms (no download); nuclei templates have
		// no corpus substitute and stay provision-blocked.
		fmt.Printf("tools preflight: provision data missing (wordlists missing: %s; nuclei templates ready: %v) -- wordlist flows use hunt-derived corpus terms until: shikari provision fetch --yes (one-time consent, pinned SHA-256); nuclei template flows stay blocked without it\n",
			strings.Join(st.WordlistsMiss, ","), st.TemplatesReady)
	}
}

func queueSuffix(items []string) string {
	if len(items) == 0 {
		return ""
	}
	shown := items
	more := ""
	if len(shown) > 12 {
		more = fmt.Sprintf(" ... +%d more (shikari tools status)", len(shown)-12)
		shown = shown[:12]
	}
	return ": " + strings.Join(shown, ", ") + more
}

// requireKeysBlocked is the test seam for the --require-keys
// decision (the engine's Report method, kept here so root
// tests can reach it without importing the engine internals).
func requireKeysBlocked(rep *preflight.Report) []preflight.Row {
	return rep.BlockedByRequireKeys()
}

// writePreflightManifestMerged preserves every phase's
// preflight record in one manifest (commands[]), plus a
// per-command file. The old single-report overwrite let the
// validate phase (0 rows) erase discover's keys 0/19 record,
// so the report could not account key-blocked tools at all.
// Top-level command/rows stay the latest NON-EMPTY report
// for existing readers (TUI keys strip).
func writePreflightManifestMerged(path string, rep *preflight.Report) error {
	type merged struct {
		*preflight.Report
		Commands []*preflight.Report `json:"commands"`
	}
	var prev merged
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &prev)
	}
	cmds := prev.Commands
	if len(cmds) == 0 && prev.Report != nil && prev.Command != "" {
		cmds = []*preflight.Report{prev.Report}
	}
	replaced := false
	for i, c := range cmds {
		if c.Command == rep.Command {
			// Empty re-check never erases a recorded phase.
			if len(rep.Rows) > 0 || len(c.Rows) == 0 {
				cmds[i] = rep
			}
			replaced = true
		}
	}
	if !replaced {
		cmds = append(cmds, rep)
	}
	top := rep
	if len(rep.Rows) == 0 && prev.Report != nil && len(prev.Rows) > 0 {
		top = prev.Report
	}
	out, err := json.MarshalIndent(merged{Report: top, Commands: cmds}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		return err
	}
	perCmd := filepath.Join(filepath.Dir(path), "preflight-credentials-"+rep.Command+".json")
	return preflight.WriteManifest(perCmd, rep)
}
