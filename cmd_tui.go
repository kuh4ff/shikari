// TUI wiring (plan/40, redesigned plan/81): `shikari tui` opens
// the SESSION screen first — New session / past sessions / quit —
// never the old dashboard dump. A new session asks for a target
// (any host/URL), confirms adding it to scope.yaml, then runs
// discover + hunt --safe in its own fresh session directory
// while the live screen shows phases, tools, URLs, payloads and
// brain lines. q detaches (scan keeps running, resumable from
// the session list); Ctrl+C stops with a saved stop record.
// `hunt --tui` / `auto --tui` feed the same live screen.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/fang"
	"github.com/spf13/cobra"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/events"
	"shikari/core/keys"
	"shikari/core/sessions"
	"shikari/tui"
)

// liveVerbose is set by the persistent `tui --verbose` flag:
// the live screen starts in full event-stream mode (same as
// pressing v at runtime).
var liveVerbose bool

// cmdTUI runs `shikari tui [--dir <dir>]` (session screen first),
// `shikari tui new` (scripted new session), `shikari tui wizard`
// (init wizard), `shikari tui live` (live polling screen),
// `shikari tui auth` (cookie editor) and `shikari tui pipeline`
// (session pipeline, used by the live screen's detach path).
// The Cobra tree is executed through Fang for styled help and
// errors — for this command only; the rest of the CLI keeps its
// hand-rolled dispatch.
func cmdTUI(args []string) error {
	root := &cobra.Command{
		Use:   "tui",
		Short: "Interactive terminal UI: session screen, target input, live run, results",
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			return cmdTUISession(dir)
		},
	}
	root.Flags().String("dir", ".", "base directory holding sessions/ and config/scope.yaml")
	root.PersistentFlags().BoolVar(&liveVerbose, "verbose", false, "full event stream on the live screen (same as pressing v)")
	newCmd := &cobra.Command{
		Use:   "new",
		Short: "Scripted new session: --target <host|URL> [--yes] [--dry-run] [--dir <base>]",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			target, _ := cmd.Flags().GetString("target")
			yes, _ := cmd.Flags().GetBool("yes")
			dry, _ := cmd.Flags().GetBool("dry-run")
			payloads, _ := cmd.Flags().GetBool("payloads")
			return cmdTUINew(dir, target, yes, dry, payloads)
		},
	}
	newCmd.Flags().String("dir", ".", "base directory holding sessions/ and config/scope.yaml")
	newCmd.Flags().String("target", "", "target host or URL to add to scope and scan")
	newCmd.Flags().Bool("yes", false, "confirm adding the target to scope without asking (non-interactive)")
	newCmd.Flags().Bool("dry-run", false, "create the session + update scope, but do not run the scan")
	newCmd.Flags().Bool("payloads", false, "send payload probes in the session hunt (same --approve gate as the CLI; default is safe mode)")
	wizard := &cobra.Command{
		Use:   "wizard",
		Short: "Init wizard: target, in-scope hosts, confirm --safe",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			return tui.RunWizard(dir)
		},
	}
	wizard.Flags().String("dir", ".", "directory to write config/scope.yaml in")
	live := &cobra.Command{
		Use:   "live",
		Short: "Live scan screen: poll a scan directory every 500ms",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			keys.SetStoreBase(tuiBaseDir(dir))
			return tui.RunLiveVerbose(dir, nil, liveVerbose)
		},
	}
	live.Flags().String("dir", ".", "scan directory to poll")
	auth := &cobra.Command{
		Use:   "auth",
		Short: "Cookie editor: paste a test-account cookie or pick a .json file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			return tui.RunAuthForm(dir)
		},
	}
	auth.Flags().String("dir", ".", "scan directory holding config/sessions.json")
	// pipeline is the detached-child entry point for the live
	// screen's q-detach (plan/82 #5): it re-runs the whole
	// session pipeline (hunt --safe, validate, report, correlate)
	// in the current directory, not just the hunt.
	pipeline := &cobra.Command{
		Use:   "pipeline",
		Short: "Session pipeline: hunt --safe, validate, report, correlate in the current directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			huntSource = "tui"
			target, _ := cmd.Flags().GetString("target")
			modules, _ := cmd.Flags().GetString("modules")
			payloads, _ := cmd.Flags().GetBool("payloads")
			// Batch 6: the detached pipeline child takes the
			// per-run aggression choice as a flag (the live
			// screen passes it through in detachArgs).
			aggressive, _ := cmd.Flags().GetBool("aggressive")
			autoApprove, _ := cmd.Flags().GetBool("auto-approve")
			// NEXT27 merge: detached child inherits the parent's
			// explicit hunt-anyway answer, never re-asks.
			if v, _ := cmd.Flags().GetBool("allow-unreachable"); v {
				sessionAllowUnreachable = true
			}
			// Next6: detached child ko card ka jawab flag
			// se milta hai; dobara nahi puchega.
			if v, _ := cmd.Flags().GetString("install-consent"); v == "yes" || v == "no" || v == "core" {
				tuiInstallConsent = v
			}
			// F1 (3 Dec 2026): the detached child runs in the
			// session dir, so it cannot find the base store by
			// CWD — the parent passes --base explicitly.
			if base, _ := cmd.Flags().GetString("base"); base != "" {
				keys.SetStoreBase(base)
			}
			if target == "" {
				return fmt.Errorf("usage: shikari tui pipeline --target <host> [--modules a01,a05] [--payloads] [--aggressive]")
			}
			// The live screen can detach (q) while discover is
			// still running (discover moved inside the scan
			// closure, tui-blank fix 2026-11-28) — the detached
			// child must then run discover first, otherwise the
			// pipeline would hunt a partial inventory.
			// discovery/done.json is written by the scan closure
			// after a successful discover; its absence means
			// discover never finished in this session dir.
			if !discoverDoneMarkerFor(target) {
				discoverArgs := discoverArgsFor(target, payloads, aggressive, autoApprove)
				if err := cmdDiscover(discoverArgs); err != nil {
					// Deepwave: same abort pattern as auto.go --
					// a discover error with a partial inventory
					// on disk must not eat hunt+validate+report.
					// No done marker on failure: a later detach
					// must re-run discover, not trust a partial.
					if _, serr := os.Stat("inventory.json"); serr != nil {
						return fmt.Errorf("pipeline discover: %w", err)
					}
					fmt.Printf("pipeline discover failed (%v) but inventory.json exists — hunt + validate + report still run (no done marker: detach re-runs discover)\n", err)
				} else if err := writeDiscoverDoneMarker(target); err != nil {
					fmt.Printf("pipeline discover: cannot write discovery/done.json: %v\n", err)
				}
			}
			return runSessionPipeline(target, modules, payloads, aggressive, autoApprove)
		},
	}
	pipeline.Flags().String("target", "", "target host to hunt")
	pipeline.Flags().String("modules", "", "hunt modules (default: all twelve groups)")
	pipeline.Flags().Bool("payloads", false, "send payload probes (same --approve gate as the CLI)")
	pipeline.Flags().Bool("aggressive", false, "aggressive depth for this run only (never saved)")
	pipeline.Flags().Bool("auto-approve", false, "auto-approve every gate for this run only (never saved)")
	pipeline.Flags().Bool("allow-unreachable", false, "parent TUI hunt-anyway answer for an unreachable target (NOT PROBED, never an approve gate)")
	pipeline.Flags().String("install-consent", "", "install-consent card answer from the parent TUI: yes|core|no (yes/core = install consent only, never an approve gate)")
	pipeline.Flags().String("base", "", "base directory holding config/keys.yaml (keys store)")
	views := &cobra.Command{
		Use:   "views",
		Short: "Frontend views: findings detail+evidence, hunt timeline, hunter matrix, theme, help (ctrl+k palette)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			return tui.RunFrontendViews(dir)
		},
	}
	views.Flags().String("dir", ".", "scan directory to view")
	// Wave8: `tui results` was documented in help but unknown as
	// a command. It is the results dashboard (Confirmed vs
	// Candidates vs Rejected, labelled, never mixed).
	results := &cobra.Command{
		Use:   "results",
		Short: "Results dashboard: Confirmed vs Candidates vs Rejected (labelled, never mixed)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			return tui.RunDashboard(dir)
		},
	}
	results.Flags().String("dir", ".", "scan directory to view")
	root.AddCommand(newCmd, wizard, live, auth, pipeline, views, results)
	root.SetArgs(args)
	return fang.Execute(context.Background(), root, fang.WithVersion(version))
}

// cmdTUISession is the `shikari tui` flow: session screen first,
// then new / resume / quit.
// cmdTUISession is the bare-shikari entry: app shell first
// (final integration), dispatching to session/live/dashboard.
func cmdTUISession(base string) error { return cmdAppShell(base) }

func cmdTUISessionLegacy(base string) error {
	if maybeDashboardBeforeTUI(tuiBaseDir(base)) {
		return nil // q at the dashboard = quit, never main
	}
	keys.SetStoreBase(tuiBaseDir(base))
	choice, err := tui.RunSessionScreen(base)
	if err != nil {
		return err
	}
	switch choice.Kind {
	case "setup":
		// Wave3-W1: TUI first-run offers the guided wizard;
		// run it in this terminal, then back to the session
		// screen. Bare `shikari` stays TUI - never forced.
		home := tuiBaseDir(base)
		if err := runSetupWizard(home, setupOpts{skip: map[string]bool{}, only: map[string]bool{}, keyFromEnv: map[string]string{}}, os.Stdin, os.Stdout); err != nil {
			fmt.Println("setup:", err)
		}
		return cmdTUISession(base)
	case "keys":
		// F2 (3 Dec 2026): pre-session keys entry — open the
		// Keys screen against the base store, then come back
		// to the session list.
		if err := tui.RunKeysScreen(base); err != nil {
			return err
		}
		return cmdTUISession(base)
	case "summary", "quit":
		return nil
	case "resume":
		if choice.Entry == nil {
			return fmt.Errorf("tui: resume chosen but no session entry")
		}
		fmt.Printf("resumed session %s (%s, %s) — showing its own data only\n",
			choice.Entry.ID, choice.Entry.Target, choice.Entry.Started)
		return tui.RunDashboard(choice.Entry.Dir)
	case "new":
		return cmdTUINewSession(base)
	default:
		return fmt.Errorf("tui: unknown session choice %q", choice.Kind)
	}
}

// cmdTUINewSession is the interactive new-session flow: pick a
// target (any host/URL), confirm adding it to scope, create a
// fresh session dir, discover, then hunt --safe under the live
// screen. Declining the confirm loops back to target input.
func cmdTUINewSession(base string) error {
	keys.SetStoreBase(tuiBaseDir(base))
	for {
		// NEXT27-FE: PickTarget returns the raw typed value so
		// a lab URL keeps scheme+port (seed_origin); host is
		// the normalized form for naming/scope checks.
		rawTarget, err := tui.PickTarget(base)
		if err != nil {
			return err
		}
		if rawTarget == "" {
			fmt.Println("new session: no target — back to the session screen")
			return cmdTUISession(base)
		}
		host, err := core.NormalizeTargetInput(rawTarget)
		if err != nil {
			return fmt.Errorf("target: %w", err)
		}
		sessionDir, err := tui.NewSessionDir(base, host)
		if err != nil {
			return err
		}
		if err := tui.CopyScopeFile(base, sessionDir, host); err != nil {
			return err
		}
		choice, err := tui.ConfirmTarget(sessionDir, rawTarget)
		if err != nil {
			return err
		}
		if !choice.Confirmed {
			// Declined: drop the empty session dir, back to input.
			_ = os.RemoveAll(sessionDir)
			fmt.Println("not started — target kept for edit below (clear the field + Enter to discard it)")
			continue
		}
		fmt.Printf("new session %s - target %s\n",
			filepath.Base(sessionDir), host)
		// NEXT27-FE reachability preflight: scope is confirmed,
		// so one benign GET may check the surface answers
		// BEFORE seven consent cards + a tool-install offer.
		// Unreachable + No = back to input, nothing burned.
		proceed, err := reachabilityGate(sessionDir, host, true)
		if err != nil {
			return err
		}
		if !proceed {
			_ = os.RemoveAll(sessionDir)
			fmt.Println("target unreachable — pick another target or fix DNS/network first")
			continue
		}
		// Auto-approve toggle FIRST: a Yes auto-approves every
		// gate this run (payload mode armed by the same
		// opt-in), so the one-time consent questions and the
		// payload confirm are skipped - and nothing is saved
		// to the consent store. Default No; per-run only.
		tui.SetHuntSetupStep(1, 7, "auto-approve")
		autoApprove, err := tui.ConfirmAutoApprove()
		if err != nil {
			return err
		}
		if !autoApprove {
			// Lane C run-2: one-time graphql/race consents asked
			// +saved HERE at target choice (setup noskip never
			// runs on the TUI path; h06/h08 skipped every hunt).
			// Exploitation stays per-run approve-gated.
			promptTargetConsents(tuiBaseDir(base), sessionDir, host)
		}
		// Wave8-A: IDOR test accounts are per-target, so capture
		// is offered HERE, right after the target is chosen -
		// never in setup/dashboard. Declining never blocks.
		if autoApprove {
			tui.SetHuntSetupStep(2, 4, "test accounts (auth)")
		} else {
			tui.SetHuntSetupStep(4, 7, "test accounts (auth)")
		}
		if err := promptTargetSessions(sessionDir, host); err != nil {
			return err
		}
		// Payload probes are opt-in - one confirm, default No,
		// same --approve gate as the CLI. Auto-approve arms
		// payload mode by itself, so the question is skipped.
		payloads := autoApprove
		if !autoApprove {
			tui.SetHuntSetupStep(5, 7, "payload probes")
			payloads, err = tui.ConfirmPayloads()
			if err != nil {
				return err
			}
		}
		// Batch 6: per-run aggression toggle. Default No;
		// never persisted.
		if autoApprove {
			tui.SetHuntSetupStep(3, 4, "aggressive depth")
		} else {
			tui.SetHuntSetupStep(6, 7, "aggressive depth")
		}
		aggressive, err := tui.ConfirmAggressive()
		if err != nil {
			return err
		}
		// Next6 install-consent card: auto-approve ON ho
		// tab bhi alag puchega -- install consent aur
		// approve gates do alag consent hain. Default No,
		// No/Esc = download 0 + named skips.
		if autoApprove {
			tui.SetHuntSetupStep(4, 4, "tool install")
		} else {
			tui.SetHuntSetupStep(7, 7, "tool install")
		}
		// The install plan scan can take seconds on a fresh
		// home; say so instead of a silent frozen screen
		// between consent cards (NEXT20-TUI verify).
		fmt.Println("checking which tools are missing (local catalog scan, no download yet)…")
		tuiInstallConsent = askTUIInstallConsent(nil)
		tui.ClearHuntSetupStep()
		// NEXT27-FE: persist the card decision in the session
		// dir immediately. Install itself runs at hunt start;
		// when discover dies first (unreachable target) the
		// Yes-core answer used to vanish with no record.
		if tuiInstallConsent != "" {
			rec := fmt.Sprintf("{\"decision\":%q,\"at\":%q,\"note\":\"install consent only, never an approve gate; install runs at hunt start\"}\n",
				tuiInstallConsent, time.Now().UTC().Format(time.RFC3339))
			_ = os.WriteFile(filepath.Join(sessionDir, "install-consent-decision.json"), []byte(rec), 0o644)
		}
		// Wave4 (screenshot critique): OAST is never asked in
		// the normal flow. The managed client auto-restarts
		// internally and the user only sees the OAST ON live
		// signal; a manual URL is an advanced setup override
		// (`setup --oast-url`, TUI :oast dialog).
		autoOASTForSession(sessionDir)
		return runSessionScan(sessionDir, host, payloads, aggressive, autoApprove)
	}
}

// reachabilityProbe / reachabilityConfirm are injectable for
// tests (NEXT27-FE). Defaults are the real one-GET probe and
// the warning card.
var (
	reachabilityProbe   = tui.ProbeReachability
	reachabilityConfirm = tui.ConfirmUnreachableContinue
)

// sessionAllowUnreachable is the NEXT27 merge wiring between
// the two reachability lanes: the frontend preflight asks the
// user (default No) before consent cards, the backend
// discover/hunt fail-fast refuses a dead target unless
// --allow-unreachable is passed. An explicit hunt-anyway Yes
// (or the scripted proceed-with-warning path) must thread
// into discover+hunt argv, otherwise the Yes dead-ends at
// the backend refusal. It grants nothing else: approve,
// payload and exploit gates are untouched, and the run still
// records NOT PROBED. Reset by every reachabilityGate call.
var sessionAllowUnreachable bool

// reachabilityGate runs the post-scope-confirm preflight.
// Interactive: unreachable asks (default No = back). Scripted
// (--yes/non-TTY): the verdict line prints and the run
// proceeds — automation already chose, but never silently.
// Opt-out SHIKARI_NO_PREFLIGHT=1 prints its own named line.
func reachabilityGate(sessionDir, host string, interactive bool) (bool, error) {
	sessionAllowUnreachable = false
	if !tui.ReachabilityPreflightEnabled() {
		fmt.Println("target reachability: preflight skipped (SHIKARI_NO_PREFLIGHT=1) — backend fail-fast still applies, an unreachable target records NOT PROBED")
		return true, nil
	}
	seedOrigin := ""
	if sc, err := core.LoadScope(filepath.Join(sessionDir, "config", "scope.yaml")); err == nil && sc != nil {
		seedOrigin = sc.SeedOrigin
	}
	fmt.Printf("checking %s answers (one benign GET, scope confirmed)…\n", host)
	r := reachabilityProbe(host, seedOrigin)
	fmt.Println(r.ReachabilityLine())
	if r.Reachable {
		return true, nil
	}
	if !interactive {
		fmt.Println("WARNING: hunting an unreachable target records NOT PROBED, never a clean result")
		sessionAllowUnreachable = true
		return true, nil
	}
	proceed, err := reachabilityConfirm(r)
	if proceed && err == nil {
		sessionAllowUnreachable = true
	}
	return proceed, err
}

// discoverArgsFor builds the session discover argv. Lane H1
// P3: when the operator armed payloads for this session, the
// SAME explicit approval threads into discover
// (--payloads --approve payloads), so discover's payload-gated
// content-discovery tools (dirsearch/ffuf/feroxbuster, rate
// capped in their argv) run instead of skipping needs-payloads
// while hunt probes fire. Payloads=false passes nothing:
// approval is never inferred, and exploitation stays gated
// (discover has no exploit approval path at all).
func discoverArgsFor(target string, payloads bool, aggressive bool, autoApprove bool) []string {
	args := []string{"--target", target, "--deep"}
	if payloads {
		args = append(args, "--payloads", "--approve", "payloads")
	}
	if aggressive {
		args = append(args, "--aggressive")
	}
	if autoApprove {
		args = append(args, "--auto-approve")
	}
	if sessionAllowUnreachable {
		args = append(args, "--allow-unreachable")
	}
	return args
}

// runSessionScan runs discover (deep: katana + JS chunks +
// deep pages + SBOM, plan/88) then the session pipeline
// (hunt --safe, validate, report, correlate) under the
// live screen, inside sessionDir. The process chdirs into the
// session dir so every command reads that dir's own scope.yaml
// and writes that dir's outputs. An expired stored session is
// re-prompted for a fresh cookie BEFORE the live screen starts
// (plan/82 #8) — once the TUI owns the terminal, no prompt can
// be shown.
//
// Discover runs INSIDE the background scan closure, not before
// the live screen starts (tui-blank fix, 2026-11-28): it used
// to run synchronously in the foreground, so the user saw
// plain-text prints + black for the whole ~23 min deep discover
// (the live screen starts only after discover returns). Now the
// screen starts at second zero and polls discover progress from
// the session dir; a Ctrl+C during discover goes through
// runWithLive's clean-stop path (stop record + marker removal)
// instead of killing the process silently.
func runSessionScan(sessionDir, host string, payloads bool, aggressive bool, autoApprove bool) error {
	if err := repromptExpiredSessions(sessionDir, host); err != nil {
		return err
	}
	// NEXT27-FE: payload mode truth from second zero. The
	// hunt writes payload-stats.json only when the hunt phase
	// starts, so during discover the live inspector read
	// "mode off — no payloads sent" even after a payloads
	// Yes. Seed the artifact with the setup choice now; the
	// hunt overwrites it with real counts.
	writePayloadStats(sessionDir, payloads, 0, 0, 0, 0)
	// F1 (3 Dec 2026): capture the base directory BEFORE the
	// chdir below — after it, "." is the session dir and the
	// base store is unreachable by CWD. The base anchors the
	// keys store (SetStoreBase), the live model, and the
	// detached pipeline child (--base).
	baseDir := tuiBaseDir(sessionDir)
	keys.SetStoreBase(baseDir)
	if err := os.Chdir(sessionDir); err != nil {
		return err
	}
	huntSource = "tui"
	scan := func() error {
		// P0 (plan/82): pass --target to discover — the session flow
		// already passes it to hunt, but discover without it scans
		// scope.yaml's `target:` (the previous host) and hunt then
		// works that inventory. The scope.yaml write (AddTargetToScope)
		// is the primary fix; this is defense in depth.
		// Plan/88: deep recon, not plain. The TUI is the main flow,
		// and plain discover only finds the homepage + static
		// assets (0 params, 0 forms) — the payload probe then
		// sends nothing. --deep adds katana, JS-chunk parsing,
		// deep pages, and the SBOM/crypto inventory, which is
		// what turns a static surface into injectable points.
		discoverArgs := discoverArgsFor(host, payloads, aggressive, autoApprove)
		discoverErr := cmdDiscover(discoverArgs)
		if discoverErr != nil {
			if _, serr := os.Stat("inventory.json"); serr != nil {
				return fmt.Errorf("session discover: %w", discoverErr)
			}
			fmt.Printf("session discover failed (%v) but inventory.json exists — hunt + validate + report still run (no done marker: detach re-runs discover)\n", discoverErr)
		}
		// The detached-child entry point (`tui pipeline`) runs
		// discover first when this marker is absent (q-detach
		// during discover) — see the pipeline command. Marker
		// only on a successful discover (backend audit).
		if discoverErr == nil {
			if err := writeDiscoverDoneMarker(host); err != nil {
				fmt.Printf("session discover: cannot write discovery/done.json: %v (a later detach will re-run discover)\n", err)
			}
		}
		return runSessionPipeline(host, "", payloads, aggressive, autoApprove)
	}
	detachArgs := []string{"tui", "pipeline", "--target", host, "--base", baseDir}
	if payloads {
		detachArgs = append(detachArgs, "--payloads")
	}
	if aggressive {
		detachArgs = append(detachArgs, "--aggressive")
	}
	if autoApprove {
		detachArgs = append(detachArgs, "--auto-approve")
	}
	if tuiInstallConsent != "" {
		detachArgs = append(detachArgs, "--install-consent", tuiInstallConsent)
	}
	if sessionAllowUnreachable {
		detachArgs = append(detachArgs, "--allow-unreachable")
	}
	// Plan/84: when payloads are armed, the live screen starts in
	// full verbose mode — the user asked for every payload to be
	// visible; compact would hide them until v is pressed.
	if payloads {
		liveVerbose = true
	}
	return runWithLive(sessionDir, baseDir, scan, detachArgs)
}

// discoverDoneMarker is written by the session scan closure
// after a successful discover (and by the detached pipeline
// child when it runs discover itself). Its presence tells the
// pipeline entry point that discover already finished in this
// session dir, so it must not re-run it.
const discoverDoneMarker = "discovery/done.json"

// discoverDoneMarkerPresent reports whether discover finished
// in the current directory (the session dir — the caller
// chdir'd there).
func discoverDoneMarkerPresent() bool {
	_, err := os.Stat(discoverDoneMarker)
	return err == nil
}

// discoverDoneMarkerFor is target-aware (backend audit): a
// stale marker from a previous target in the same session dir
// must not skip discover for a new target and hunt the old
// inventory. Unreadable/target-less marker = not done.
func discoverDoneMarkerFor(target string) bool {
	data, err := os.ReadFile(discoverDoneMarker)
	if err != nil {
		return false
	}
	var m struct {
		Done   bool   `json:"done"`
		Target string `json:"target"`
	}
	if json.Unmarshal(data, &m) != nil || !m.Done {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(m.Target), strings.TrimSpace(target))
}

// writeDiscoverDoneMarker records a successful session
// discover. Best-effort: a failure is printed by the caller,
// never fatal to the scan.
func writeDiscoverDoneMarker(host string) error {
	if err := os.MkdirAll("discovery", 0o755); err != nil {
		return err
	}
	data := fmt.Sprintf("{\"done\":true,\"target\":%q,\"at\":%q}\n", host, time.Now().Format(time.RFC3339))
	return os.WriteFile(discoverDoneMarker, []byte(data), 0o644)
}

// runSessionPipeline runs the post-discover session pipeline in
// the current directory (the session dir — the caller chdir'd
// there): hunt --safe, then validate, then report, then the
// rule-engine correlate (plan/82 #5, #7). Validate + report are
// what make Confirmed/Rejected real in a `tui` run — before this
// the session flow stopped after hunt and the results screen
// showed candidates only. modules "" means all twelve groups (plan/84):
// the TUI session flow runs every hunter group, not only the CLI hunt
// default a01,a05,bugclasses. `tui pipeline --modules` still overrides.
// allHuntModules is the full module set the TUI session flow runs by
// default (plan/84). Gated modules skip with reasons (h06 needs
// --approve graphql, h08 needs --approve race + config/race-targets.json,
// h05 needs --har + config/flows.json) - the skips are visible, never
// silent.
const allHuntModules = "a01,a05,h02,h05,burp-otp,h06,h08,h16_clientside,pack-live,pack-inventory,ai-pack,bugclasses,psw"

func runSessionPipeline(host, modules string, payloads bool, aggressive bool, autoApprove bool) error {
	huntArgs := []string{"--safe", "--target", host}
	if modules == "" {
		modules = allHuntModules
	}
	huntArgs = append(huntArgs, "--modules", modules)
	if payloads {
		huntArgs = append(huntArgs, "--payloads", "--approve", "payloads")
	}
	if aggressive {
		huntArgs = append(huntArgs, "--aggressive")
	}
	if autoApprove {
		huntArgs = append(huntArgs, "--auto-approve")
	}
	if sessionAllowUnreachable {
		huntArgs = append(huntArgs, "--allow-unreachable")
	}
	huntArgs = applyTUIInstallConsent(huntArgs, tuiInstallConsent)
	huntErr := guardPhase("hunt", func() error { return cmdHunt(huntArgs) })
	validateArgs := []string{}
	if aggressive {
		validateArgs = append(validateArgs, "--aggressive")
	}
	if autoApprove {
		validateArgs = append(validateArgs, "--auto-approve")
	}
	// P0 (23 Dec 2026 user run 20261223-181215): cmdHunt ends
	// with the INTERIM report bundle, and a bundle failure there
	// returns an error from cmdHunt AFTER candidates.json is
	// written. The old pipeline returned on that error, so
	// validate + the FINAL report bundle never ran at all — the
	// hunt "finished" with no report.md, no findings.json and
	// no Downloads bundle. Report is the main artifact: once
	// candidates exist, validate and report run in CLI pipeline
	// order (validate, then report) even when an earlier phase
	// failed, and every phase error is aggregated and returned
	// named — never swallowed, never aborting the next phase.
	_, candErr := os.Stat("candidates.json")
	err := runValidateReportAfterHunt(huntErr, candErr == nil,
		func() error { return cmdValidate(validateArgs) },
		func() error { return cmdReport([]string{}) })
	runSessionCorrelate(".")
	return err
}

// runValidateReportAfterHunt is the session pipeline's
// validate→report tail (CLI pipeline order). A hunt error does
// not skip validate/report when candidates.json exists (the
// hunt-end interim-bundle failure mode); a validate error does
// not skip report. With no candidates there is nothing to
// validate, so a hunt error returns as-is. All phase errors are
// joined with their phase names.
func runValidateReportAfterHunt(huntErr error, candidatesPresent bool, validate, report func() error) error {
	var errs []error
	if huntErr != nil {
		errs = append(errs, fmt.Errorf("session hunt: %w", huntErr))
		if !candidatesPresent {
			return errors.Join(errs...)
		}
		fmt.Printf("session pipeline: hunt failed (%v) but candidates.json exists — validate + report still run\n", huntErr)
	}
	if err := guardPhase("validate", validate); err != nil {
		errs = append(errs, fmt.Errorf("session validate: %w", err))
		fmt.Printf("session pipeline: validate failed (%v) — report still runs\n", err)
	}
	if err := guardPhase("report", report); err != nil {
		errs = append(errs, fmt.Errorf("session report: %w", err))
	}
	return errors.Join(errs...)
}

// guardPhase runs one session-pipeline phase (hunt, validate,
// report) with panic containment. The TUI live path already
// guards its scan goroutine (runScanGuarded), but the detached
// `tui pipeline` path ran cmdHunt bare on the main goroutine:
// a panic there killed the process with no validate, no report
// bundle and a stale .running marker (silent-exit P0, 24 Dec
// 2026). Here a phase panic becomes a named error plus a
// crash.log in the session dir (the caller chdir'd there), so
// runValidateReportAfterHunt still reaches validate/report
// whenever candidates exist, and main still prints the error
// line before exit 1 -- never a silent death.
func guardPhase(name string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s panic: %v (crash log: %s)", name, r, writeScanCrashLog(".", r))
			fmt.Printf("session pipeline: %s panicked and was recovered: %v (crash log: crash.log) - pipeline continues\n", name, r)
		}
	}()
	return fn()
}

// runSessionCorrelate runs the correlation layer (rule engine
// ONLY — no model call, so a slow or failing gateway can never
// stall the session flow) over dir and writes correlation.txt,
// which the live screen reads for its brain board. Best-effort:
// a failure is printed, never fatal to the session.
func runSessionCorrelate(dir string) {
	decisions, st, err := ai.CorrelateDir(dir)
	if err != nil {
		fmt.Printf("session correlate: %v (brain lines unavailable)\n", core.Redact(err.Error()))
		return
	}
	// Plan/83: every rule decision is one correlate_rule event
	// (rule id + title + reason) in the live stream, so the
	// brain board comes from the stream, not only from
	// correlation.txt.
	if evLog, evErr := events.Open(dir); evErr == nil {
		events.SetCurrent(evLog)
		events.SetStep("correlate")
		for _, d := range decisions {
			events.Emit(events.Rule("correlate", d.RuleID, d.Title+" — "+d.Reason))
		}
		events.Emit(events.Phase("correlate", "", "done", fmt.Sprintf("%d rule decision(s)", len(decisions))))
		_ = evLog.Close()
		events.SetCurrent(nil)
	}
	text := ai.RenderDecisions(st.Target, decisions, nil, "deterministic rule engine only (the session flow makes no model call)")
	if err := os.WriteFile(filepath.Join(dir, "correlation.txt"), []byte(text), 0o644); err != nil {
		fmt.Printf("session correlate: cannot write correlation.txt: %v\n", core.Redact(err.Error()))
		return
	}
	fmt.Printf("session correlate: %d rule decision(s), board R1–R12 -> correlation.txt\n", len(decisions))
}

// repromptExpiredSessions live-checks the stored sessions in
// sessionDir against the scope target and re-prompts for every
// expired role (plan/82 #8) BEFORE the live screen starts. On a
// TTY the user pastes a fresh cookie per role (CLIPrompter —
// validated, then saved with Store.Add); without a TTY there is
// no prompt — the expired role is dropped with the exact recovery
// command printed, exactly like the hunt's own live check. A
// failed paste never aborts the run: the role is dropped with its
// message and the scan continues without it.
func repromptExpiredSessions(sessionDir, host string) error {
	scope, err := core.LoadScope(filepath.Join(sessionDir, "config", "scope.yaml"))
	if err != nil {
		// No scope yet — nothing to check against; the scan
		// itself will report the missing scope.
		return nil
	}
	c := huntClient(scope)
	probe := func(u, header string) (int, error) {
		res, err := c.GetWithCookie(u, header)
		if err != nil {
			return 0, err
		}
		return res.Status, nil
	}
	var prompter sessions.Prompter
	if tui.IsTTY() {
		prompter = &sessions.CLIPrompter{In: os.Stdin, Out: os.Stdout}
	}
	return repromptExpiredSessionsWithProbe(sessionDir, host, probe, prompter)
}

// targetCaptureDeps is the test seam for the per-target IDOR
// capture offer (wave8-A).
type targetCaptureDeps struct {
	confirm func(host string) (bool, error)
	capture func(sessionDir string) setupSignal
}

// promptTargetSessions offers IDOR test-account capture for the
// just-chosen target (wave8-A): test-a -> test-b required
// distinct, then optional test-c/test-admin, skippable with the
// consequence stated. It reuses the guided capture loop
// (targetCaptureSessions) against THIS session dir, so accounts
// are per-target. Declining, aborting, or a non-TTY never
// blocks the scan.
func promptTargetSessions(sessionDir, host string) error {
	// Wave8-B backend: resume this target's preserved sessions
	// into the fresh session dir first, so the offer below lists
	// what already exists instead of restarting at test-a.
	for _, line := range seedSessionsForTarget(tuiBaseDir(sessionDir), sessionDir, host) {
		fmt.Println(line)
	}
	if !tui.IsTTY() {
		if list, err := sessions.NewStore(sessions.DefaultPath(sessionDir)).Load(); err == nil {
			for _, line := range sessions.CapturePlanLines(list, host) {
				fmt.Println(line)
			}
		}
		return nil
	}
	deps := targetCaptureDeps{
		confirm: tui.ConfirmSessionsForTarget,
		capture: func(dir string) setupSignal {
			sio := &setupIO{in: bufio.NewReaderSize(os.Stdin, 1), out: os.Stdout, interactive: true} // NEXT18: no typed-ahead over-read
			return targetCaptureSessions(dir, setupOpts{target: host}, sio)
		},
	}
	return promptTargetSessionsWith(sessionDir, host, deps, os.Stdout)
}

func promptTargetSessionsWith(sessionDir, host string, deps targetCaptureDeps, out io.Writer) error {
	// Wave8 integrator seam: present = captured FOR THIS TARGET
	// (or legacy unbound) AND pairwise distinct. Another
	// target's test-a, or an identical-cookie duplicate, must
	// never read as "already captured" here.
	var present []string
	var presentSessions []core.Session
	for _, role := range idorAccountRoles {
		for _, s := range loadWizardSessions(sessionDir) {
			if s.Role != role {
				continue
			}
			if s.Target != "" && sessions.NormalizeTarget(s.Target) != sessions.NormalizeTarget(host) {
				continue
			}
			identical := false
			for _, prev := range presentSessions {
				if !sessionsDistinct(prev, s) {
					identical = true
				}
			}
			if identical {
				fmt.Fprintln(out, "sessions: FAIL - "+role+" carries identical cookies to an earlier role (same account twice); re-capture "+role+" as a DIFFERENT test account")
				continue
			}
			present = append(present, role)
			presentSessions = append(presentSessions, s)
			break
		}
	}
	for _, line := range tui.TargetCaptureOfferLines(host, present) {
		fmt.Fprintln(out, line)
	}
	if len(present) == len(idorAccountRoles) {
		fmt.Fprintln(out, "all IDOR roles already captured for this target - nothing to add")
		return nil
	}
	add, err := deps.confirm(host)
	if err != nil || !add {
		fmt.Fprintln(out, "skipped IDOR capture for "+host+" - IDOR/BOLA replay stays blocked (guest probe still runs); capture later by starting a new session for this target or `shikari tui auth --dir <session>`")
		return nil
	}
	sig := deps.capture(sessionDir)
	fmt.Fprint(out, renderSetupSignal(sig))
	// Wave8-B backend: bind captured sessions to this target,
	// drop same-account duplicates, write through to the base
	// vault so switching targets preserves both pairs.
	for _, line := range bindSessionsToTarget(tuiBaseDir(sessionDir), sessionDir, host) {
		fmt.Fprintln(out, line)
	}
	return nil
}

// repromptExpiredSessionsWithProbe is the testable core of
// repromptExpiredSessions: probe is the live-check request,
// prompter collects a fresh session per expired role (nil = no
// prompt, drop with the recovery message). It never fails the
// run on a probe error or a bad paste — only a store load/save
// failure is returned.
func repromptExpiredSessionsWithProbe(sessionDir, host string, probe sessions.ProbeFunc, prompter sessions.Prompter) error {
	st := sessions.NewStore(sessions.DefaultPath(sessionDir))
	stored, err := st.Load()
	if err != nil {
		return err
	}
	if len(stored) == 0 {
		return nil
	}
	results := sessions.LiveCheckAll(probe, sessions.BaseURLFor(host), stored)
	expired := sessions.ExpiredRoles(results)
	if len(expired) == 0 {
		return nil
	}
	for _, role := range expired {
		if prompter == nil {
			fmt.Println(sessions.ExpiredMessage(role))
			continue
		}
		fresh, err := prompter.PromptForSession(role)
		if err != nil {
			fmt.Printf("session %s: re-prompt failed (%v) — %s\n", role, core.Redact(err.Error()), sessions.ExpiredMessage(role))
			continue
		}
		if err := st.Add(fresh); err != nil {
			return err
		}
		fmt.Printf("session %s refreshed (new cookie saved; value never shown)\n", role)
	}
	return nil
}

// cmdTUINew is `shikari tui new`: the scripted new-session path.
// It normalizes the target, prints the AI probe line, creates a
// fresh session dir, copies scope.yaml, appends the host to
// in_scope (confirm via --yes, or the Huh confirm on a TTY),
// and — unless --dry-run — runs discover + hunt --safe in it.
// Non-interactive without --yes is an error, never a silent
// scope write.
func cmdTUINew(base, target string, yes, dry, payloads bool) error {
	keys.SetStoreBase(tuiBaseDir(base))
	if target == "" {
		return fmt.Errorf("usage: shikari tui new --target <host|URL> [--yes] [--dry-run] [--dir <base>]")
	}
	host, err := core.NormalizeTargetInput(target)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}
	fmt.Printf("target: %s (normalized from %q)\n", host, target)
	if !tui.IsOwnSite(host) {
		fmt.Println(tui.ThirdPartyNote)
	}
	fmt.Println(tui.ProbeAILine())
	if !yes {
		if !tui.IsTTY() {
			return fmt.Errorf("tui new: non-interactive scope change needs --yes (setting %s as the target in scope.yaml)", host)
		}
		// TTY without --yes: ask via the same confirm form.
		sessionDir, err := tui.NewSessionDir(base, host)
		if err != nil {
			return err
		}
		if err := tui.CopyScopeFile(base, sessionDir, host); err != nil {
			return err
		}
		choice, err := tui.ConfirmTarget(sessionDir, host)
		if err != nil {
			return err
		}
		if !choice.Confirmed {
			_ = os.RemoveAll(sessionDir)
			return fmt.Errorf("tui new: declined — %s was not added to scope", host)
		}
		return finishTUINew(sessionDir, host, dry, payloads, false)
	}
	sessionDir, err := tui.NewSessionDir(base, host)
	if err != nil {
		return err
	}
	// When the base has no scope.yaml, CopyScopeFile writes a
	// minimal scope already containing the host — so "already"
	// below would be misleading ("nothing added" when the scope
	// was in fact freshly written for this host). Say so plainly.
	_, baseScopeErr := os.Stat(filepath.Join(base, "config", "scope.yaml"))
	if err := tui.CopyScopeFile(base, sessionDir, host); err != nil {
		return err
	}
	added, already, err := tui.AddTargetToScope(sessionDir, host)
	if err != nil {
		return err
	}
	switch {
	case added:
		fmt.Printf("scope: added %s to in_scope and set as target in %s\n", host, filepath.Join(sessionDir, "config", "scope.yaml"))
	case already && os.IsNotExist(baseScopeErr):
		fmt.Printf("scope: %s is in the fresh session scope.yaml (no base scope.yaml — minimal scope written for this host)\n", host)
	case already:
		fmt.Printf("scope: %s was already in scope.yaml — set as target, nothing added to in_scope\n", host)
	}
	return finishTUINew(sessionDir, host, dry, payloads, false)
}

// finishTUINew: the scripted `tui new` path never enables
// aggression on its own — the per-run choice lives in the
// interactive flow (cmdTUINewSession) and the pipeline
// --aggressive flag, so both call sites pass aggressive=false.
func finishTUINew(sessionDir, host string, dry, payloads bool, aggressive bool) error {
	fmt.Printf("session: %s\n", sessionDir)
	// Wave8-B: seed + plan even on --dry-run (persistence proof,
	// next role named); capture offer below stays TTY-only.
	for _, line := range seedSessionsForTarget(tuiBaseDir(sessionDir), sessionDir, host) {
		fmt.Println(line)
	}
	if list, err := sessions.NewStore(sessions.DefaultPath(sessionDir)).Load(); err == nil {
		for _, line := range sessions.CapturePlanLines(list, host) {
			fmt.Println(line)
		}
	}
	if dry {
		fmt.Println("dry-run: session created and scope updated — scan NOT started")
		return nil
	}
	// NEXT27-FE: scripted path gets the same preflight line;
	// interactive TTY may back out, --yes automation proceeds
	// with the NOT PROBED warning printed, never silent.
	if proceed, err := reachabilityGate(sessionDir, host, tui.IsTTY()); err != nil {
		return err
	} else if !proceed {
		return fmt.Errorf("tui new: target %s unreachable — hunt not started (fix DNS/network, or re-run and choose hunt-anyway)", host)
	}
	// Wave8-A: scripted target entry on a TTY gets the same
	// per-target IDOR capture offer; non-TTY/--yes automation
	// is never prompted.
	if tui.IsTTY() {
		promptTargetConsents(tuiBaseDir(sessionDir), sessionDir, host)
		tui.SetHuntSetupStep(4, 7, "test accounts (auth)")
		if err := promptTargetSessions(sessionDir, host); err != nil {
			return err
		}
	}
	return runSessionScan(sessionDir, host, payloads, aggressive, false) // scripted path: auto-approve only via interactive toggle / pipeline flag
}

// stripFlag removes one exact flag token (e.g. "--tui") from args.
func stripFlag(args []string, name string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a != name {
			out = append(out, a)
		}
	}
	return out
}

// runningMarker is written while a scan runs in dir (session
// list shows "running"); removed when the run ends, detaches,
// or stops. The marker names its owner pid (lane C): removal
// only deletes a marker this process wrote (or a legacy
// pid-less one), so a detaching parent can never delete the
// detached child's fresh marker.
func writeRunningMarker(dir string) {
	_ = os.WriteFile(filepath.Join(dir, ".running"),
		[]byte(fmt.Sprintf("pid %d scan running\n", os.Getpid())), 0o644)
}

func removeRunningMarker(dir string) {
	path := filepath.Join(dir, ".running")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 2 && fields[0] == "pid" {
		if pid, perr := strconv.Atoi(fields[1]); perr == nil && pid != os.Getpid() {
			return // another process's marker (detached child)
		}
	}
	_ = os.Remove(path)
}

// writeScanCrashLog records a background-scan panic: the panic value +
// full goroutine stack go to <dir>/crash.log (the fixed name the live
// screen watches for) and to a %TEMP% copy, so a crash is diagnosable
// without a screenshot. Best-effort: it never panics itself and
// returns the session-dir path (or the temp path when the session
// write fails).
func writeScanCrashLog(dir string, r any) string {
	ts := time.Now().Format(time.RFC3339)
	body := fmt.Sprintf("shikari scan panic — %s\npanic: %v\n\n%s\n", ts, r, debug.Stack())
	tmpPath := filepath.Join(os.TempDir(), fmt.Sprintf("shikari-tui-crash-%d.log", time.Now().Unix()))
	_ = os.WriteFile(tmpPath, []byte(body), 0o644)
	sessPath := filepath.Join(dir, "crash.log")
	if err := os.WriteFile(sessPath, []byte(body), 0o644); err != nil {
		return tmpPath
	}
	return sessPath
}

// runScanGuarded runs scan and delivers its error on done. A panic in
// scan is recovered: a bare `go func() { done <- scan() }()` would kill
// the whole process with an unrecovered-panic goroutine dump and leave
// the terminal in raw mode + mouse reporting on (the TUI crash of
// 2026-11-29) — the live screen would never get to finish and the
// terminal would stay broken. Here the panic is written to the crash
// log and delivered as an error instead, so the live screen finishes
// cleanly (checkDone picks the error up) and the terminal is restored
// when the user quits. A fatal error (e.g. concurrent map writes)
// cannot be recovered — only the race at the source fixes that —
// but the crash log + scan log still record it.
func runScanGuarded(dir string, scan func() error, done chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			done <- fmt.Errorf("scan panic: %v (crash log: %s)", r, writeScanCrashLog(dir, r))
		}
	}()
	done <- scan()
}

// waitScanBounded waits up to d for the scan goroutine to
// finish after a stop/detach cancel. Bounded on purpose: a
// scan stuck outside ctx-aware code must not trap the user in
// the TUI exit path; process exit remains the final backstop.
// errLiveProcessExit tells the app shell to exit the process
// instead of re-entering the main menu: the in-process scan
// goroutine did not unwind after detach/stop, so returning to
// the shell would leave it printing over the menu (stdout
// restored) and, on detach, doubling traffic with the child.
var errLiveProcessExit = errors.New("live scan did not unwind; exiting process")

func waitScanBounded(done <-chan error, d time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// runWithLive runs scan in a background goroutine while the live
// TUI polls dir in the foreground. The scan's stdout goes to a
// temp log while the TUI owns the terminal; the log path is
// printed afterwards. Behaviour on exit:
//   - scan finished (pipeline unwound, doneCh consumed by the
//     model): the results dashboard is shown, then the scan
//     error (if any) is returned. q/Ctrl+C here never detach
//     or stop — there is nothing left to detach (P1 26 Dec
//     2026: finished-screen q re-ran the whole pipeline as a
//     detached child and staled the FINAL bundle).
//   - q (detach): the scan is re-executed as a detached child
//     process (same args, same dir, output to the log) and this
//     command returns immediately — the scan keeps running in
//     the background and is resumable from the session screen.
//   - Ctrl+C (stop): a stop record is written (partial results
//     stay on disk: checkpoints.jsonl + whatever the scan
//     wrote), the marker is removed, and the process exits —
//     the scan stops with it, cleanly, without a torn dashboard.
func runWithLive(dir, baseDir string, scan func() error, detachArgs []string) error {
	done := make(chan error, 1)
	logf, err := os.CreateTemp("", "shikari-scan-*.log")
	if err != nil {
		return err
	}
	logPath := logf.Name()
	writeRunningMarker(dir)
	// Lane C (23 Dec 2026): marker cleanup is tied to the
	// SCAN ending, not the TUI exiting. The user hunt
	// finished 20:17 but the finished screen stayed open
	// past 22:42 with .running still on disk. The forwarder
	// removes the marker the moment the scan returns
	// (finish, error or panic - runScanGuarded delivers all
	// three on scanDone), then forwards the result. The
	// hunt also removes its own marker (cmdHunt defer);
	// this covers auto/other scans. Detach: the in-process
	// scan is cancelled and its marker removed here, while
	// the detached child hunt writes its own marker.
	scanDone := make(chan error, 1)
	go func() {
		err := <-scanDone
		removeRunningMarker(dir)
		done <- err
	}()
	detached := false
	defer func() {
		// On detach the child hunt owns the marker now;
		// removing it here would delete the child's.
		if !detached {
			removeRunningMarker(dir)
		}
	}()
	// Build the program BEFORE swapping stdout so Bubble Tea
	// captures the real terminal.
	prog := tea.NewProgram(tui.WrapObserver(tui.NewLiveModelVerboseWithBase(dir, baseDir, done, liveVerbose)), tui.ProgramOptions()...)
	// Resilience Phase A (A1): register the program as
	// the gate-prompt sink BEFORE the scan starts, so a
	// gate card in the scan goroutine opens the
	// live-screen dialog instead of blocking on
	// CLIPrompter stdin. Cleared when the run ends.
	// (No tea.WithBracketedPaste() option exists in
	// Bubble Tea v2.1.2 - bracketed paste is on by
	// default in v2 unless the View disables it, and
	// LiveModel.View does not; the paste fix is
	// handler-side in credentials_popup.go.)
	tui.RegisterGateProgram(prog)
	defer tui.ClearGateProgram(prog)
	oldStdout := os.Stdout
	os.Stdout = logf
	go runScanGuarded(dir, scan, scanDone)
	final, progErr := prog.Run()
	// NEXT24: do NOT restore stdout / close the log yet. The
	// scan goroutine may still be running (detach/stop); it
	// prints through the os.Stdout global, so restoring here
	// sprayed scan output over the main menu after q-detach.
	// restoreStdout runs only once the scan is done, or on
	// the process-exit sentinel path.
	restored := false
	restoreStdout := func() {
		if restored {
			return
		}
		restored = true
		os.Stdout = oldStdout
		_ = logf.Close()
		fmt.Fprintf(oldStdout, "scan output was logged to %s\n", logPath)
	}
	defer restoreStdout()
	live, _ := tui.UnwrapObserver(final).(tui.LiveModel)
	if live.Finished() {
		restoreStdout()
		// P1 finished-before-unwind (26 Dec 2026 human run):
		// the pipeline already unwound — doneCh's single value
		// was consumed by the live model, so the detach/stop
		// branches below must never run for a finished hunt.
		// They did: q on the finished screen set detach, this
		// function spawned a detached pipeline child that
		// re-ran hunt+validate+report in the background
		// (exchanges 82 -> 142, first FINAL bundle stale), and
		// waitScanBounded then timed out on the consumed
		// channel with a false "scan did not unwind". A
		// finished hunt goes straight to the results
		// dashboard with the run's own error.
		removeRunningMarker(dir)
		if live.ReportAutoRunning() {
			// The async validate->report generation is still
			// in flight: the bundle on disk is INTERIM until
			// it lands — name it, never claim FINAL.
			fmt.Printf("report bundle: INTERIM — validate/report generation still running in the background (log: %s); the FINAL bundle lands in Downloads/SHIKARI when it finishes\n", filepath.Join(dir, "report-auto-tui.log"))
		}
		if progErr != nil {
			return progErr
		}
		if err := tui.RunDashboard(dir); err != nil {
			return err
		}
		return live.RunErr()
	}
	if live.Detach() {
		removeRunningMarker(dir)
		if len(detachArgs) == 0 {
			fmt.Fprintln(oldStdout, "q pressed but there is nothing to detach to — waiting for the scan to finish…")
			err := <-done
			restoreStdout()
			return err
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintln(oldStdout, "q pressed but the executable path is unknown — waiting for the scan to finish…")
			err := <-done
			restoreStdout()
			return err
		}
		if err := startDetached(exe, detachArgs, logPath); err != nil {
			fmt.Fprintf(oldStdout, "q pressed but detach failed (%v) — waiting for the scan to finish…\n", err)
			err := <-done
			restoreStdout()
			return err
		}
		// Cancel the in-process copy: the detached child re-runs
		// the pipeline, and both copies sending traffic in the
		// window before this process exits would double requests
		// against the target. Detach is not a stop -- the child
		// keeps hunting with its own fresh stop context.
		cancelHunt()
		// NEXT32 human FAIL 5: the bounded unwind wait used
		// to leave the stale live frame/log spray on screen
		// for seconds with no sign. Named transition +
		// elapsed heartbeat replaces it immediately; the
		// hunt keeps running in the detached child.
		unwound := tui.DetachWaitHeartbeat(oldStdout, done, 5*time.Second,
			"detaching - hunt keeps running in the background, returning to main menu")
		detached = true
		restoreStdout()
		fmt.Printf("scan detached and still running in the background (log: %s) — resume it from the session screen (`shikari tui`)\n", logPath)
		if !unwound {
			fmt.Println("in-process scan did not unwind after detach; exiting this process so it cannot double traffic or print over the menu (detached child keeps hunting)")
			return errLiveProcessExit
		}
		return nil
	}
	if live.Stopped() {
		// Explicit stop: cancel in-flight requests and tool
		// subprocesses, then give the scan goroutine a bounded
		// window to unwind (journal/checkpoint flush) before
		// this process exits. Raw-mode Ctrl+C delivers no
		// SIGINT, so without this the scan died only by process
		// exit and external children were orphaned.
		cancelHunt()
		unwound := tui.DetachWaitHeartbeat(oldStdout, done, 5*time.Second,
			"stopping - saving partial results")
		removeRunningMarker(dir)
		stopPath := filepath.Join(dir, "stop.json")
		_ = os.WriteFile(stopPath, []byte("{\"stopped_by\":\"ctrl+c\",\"log\":\""+logPath+"\"}\n"), 0o644)
		restoreStdout()
		fmt.Printf("scan stopped by Ctrl+C — partial results stay in %s (checkpoints.jsonl + stop record %s)\n", dir, stopPath)
		if !unwound {
			fmt.Println("scan did not unwind within the stop window; exiting this process (partial results stay on disk)")
			return errLiveProcessExit
		}
		return nil
	}
	removeRunningMarker(dir)
	var runErr error
	select {
	case runErr = <-done:
	default:
		fmt.Fprintln(oldStdout, "waiting for the background scan to finish…")
		runErr = <-done
	}
	restoreStdout()
	if progErr != nil {
		return progErr
	}
	if err := tui.RunDashboard(dir); err != nil {
		return err
	}
	return runErr
}

// cmdHuntTUI runs `shikari hunt --tui ...`: same hunt, live TUI
// in the foreground. Non-TTY: plain hunt, then a plain-text
// summary (never hangs, never starts the alt screen).
func cmdHuntTUI(args []string) error {
	// Hunt runs driven by the TUI write their store rows with
	// source "tui" (core/store, plan/45).
	huntSource = "tui"
	plain := stripFlag(args, "--tui")
	// NEXT22: the --safe precondition runs BEFORE the install
	// consent card. Before this, `hunt --tui --install-tools x`
	// (no --safe) showed the card, the user pressed Yes, and
	// cmdHunt then refused — Yes swallowed, nothing installed,
	// no named skip. Refuse by name first; no card, no download.
	if !hasFlag(plain, "--safe") {
		return fmt.Errorf("refusing to hunt without --safe in Phase 0 (add --safe, or start the hunt from the TUI session flow) — install consent not asked, nothing downloaded")
	}
	if !tui.IsTTY() {
		err := cmdHunt(plain)
		fmt.Print(tui.PlainSummary("."))
		return err
	}
	// Next6: hunt --tui par bhi card live screen se pehle;
	// --yes/--no-install pehle se ho to card nahi.
	// NEXT22: record the card answer in the global too --
	// without it a card Yes arrived as bare --yes and the
	// saved-consent persist (card-yes) never fired on the
	// hunt --tui path (session path already set it).
	tuiInstallConsent = askTUIInstallConsent(plain)
	plain = applyTUIInstallConsent(plain, tuiInstallConsent)
	baseDir, _ := filepath.Abs(".")
	keys.SetStoreBase(baseDir)
	detachArgs := append([]string{"hunt"}, plain...)
	if tuiInstallConsent != "" {
		// NEXT22: detached child is a fresh process; carry
		// the card answer so card-yes persist survives detach.
		detachArgs = append(detachArgs, "--install-consent", tuiInstallConsent)
	}
	return runWithLive(".", baseDir, func() error { return cmdHunt(plain) }, detachArgs)
}

// cmdAutoTUI runs `shikari auto --tui ...`: same auto run, live
// TUI over the --out dir in the foreground. Non-TTY: plain auto
// run, then a plain-text summary.
func cmdAutoTUI(args []string) error {
	plain := stripFlag(args, "--tui")
	out := flagVal(args, "--out", "auto-out")
	if !tui.IsTTY() {
		err := cmdAuto(plain)
		fmt.Print(tui.PlainSummary(out))
		return err
	}
	// NEXT22: same card-yes persist fix for auto --tui.
	tuiInstallConsent = askTUIInstallConsent(plain)
	plain = applyTUIInstallConsent(plain, tuiInstallConsent)
	baseDir := tuiBaseDir(out)
	keys.SetStoreBase(baseDir)
	return runWithLive(out, baseDir, func() error { return cmdAuto(plain) }, append([]string{"auto"}, plain...))
}

// tuiBaseDir recovers the base directory from a session dir or a
// plain dir (F1, 3 Dec 2026): a session dir is <base>/sessions/<id>.
// Absolute, so a later chdir cannot move it.
func tuiBaseDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	if filepath.Base(filepath.Dir(abs)) == "sessions" {
		return filepath.Dir(filepath.Dir(abs))
	}
	return abs
}

// autoOASTForSession wires blind detection without asking:
// revive/reuse the base home's managed interactsh client, mirror
// its URL into the session scope, and print one OAST ON signal.
// Never-configured prints the one-time setup command, no prompt.
func autoOASTForSession(sessionDir string) {
	base := tuiBaseDir(sessionDir)
	sig := ensureManagedOAST(findManagedOASTHome(base), 12*time.Second)
	if sig.Skipped {
		fmt.Println("OAST OFF: one-time setup `shikari setup --only oast --oast-managed --probe` - after that it auto-restarts on every start")
		return
	}
	if sig.Status != "PASS" {
		fmt.Println(sig.Line())
		return
	}
	if st, ok := loadOASTClientState(findManagedOASTHome(base)); ok && st.URL != "" {
		_ = tui.SaveOAST(sessionDir, st.URL)
		_ = tui.SetScopeOASTURL(filepath.Join(sessionDir, "config", "scope.yaml"), st.URL)
	}
	fmt.Printf("OAST ON: %s (live) - blind detection armed\n", sig.Host)
}
