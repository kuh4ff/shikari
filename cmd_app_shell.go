package main

// Bare-`shikari` app shell host (final integration): the shell
// (lane1 RenderShell + lane2 screens + ScrollPane scrollbar)
// is the first frame; tool-owned actions dispatch here to the
// existing session/live/dashboard/setup/keys flows, then the
// shell re-enters. Non-TTY keeps the plain summary contract.

import (
	"errors"
	"os"
	"path/filepath"

	"shikari/core/keys"
	"shikari/tui"
)

func cmdAppShell(base string) error {
	// Pin base absolute before any hunt: runSessionScan chdirs
	// into the session dir and never chdirs back, so a relative
	// base ("." from bare `shikari`) would resolve inside the
	// session dir on shell re-entry — the main menu then showed
	// "0 hunt sessions stored" with the session on disk (26 Dec
	// human test issue 4), and a second new hunt would nest its
	// session inside the first. Every dispatch below (new /
	// resume / keys / setup / book) inherits the pinned base.
	base = tuiBaseDir(base)
	if maybeDashboardBeforeTUI(tuiBaseDir(base)) {
		return nil // q at the first-launch dashboard = quit
	}
	keys.SetStoreBase(tuiBaseDir(base))
	if !tui.IsTTY() {
		_, err := tui.RunAppShell(tui.BuildLane2Data(base))
		return err
	}
	// pending is shown as the shell note on re-entry: guidance
	// printed here between alt-screen exits was hidden by the
	// re-entry, so luna.edit / lane-A guidance / book clicks
	// looked dead (NEXT19 live).
	pending := ""
	for {
		data := tui.BuildLane2Data(base)
		data.InitialNote = pending
		pending = ""
		action, err := tui.RunAppShell(data)
		if err != nil {
			return err
		}
		switch action {
		case "quit", "summary", "":
			return nil
		case "new":
			if err := cmdTUINewSession(base); err != nil {
				if errors.Is(err, errLiveProcessExit) {
					return nil
				}
				pending = "new session: " + err.Error()
			}
		case "resume":
			// Session picker -> dashboard (existing flow).
			if err := cmdTUISessionLegacy(base); err != nil {
				pending = "resume: " + err.Error()
			}
		case "setup", "setup.fix":
			home := tuiBaseDir(base)
			if err := runSetupWizard(home, setupOpts{skip: map[string]bool{}, only: map[string]bool{}, keyFromEnv: map[string]string{}}, os.Stdin, os.Stdout); err != nil {
				pending = "setup: " + err.Error()
			}
		case "keys.add", "keys.import", "keys.rotate", "keys.test":
			if err := tui.RunKeysScreen(base); err != nil {
				pending = "keys: " + err.Error()
			}
		case "sessions.capture":
			pending = "capture test-a/test-b after choosing a target: capture is offered in the target flow (never in setup)"
			if err := cmdTUINewSession(base); err != nil {
				if errors.Is(err, errLiveProcessExit) {
					return nil
				}
				pending = "capture: " + err.Error()
			}
		case "book.open", "book.folder":
			// Report access means OPEN it (browser / file
			// manager), not print a path and drop the user
			// into the session picker (next7 fix).
			data := tui.BuildLane2Data(base)
			switch {
			case !data.Book.Present || data.Book.Path == "":
				pending = "session book: DEGRADED none yet - run a hunt, the book is built into its report bundle"
			case action == "book.folder":
				dir := filepath.Dir(data.Book.Path)
				if err := tui.OpenReportFolder(dir); err != nil {
					pending = "book folder: " + err.Error() + " - path: " + dir
				} else {
					pending = "session book folder opened: " + dir
				}
			default:
				if err := tui.OpenReportFile(data.Book.Path); err != nil {
					pending = "book: " + err.Error()
				} else {
					pending = "session book opened: " + data.Book.Path
				}
			}
		case "lanea.refresh":
			// Loop re-enters and BuildLane2Data reloads feeds.
		case "doctor", "update.check", "backup", "offline", "scope.import",
			"scope.guard", "presets", "sessions.test", "swap.matrix",
			"log.open", "budget", "graphs.live", "hunter.detail",
			"oast.inbox", "replay", "exchange.inspect", "triage",
			"timeline", "export":
			pending = laneAGuidance(action)
		case "luna.edit", "luna.test":
			pending = "Luna AI is advisory only; deterministic engine is the core. Configure via AI setup in the live screen or `shikari ai` - key value is never shown."
		default:
			pending = "shell action: " + action + " - not dispatched, back to shell"
		}
	}
}

// laneAGuidance is the honest host next step for lane-A screen
// actions: guidance to the real CLI/live flow, never a fake run.
func laneAGuidance(action string) string {
	switch action {
	case "doctor":
		return "doctor: run `shikari doctor` in another terminal for PATH/DNS/disk/full health, stdout only, no export file (shell summary is not a doctor PASS)"
	case "update.check":
		return "update: run the update command outside a hunt - checksum, backup, then restart; never mid-hunt"
	case "backup":
		return "backup: keep the ship backup beside the executable; restore is hash-verified, config export encrypted"
	case "offline":
		return "offline: build the offline bundle before field work (size/checksum/disk guard applies)"
	case "scope.import":
		return "import scope: paste/file/program scope is parsed and diffed first; wildcard only if the program grants it"
	case "scope.guard":
		return "scope guard: only in-scope hosts are requested; out-of-scope is listed, never tested"
	case "presets":
		return "presets: pick after target choice; safe defaults never widen scope"
	case "sessions.test":
		return "session health: live-test roles from the sessions screen; expired pauses IDOR until re-capture"
	case "swap.matrix":
		return "swap matrix: guidance only - hunt engine runs deterministic a/b/anon x method on own objects only, write cells approve-gated, owner control beside every result"
	case "log.open":
		return "log pane: redacted events tail is on frame 33; full verbose stream is in the live hunt"
	case "budget":
		return "budget/rate: set in hunt config; global per-host limiter smooths only, no IP rotation, 429 backs off"
	case "graphs.live":
		return "live graphs: freeze/export from the live hunt; shell snapshot refreshes on re-entry"
	case "hunter.detail":
		return "hunter detail: run scoped or disable from the live hunt; candidates are not confirmed"
	case "oast.inbox":
		return "OAST inbox: matched/unmatched callbacks persist; unmatched stays unmatched"
	case "replay":
		return "replay: send only from live replay with scope/rate/typed-approve guards; shell never sends"
	case "exchange.inspect":
		return "inspector: replay/copy-curl/diff/save evidence from the live finding; values stay redacted"
	case "triage":
		return "triage: guidance only - no mark-ready / needs-proof / drop-FP action in the shell; ready needs two-signal validate + control first"
	case "timeline":
		return "timeline: scrub finding/429/approve events in the session book"
	case "export":
		return "export: redaction scan first, then chosen formats; single-file export warns before sharing"
	}
	return "shell action: " + action
}
