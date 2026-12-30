// Plan/86 Phase 4+5 — footer buttons + command palette + `:` mode.
//
// The buttons are real actions, not decoration. Each one is
// either enabled (and does the thing) or disabled with a reason
// shown inline — never hidden, never a dead click:
//   - [Validate] runs the real `shikari validate` for this scan
//     dir as a background subprocess (only once the hunt has
//     finished — validating mid-hunt would race the hunt's own
//     candidates.json writes). While it runs the footer says
//     "validating…"; the 500ms poll picks the results up.
//   - [Reject] moves the selected candidate from candidates.json
//     to rejected.json with reason "rejected from TUI" (the
//     canonical RejectedEntry shape), then refreshes. Only when
//     the hunt has finished and a candidate is selected.
//   - [Copy proof] sends the selected finding's proof to the
//     terminal clipboard via OSC 52 (the terminal-standard way);
//     the proof text is also recorded on the model so headless
//     runs can assert it without a terminal.
//   - [Export] writes <dir>/export.json (target + confirmed +
//     candidates + rejected, with an exported_at stamp).
//   - [Stop hunt] stops the scan (same as ctrl+c) and detaches.
//
// The `:` command mode and the ctrl+p palette share one command
// registry (paletteCommands): every command is runnable from
// either, so there is exactly one place that defines what the
// TUI can do.
package tui

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
)

// footerBtn is one on-screen button in the footer: label is the
// text shown, action is the command id, enabled gates the click,
// reason is shown inline when disabled.
type footerBtn struct {
	label   string
	action  string
	enabled bool
	reason  string
}

// footerButtons is the five buttons, in order, with their
// enabled state for the current model state. Validate/Reject
// need a finished hunt (they touch candidates.json / run the
// validate pipeline, both of which race a running hunt);
// Reject/Copy proof also need a selected finding.
func (m LiveModel) footerButtons() []footerBtn {
	_, hasSel := m.selectedFinding()
	btns := []footerBtn{
		{label: "Validate", action: "validate"},
		{label: "Report", action: "reportgen"},
		{label: "Reject", action: "reject"},
		{label: "Copy proof", action: "copy"},
		{label: "Export", action: "export"},
		{label: "Stop hunt", action: "stop"},
	}
	for i := range btns {
		switch btns[i].action {
		case "validate":
			if !m.finished {
				btns[i].enabled = false
				btns[i].reason = "hunt running"
			} else if m.validating {
				btns[i].enabled = false
				btns[i].reason = "validating…"
			} else if len(m.sum.CandidatesArr) == 0 {
				btns[i].enabled = false
				btns[i].reason = "no candidates"
			} else {
				btns[i].enabled = true
			}
		case "reportgen":
			// P0 lane A: generate/retry the validate+report
			// bundle. Enabled when generation can run and is
			// not already in flight; the reason names the
			// state otherwise (never a dead click).
			switch {
			case m.reportAutoState == reportAutoRunning || m.validating:
				btns[i].enabled = false
				btns[i].reason = "generating…"
			case !m.canGenerateReport():
				btns[i].enabled = false
				btns[i].reason = "hunt running"
			default:
				btns[i].enabled = true
			}
		case "reject":
			if !m.finished {
				btns[i].enabled = false
				btns[i].reason = "hunt running"
			} else if !hasSel {
				btns[i].enabled = false
				btns[i].reason = "select a finding"
			} else if fi, ok := m.selectedFinding(); ok && fi.status != "candidate" {
				btns[i].enabled = false
				btns[i].reason = "not a candidate"
			} else {
				btns[i].enabled = true
			}
		case "copy":
			if !hasSel {
				btns[i].enabled = false
				btns[i].reason = "select a finding"
			} else {
				btns[i].enabled = true
			}
		case "export":
			btns[i].enabled = true
		case "stop":
			btns[i].enabled = true
		}
	}
	return btns
}

// footerButtonsLine renders the buttons as one footer line.
// Disabled buttons carry their reason inline, so the user
// always knows WHY a button will not act.
func (m LiveModel) footerButtonsLine() string {
	// Rebuild the span map every render: a button's x range
	// is only valid for the line just rendered. Spans are
	// computed on the full line; a click x is always inside
	// the terminal width, so a button past the truncation
	// point can never be reached by a click.
	for k := range m.btnSpans {
		delete(m.btnSpans, k)
	}
	var parts []string
	x := 0
	for _, b := range m.footerButtons() {
		var label string
		if b.enabled {
			label = "[" + b.label + "]"
		} else {
			label = "[" + b.label + ": " + b.reason + "]"
		}
		m.btnSpans[b.label] = [2]int{x, x + len(label)}
		parts = append(parts, label)
		x += len(label) + 1 // +1 for the join space
	}
	line := strings.Join(parts, " ")
	if m.lastAction != "" {
		line += "  — " + m.lastAction
	}
	return line
}

// selectedFinding is the findings-table row the selection sits
// on (confirmed, candidate or rejected — the detail view's row).
func (m LiveModel) selectedFinding() (findingItem, bool) {
	items := dashboardItems(m.sum)
	if len(items) == 0 {
		return findingItem{}, false
	}
	sel := clampSel(m.findingSel, len(items))
	fi, ok := items[sel].(findingItem)
	return fi, ok
}

// exportFindings writes <dir>/export.json: the target, an
// exported_at stamp, and the three labelled lists. It never
// touches the scan's own files.
func (m LiveModel) exportFindings() (string, error) {
	out := struct {
		Target     string           `json:"target"`
		ExportedAt string           `json:"exported_at"`
		Confirmed  []CandidateAlias `json:"confirmed"`
		Candidates []CandidateAlias `json:"candidates"`
		Rejected   []RejectedEntry  `json:"rejected"`
	}{
		Target:     m.sum.Target,
		ExportedAt: time.Now().Format(time.RFC3339),
		Confirmed:  aliasCandidates(m.sum.Findings),
		Candidates: aliasCandidates(m.sum.CandidatesArr),
		Rejected:   m.sum.RejectedArr,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", err
	}
	p := filepath.Join(m.dir, "export.json")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// CandidateAlias is the export shape for a core.Candidate —
// the same fields, so export.json reads exactly like the
// scan's own findings/candidates files.
type CandidateAlias struct {
	ID         string `json:"id"`
	Module     string `json:"module"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	OWASP      string `json:"owasp"`
	CWE        string `json:"cwe"`
	Proof      string `json:"proof"`
}

func aliasCandidates(in []core.Candidate) []CandidateAlias {
	out := make([]CandidateAlias, 0, len(in))
	for _, c := range in {
		out = append(out, CandidateAlias{
			ID: c.ID, Module: c.Module, Title: c.Title, URL: c.URL,
			Severity: c.Severity, Confidence: c.Confidence,
			OWASP: c.OWASP, CWE: c.CWE, Proof: c.Proof,
		})
	}
	return out
}

// rejectSelected moves the selected candidate from
// candidates.json to rejected.json (canonical RejectedEntry
// shape, reason "rejected from TUI"), then refreshes the
// summary so the counts move immediately. Only candidates can
// be rejected — confirmed/rejected rows are not candidates.
func (m *LiveModel) rejectSelected() (string, error) {
	fi, ok := m.selectedFinding()
	if !ok {
		return "", fmt.Errorf("no finding selected")
	}
	if fi.status != "candidate" {
		return "", fmt.Errorf("%s is %s, not a candidate", fi.c.ID, fi.status)
	}
	candPath := filepath.Join(m.dir, "candidates.json")
	data, err := os.ReadFile(candPath)
	if err != nil {
		return "", err
	}
	var cands []core.Candidate
	if err := json.Unmarshal(data, &cands); err != nil {
		return "", err
	}
	kept := cands[:0]
	found := false
	for _, c := range cands {
		if c.ID == fi.c.ID {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return "", fmt.Errorf("%s not in candidates.json", fi.c.ID)
	}
	if data, err := json.MarshalIndent(kept, "", "  "); err == nil {
		if err := os.WriteFile(candPath, data, 0o644); err != nil {
			return "", err
		}
	}
	rejPath := filepath.Join(m.dir, "rejected.json")
	var rej []RejectedEntry
	if data, err := os.ReadFile(rejPath); err == nil {
		_ = json.Unmarshal(data, &rej)
	}
	rej = append(rej, RejectedEntry{ID: fi.c.ID, Reason: "rejected from TUI"})
	if data, err := json.MarshalIndent(rej, "", "  "); err == nil {
		if err := os.WriteFile(rejPath, data, 0o644); err != nil {
			return "", err
		}
	}
	m.sum = LoadSummary(m.dir)
	m.clampSelections()
	return fi.c.ID, nil
}

// validateDoneMsg reports the background `shikari validate`
// subprocess finishing (err is nil on a clean run).
type validateDoneMsg struct{ err error }

// startValidate spawns the real `shikari validate` for this scan
// dir in the background (CWD = the scan dir, so it reads that
// dir's config/scope.yaml + candidates.json). Output goes to
// validate-tui.log. The returned command waits for the process
// and delivers a validateDoneMsg; the caller sets m.validating
// and clears it on the message.
func (m LiveModel) startValidate() tea.Cmd {
	exe, err := os.Executable()
	if err != nil {
		return func() tea.Msg { return validateDoneMsg{err: err} }
	}
	logPath := filepath.Join(m.dir, "validate-tui.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return func() tea.Msg { return validateDoneMsg{err: err} }
	}
	cmd := exec.Command(exe, "validate")
	cmd.Dir = m.dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return func() tea.Msg { return validateDoneMsg{err: err} }
	}
	return func() tea.Msg {
		err := cmd.Wait()
		_ = logFile.Close()
		return validateDoneMsg{err: err}
	}
}

// copyProofCmd sends text to the terminal clipboard via OSC 52
// (the terminal-standard clipboard write). It goes through
// tea.Printf so the escape sequence is written via bubbletea's
// own output (a direct stdout write could interleave with a
// frame); a terminal that honours OSC 52 copies it, one that
// does not ignores it — nothing is lost either way, and the
// text is also recorded on the model (lastCopied).
func copyProofCmd(text string) tea.Cmd {
	enc := base64.StdEncoding.EncodeToString([]byte(text))
	return tea.Printf("\x1b]52;c;%s\x07", enc)
}

// paletteCmd is one entry in the shared command registry: the
// `:` command mode and the ctrl+p palette run the same list, so
// there is exactly one place that defines what the TUI can do.
// name is the typed name, desc is the one-line help, run is the
// action (args are the words after the name).
type paletteCmd struct {
	name string
	desc string
	run  func(m *LiveModel, args []string) tea.Cmd
}

// paletteCommands is the shared registry. Actions that need a
// finished hunt or a selected finding return a status line
// instead of acting when their precondition is unmet — the
// palette never offers a dead action silently.
func paletteCommands() []paletteCmd {
	return []paletteCmd{
		{name: "hunter", desc: "open a hunter inspector — :hunter H13", run: func(m *LiveModel, args []string) tea.Cmd {
			if len(args) == 0 {
				m.lastAction = "usage: :hunter <id> (e.g. :hunter H13)"
				return nil
			}
			// Hunter ids are uppercase (H13, BC20) — accept
			// lowercase input too.
			id := args[0]
			if _, ok := m.hunterRowByID(id); !ok {
				id = strings.ToUpper(id)
			}
			if _, ok := m.hunterRowByID(id); !ok {
				m.lastAction = "no hunter " + args[0] + " in this run"
				return nil
			}
			m.navHunter(id)
			m.lastAction = "opened hunter " + id
			return nil
		}},
		{name: "tool", desc: "open a tool inspector — :tool nuclei", run: func(m *LiveModel, args []string) tea.Cmd {
			if len(args) == 0 {
				m.lastAction = "usage: :tool <name> (e.g. :tool nuclei)"
				return nil
			}
			m.navTool(args[0])
			m.lastAction = "opened tool " + args[0]
			return nil
		}},
		{name: "finding", desc: "open a finding detail — :finding EV-H13-001", run: func(m *LiveModel, args []string) tea.Cmd {
			if len(args) == 0 {
				m.lastAction = "usage: :finding <id>"
				return nil
			}
			m.navFinding(args[0])
			m.lastAction = "opened finding " + args[0]
			return nil
		}},
		{name: "validate", desc: "run shikari validate for this scan (needs a finished hunt)", run: func(m *LiveModel, args []string) tea.Cmd {
			if !m.finished {
				m.lastAction = "validate runs after the hunt finishes"
				return nil
			}
			if m.validating {
				m.lastAction = "validate already running"
				return nil
			}
			if len(m.sum.CandidatesArr) == 0 {
				m.lastAction = "no candidates to validate"
				return nil
			}
			m.validating = true
			m.lastAction = "validating… (log: validate-tui.log)"
			return m.startValidate()
		}},
		{name: "reject", desc: "reject the selected candidate (needs a finished hunt)", run: func(m *LiveModel, args []string) tea.Cmd {
			if !m.finished {
				m.lastAction = "reject runs after the hunt finishes"
				return nil
			}
			id, err := m.rejectSelected()
			if err != nil {
				m.lastAction = "reject failed: " + err.Error()
				return nil
			}
			m.lastAction = "rejected " + id
			return nil
		}},
		{name: "export", desc: "write export.json for this scan", run: func(m *LiveModel, args []string) tea.Cmd {
			p, err := m.exportFindings()
			if err != nil {
				m.lastAction = "export failed: " + err.Error()
				return nil
			}
			m.lastAction = "exported to " + p
			return nil
		}},
		{name: "copy", desc: "copy the selected finding's proof (OSC 52)", run: func(m *LiveModel, args []string) tea.Cmd {
			fi, ok := m.selectedFinding()
			if !ok {
				m.lastAction = "select a finding first"
				return nil
			}
			m.lastCopied = fi.c.Proof
			m.lastAction = "copied proof of " + fi.c.ID
			return copyProofCmd(fi.c.Proof)
		}},
		{name: "stop", desc: "stop the hunt and detach", run: func(m *LiveModel, args []string) tea.Cmd {
			m.quit = true
			if !m.finished { // finished: plain exit, no stop record (see dispatchKeymap)
				m.stopped = true
			}
			return tea.Quit
		}},
		{name: "pause", desc: "pause the live display (the scan keeps running)", run: func(m *LiveModel, args []string) tea.Cmd {
			if m.frozen {
				m.lastAction = "display already paused (space to resume)"
				return nil
			}
			m.frozen = true
			m.lastAction = "display paused — the scan keeps running (space to resume)"
			return nil
		}},
		{name: "resume", desc: "resume the live display", run: func(m *LiveModel, args []string) tea.Cmd {
			if !m.frozen {
				m.lastAction = "display is not paused"
				return nil
			}
			m.frozen = false
			m.lastAction = "display resumed"
			m.sum = LoadSummary(m.dir)
			m.refreshExtras()
			m.readEvents()
			m.refreshLogViewport()
			m.clampSelections()
			return nil
		}},
		{name: "quit", desc: "detach — the scan keeps running", run: func(m *LiveModel, args []string) tea.Cmd {
			// Same named transition frame as q (NEXT32).
			return m.beginDetach()
		}},
		{name: "mouse", desc: "toggle the mouse (off restores native copy-paste)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.mouseOff = !m.mouseOff
			if m.mouseOff {
				m.lastAction = "mouse off — native selection/copy-paste restored (m to re-enable)"
			} else {
				m.lastAction = "mouse on — clicks work in the TUI (m to disable)"
			}
			return nil
		}},
		{name: "verbose", desc: "toggle full event-stream mode", run: func(m *LiveModel, args []string) tea.Cmd {
			m.verbose = !m.verbose
			return nil
		}},
		{name: "refresh", desc: "re-read the summary + events now", run: func(m *LiveModel, args []string) tea.Cmd {
			m.sum = LoadSummary(m.dir)
			m.refreshExtras()
			m.readEvents()
			m.refreshLogViewport()
			m.clampSelections()
			m.lastAction = "refreshed"
			return nil
		}},
		{name: "help", desc: "show the help dialog", run: func(m *LiveModel, args []string) tea.Cmd {
			// Batch 4: help is a dialog on the stack now.
			m.pushDialog(NewHelpDialog(m.keymap))
			return nil
		}},
		{name: "keys", desc: "open the Keys screen — :keys [identity]", run: func(m *LiveModel, args []string) tea.Cmd {
			// Batch 5 (§7.6): `:keys` opens the Keys screen;
			// `:keys <identity>` lands on that row (and its
			// popup adds the key — the pre-flight prompt's
			// "Add key" entry point).
			if len(args) > 0 {
				m.openKeysScreenFor(args[0])
				m.lastAction = "opened Keys screen for " + args[0]
				return nil
			}
			m.openKeysScreen()
			m.lastAction = "opened Keys screen"
			return nil
		}},
		// Resilience Phase C (C2, §2.5): every new click
		// action's keyboard equivalent — the `:` palette
		// commands. Each opens the same dialog its click
		// target opens; none of them is click-only.
		{name: "phases", desc: "show the 7 phases (↑↓ + enter for phase detail)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openPhasesDialog()
			return nil
		}},
		{name: "flow", desc: "show run flow + tool plan — :flow", run: func(m *LiveModel, args []string) tea.Cmd {
			m.navFlow()
			m.lastAction = "flow + plan — esc to go back"
			return nil
		}},
		{name: "payloads", desc: "show payload stats detail", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openPayloadStatsDialog()
			return nil
		}},
		{name: "waf", desc: "show WAF bypass detail", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openWAFDialog()
			return nil
		}},
		{name: "stuck", desc: "show stuck detail (liveness + watchdog)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openStuckDialog()
			return nil
		}},
		{name: "scope", desc: "show scope + edit in-scope hosts (:scope, e to edit)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openScopeEditDialog()
			return nil
		}},
		{name: "proxy", desc: "show proxy detail", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openProxyDialog()
			return nil
		}},
		{name: "target", desc: "show target detail", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openTargetDialog()
			return nil
		}},
		{name: "endpoints", desc: "show the endpoints list (first page)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openEndpointsDialog()
			return nil
		}},
		{name: "ai", desc: "AI setup — provider, model, API key (env-only, never stored)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openAISetupDialog()
			m.lastAction = "AI setup — esc to close"
			return nil
		}},
		{name: "tools", desc: "tools — installed / missing, install selected (:tools)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openToolsScreen()
			m.lastAction = "tools — enter installs the selected tool"
			return nil
		}},
		{name: "manual", desc: "manual tools — per-tool task-card windows, run/import evidence while hunt runs (:manual)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openManualPanel()
			return nil
		}},
		{name: "auth", desc: "auth sessions test-a/b/c — capture/test own test accounts, cookie masked (:auth)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openSessionsScreen()
			m.lastAction = "auth — t tests a role, x removes it; capture is offered after target choice"
			return nil
		}},
		{name: "install", desc: "install consent — missing tools are asked once at hunt start, default No; :tools installs selected", run: func(m *LiveModel, args []string) tea.Cmd {
			m.lastAction = "install consent: asked at hunt start (count+size, default No, named skips) — :tools to install selected now, gates never granted by consent"
			return nil
		}},
		{name: "settings", desc: "settings — theme/mouse/verbose/keys entries in the palette (:settings)", run: func(m *LiveModel, args []string) tea.Cmd {
			// NEXT32 human FAIL 1: :settings was unknown.
			// Open the palette pre-filtered to the settings
			// entries; enter runs the selected one, esc back.
			m.lastAction = "settings — enter runs the selected setting, esc back"
			if m.redesignedTUI {
				m.pushDialog(NewPaletteDialogWithQuery(m.paletteEntries(), m.keymap, "settings"))
				return nil
			}
			m.showPalette = true
			m.paletteSel = 0
			m.paletteInput.SetValue("settings")
			return m.paletteInput.Focus()
		}},
		{name: "doctor", desc: "doctor — PATH/DNS/disk health runs as `shikari doctor` outside the hunt", run: func(m *LiveModel, args []string) tea.Cmd {
			m.lastAction = "doctor: run `shikari doctor` in another terminal — shell summary is not a doctor PASS"
			return nil
		}},
		{name: "sessions", desc: "sessions manager — list / test / remove login sessions (:sessions)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openSessionsScreen()
			m.lastAction = "sessions — t tests a role, x removes it"
			return nil
		}},
		{name: "oast", desc: "OAST — show / set the blind-detection callback URL (:oast)", run: func(m *LiveModel, args []string) tea.Cmd {
			m.openOASTDialog()
			m.lastAction = "OAST — type a URL, enter saves it"
			return nil
		}},
		{name: "reportgen", desc: "reportgen — generate/retry the report bundle now (R key; needs a finished hunt)", run: func(m *LiveModel, args []string) tea.Cmd {
			if !m.canGenerateReport() {
				m.lastAction = "report bundle generates after the hunt finishes (auto) — R retries then"
				return nil
			}
			return m.startReportAuto(true)
		}},
		{name: "report", desc: "report — open the latest report bundle folder in Downloads/SHIKARI (:report; generates first if missing)", run: func(m *LiveModel, args []string) tea.Cmd {
			// P0 lane A: :report on a finished hunt with no
			// fresh bundle generates it instead of pointing at
			// a stale/nonexistent folder.
			if m.canGenerateReport() && !reportArtifactsFresh(m.dir) {
				return m.startReportAuto(true)
			}
			dir := LatestReportBundleDir()
			if dir == "" {
				m.lastAction = "report: no bundle yet - finish a hunt or run shikari report --dir <run>"
				return nil
			}
			if err := OpenReportFolder(dir); err != nil {
				m.lastAction = "report: " + err.Error()
			} else {
				m.lastAction = "report bundle: " + dir
			}
			return nil
		}},
	}
}

// runCommand runs a registry command by name with args. Unknown
// names return a status line naming the closest match instead of
// failing silently.
func (m *LiveModel) runCommand(name string, args []string) tea.Cmd {
	for _, c := range paletteCommands() {
		if c.name == name {
			return c.run(m, args)
		}
	}
	best := ""
	for _, c := range paletteCommands() {
		if strings.HasPrefix(c.name, name) && name != "" {
			best = c.name
			break
		}
	}
	if best != "" {
		m.lastAction = "unknown command :" + name + " — did you mean :" + best + "?"
	} else {
		m.lastAction = "unknown command :" + name + " — :help lists them"
	}
	return nil
}

// helpLines is the `?` help view: every key, mouse action,
// command and button, in one place. No binding is hidden.
func helpLines() []string {
	// NEXT151: the `:` command list is generated from the
	// registry itself, so help and dispatch cannot drift
	// (help used to name only a subset of the 36 commands).
	colon := make([]string, 0, len(paletteCommands()))
	for _, c := range paletteCommands() {
		colon = append(colon, ":"+c.name)
	}
	return []string{
		"keys:",
		"  ? — show this help dialog (esc closes it)",
		"  enter — open the selected row (hunter / tool / finding)",
		"  esc — back one level (inspector → table)",
		"  ↑↓ — move the selection in the focused panel",
		"  tab / shift+tab — next / previous panel",
		"  1-4 — jump to a panel (1 log, 2 hunters, 3 findings, 4 brain)",
		"  j — jump mode: press a letter to jump to a section",
		"  : — command mode (" + strings.Join(colon, ", ") + "; e.g. :hunter H13, :tool nuclei, :finding ID, :keys <identity>)",
		"  k — open the Keys screen (:keys, :keys <identity> to land on a row)",
		"  ctrl+p / ctrl+k — command palette (type to filter, enter to run)",
		"  ctrl+x then k/p/h — leader: keys / palette / help (any other key cancels, named)",
		"  f — cycle verbose stream filter chips (all/hunter/tool/errors/429)",
		"  left/right — move button focus inside a dialog (enter activates only the focused button)",
		"  v — toggle verbose (full event stream)",
		"  M — toggle log centre raw / markdown view (raw is the evidence default)",
		"  g / G — log top / back to live (follow)",
		"  r — refresh the summary + events now",
		"  R — generate/retry the validate+report bundle (auto-runs when the hunt finishes)",
		"  space — pause/resume the live display (the scan keeps running)",
		"  pgup / pgdn — scroll the centre detail (finding / hunter / tool / brain / flow / log markdown)",
		"  home / end — top / bottom of the centre detail",
		"  s — toggle the sidebar drawer (narrow terminals)",
		"  m — toggle the mouse (off restores native copy-paste)",
		"  q — detach (the scan keeps running)",
		"  ctrl+c — stop the hunt",
		"",
		"mouse:",
		"  click a row — open it (hunter / tool / finding)",
		"  click a phase row — open the phase detail (bar: phases view)",
		"  click a dashboard segment — open its detail (phase / findings / payloads / WAF / stuck / gate / scope / proxy / finished)",
		"  click a session row — open its detail (target / findings / endpoints / payloads / log / WAF / proxy / keys)",
		"  click a log line — open that event's detail (request / WAF / stuck / finding)",
		"  click a panel header — focus that panel",
		"  click a footer button — run it",
		"  wheel — scroll the LIVE tail, move the selection, or scroll the finding detail",
		"  wheel over a centre detail — scroll it (finding / hunter / tool / brain / flow)",
		"",
		"buttons (footer):",
		"  [Validate] — run shikari validate (needs a finished hunt)",
		"  [Report] — generate/retry validate+report bundle (auto on hunt finish; R key)",
		"  [Reject] — reject the selected candidate (needs a finished hunt)",
		"  [Copy proof] — copy the selected finding's proof (OSC 52)",
		"  [Export] — write export.json for this scan",
		"  [Stop hunt] — stop the scan (same as ctrl+c)",
		"",
		"CLI-only (no TUI entry — run them from the shell):",
		"  serve, update, env, db, graph, twin, auto, matrix, h16,",
		"  truth, burp,",
		"  init, h1, install-path, version",
		"  report auto-runs validate+report at hunt finish (R / [Report] / :reportgen retries; :report opens the bundle).",
		"",
		"a button shown with a reason (e.g. [Validate: hunt running])",
		"is disabled for that reason — never hidden, never a dead click.",
	}
}

// jumpTargets is the `j` jump-mode overlay: letter → section.
func jumpTargets() []struct {
	key     string
	section string
} {
	return []struct {
		key     string
		section string
	}{
		{"t", "tools"},
		{"h", "hunters"},
		{"f", "findings"},
		{"b", "brain"},
		{"l", "log"},
	}
}
