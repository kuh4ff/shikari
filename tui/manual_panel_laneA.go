// Manual panel (Lane A, 22 Dec 2026 user order): alag window
// har manual tool ke liye. Live run ke dauraan :manual khulta
// hai — hunt background me chalta rehta hai (dialog sirf keys
// leta hai; poll/tick msgs LiveModel me jaari rehte hain, aur
// run/import tea.Cmd se UI thread ke bahar hota hai).
//
// List: 37 manual flow / 25 tool (NEXT116 massdns census), search (/), reason filter
// (f cycle), status har row par. Detail window: kya hai, kyun
// manual, exact steps, scope-bound command, input fields
// (target/artifact), run (sirf offline/diagnostic), import
// (file/paste -> manual-import parser -> journal/report row),
// skip-with-reason. Terminal-manual (credential dumping,
// exploitation, person-OSINT, internal, raw-socket, cloud,
// poisoning, bruteforce) kabhi panel se run nahi hota — task
// card + evidence import hi raasta hai. Sensitive par typed
// OWN confirm + own-account warning. OOS target par command
// generate hi nahi hota (tools.ManualCommand scope guard).
package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
	"shikari/tools"
)

type manualView int

const (
	manualViewList manualView = iota
	manualViewDetail
)

type manualMode int

const (
	manualModeNone manualMode = iota
	manualModeSearch
	manualModeEditTarget
	manualModeEditArtifact
	manualModeImportPath
	manualModeSkipReason
	manualModeConfirmOwn
	manualModeConfirmRun
	manualModePasteWait
)

// manualDoneMsg carries one async run/import outcome back.
type manualDoneMsg struct {
	flowID string
	note   string
	failed bool
}

// ManualPanel is the :manual dialog.
type ManualPanel struct {
	runDir      string
	entries     []tools.ManualPanelEntry
	states      map[string]tools.ManualTaskRecord
	hostAllowed func(string) bool

	view   manualView
	mode   manualMode
	sel    int
	scroll int
	query  string
	reason string // "" = all reasons
	input  string
	note   string

	target   string
	artifact string
	// confirmed holds flow ids the operator unlocked with a
	// typed OWN confirmation this session (never persisted as
	// consent; the audit row records the act, not a grant).
	confirmed map[string]bool
	running   map[string]bool
	frame     int
	trans     Transition
	footer    DialogFooter
	geom      DialogLayoutGeometry
	rowYs     []int
}

// NewManualPanel builds the panel over the seed registry.
// hostAllowed is the hunt scope predicate (core.Scope.
// HostAllowed); nil fails closed in tools.ManualCommand.
func NewManualPanel(runDir, target string, hostAllowed func(string) bool) *ManualPanel {
	p := &ManualPanel{
		runDir:      runDir,
		entries:     tools.ManualPanelEntries(tools.SeedFlowRegistry()),
		states:      tools.LoadManualTaskStates(runDir),
		hostAllowed: hostAllowed,
		target:      target,
		confirmed:   map[string]bool{},
		running:     map[string]bool{},
		trans:       NewTransition(currentMotionPrefs().Reduced),
		footer: DialogFooter{
			Secondary:    NewButtonRow(NewButton("Close", "close")),
			HintCommands: map[string]CommandID{"close": CmdDialogClose},
		},
	}
	p.footer.ResolveHints()
	if hostAllowed == nil {
		p.note = "no scope loaded — fail closed: commands blocked until scope.yaml loads"
	}
	return p
}

// openManualPanel pushes the panel on the live screen. Scope
// comes from the loaded hunt scope; missing scope = nil
// predicate = fail closed, named in the panel note.
func (m *LiveModel) openManualPanel() {
	var allowed func(string) bool
	target := m.sum.Target
	if m.scopeLoaded != nil {
		sc := m.scopeLoaded
		allowed = sc.HostAllowed
		if target == "" {
			target = sc.Target
		}
	} else if sc, err := core.LoadScope(m.dir + "/config/scope.yaml"); err == nil {
		allowed = sc.HostAllowed
		if target == "" {
			target = sc.Target
		}
	}
	m.pushDialog(NewManualPanel(m.dir, target, allowed))
	m.lastAction = "manual panel — hunt keeps running; enter opens a tool window, esc closes"
}

func (p *ManualPanel) Title() string {
	if p.view == manualViewDetail {
		if e, ok := p.selected(); ok {
			return "Manual — " + e.Tool + " · " + e.Flow.ID
		}
	}
	return "Manual tools — task cards (hunt keeps running)"
}
func (p *ManualPanel) Size() DialogSize { return DialogXLarge }

func (p *ManualPanel) Dismissible() bool { return true }

// HandlesEsc (audit 24 Dec 2026): in detail view / an input mode
// esc means back / cancel-mode (as the footer advertises), so the
// stack must deliver esc to the panel instead of popping it. In
// the plain list esc closes via the stack as before. ctrl+c
// always closes at the stack layer.
func (p *ManualPanel) HandlesEsc() bool {
	return p.view == manualViewDetail || p.mode != manualModeNone
}

// HandlesWheel: the panel consumes raw wheel ticks (one row /
// three lines) instead of the stack's pgdn synthesis.
func (p *ManualPanel) HandlesWheel() bool { return true }

// NeedsSpinner: the finished live screen keeps its spinner loop
// only while a manual run/transition is actually animating.
func (p *ManualPanel) NeedsSpinner() bool {
	return len(p.running) > 0 || p.trans.Active()
}
func (p *ManualPanel) CloseOnClickOutside() bool { return true }
func (p *ManualPanel) OnClose() tea.Cmd          { return nil }
func (p *ManualPanel) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	return p, nil
}

func (p *ManualPanel) visible() []tools.ManualPanelEntry {
	return tools.FilterManualPanel(p.entries, p.query, p.reason)
}

func (p *ManualPanel) selected() (tools.ManualPanelEntry, bool) {
	vis := p.visible()
	if p.sel < 0 || p.sel >= len(vis) {
		return tools.ManualPanelEntry{}, false
	}
	return vis[p.sel], true
}

func (p *ManualPanel) statusOf(e tools.ManualPanelEntry) string {
	if p.running[e.Flow.ID] {
		return tools.ManualStatusRunning
	}
	if rec, ok := p.states[e.Flow.ID]; ok {
		return rec.Status
	}
	return tools.ManualStatusPending
}

func (p *ManualPanel) inputs() tools.ManualInputs {
	return tools.ManualInputs{Target: p.target, Artifact: p.artifact}
}

// currentCommand is the scope-bound command for the selected
// entry, "" when blocked (OOS / sensitive-unconfirmed / no
// scope). The detail window shows the named block reason.
func (p *ManualPanel) currentCommand() string {
	e, ok := p.selected()
	if !ok {
		return ""
	}
	cmd, err := tools.ManualCommand(e, p.inputs(), p.hostAllowed, p.confirmed[e.Flow.ID])
	if err != nil {
		return ""
	}
	return cmd
}

func (p *ManualPanel) commandBlockReason() string {
	e, ok := p.selected()
	if !ok {
		return ""
	}
	_, err := tools.ManualCommand(e, p.inputs(), p.hostAllowed, p.confirmed[e.Flow.ID])
	if err == nil {
		return ""
	}
	return err.Error()
}

func (p *ManualPanel) reasonCycle() []string {
	counts := tools.ManualReasonCounts(p.entries)
	reasons := make([]string, 0, len(counts))
	for r := range counts {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	return append([]string{""}, reasons...)
}

func (p *ManualPanel) switchView(v manualView) {
	from := "list"
	if p.view == manualViewDetail {
		from = "detail"
	}
	to := "list"
	if v == manualViewDetail {
		to = "detail"
	}
	p.trans.Start(from, to)
	p.view = v
	p.scroll = 0
}

// --- async work (off the UI thread; hunt poll never blocks) ---

func (p *ManualPanel) importCmd(e tools.ManualPanelEntry, path string) tea.Cmd {
	runDir := p.runDir
	return func() tea.Msg {
		// Cap the read itself: reading a multi-GB evidence
		// file whole and truncating after is an OOM path.
		f, err := os.Open(path)
		if err != nil {
			return manualDoneMsg{flowID: e.Flow.ID, failed: true,
				note: "import failed: " + err.Error()}
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return manualDoneMsg{flowID: e.Flow.ID, failed: true,
				note: "import failed: " + err.Error()}
		}
		res, err := tools.ImportManualEvidence(runDir, e, string(data), "operator")
		if err != nil {
			return manualDoneMsg{flowID: e.Flow.ID, failed: true,
				note: "import journal failed: " + err.Error()}
		}
		if res.Status == tools.FlowParseManualImported {
			return manualDoneMsg{flowID: e.Flow.ID,
				note: fmt.Sprintf("import done: %s — %d record(s) journalled (manual-import)", e.Flow.ID, len(res.Records))}
		}
		return manualDoneMsg{flowID: e.Flow.ID, failed: true,
			note: "import degraded: " + res.Status + " (" + res.GapReason + ") — flow stays pending, not done"}
	}
}

func (p *ManualPanel) pasteImportCmd(e tools.ManualPanelEntry, raw string) tea.Cmd {
	runDir := p.runDir
	return func() tea.Msg {
		res, err := tools.ImportManualEvidence(runDir, e, raw, "operator")
		if err != nil {
			return manualDoneMsg{flowID: e.Flow.ID, failed: true, note: "import journal failed: " + err.Error()}
		}
		if res.Status == tools.FlowParseManualImported {
			return manualDoneMsg{flowID: e.Flow.ID,
				note: fmt.Sprintf("import done: %s — %d record(s) journalled (manual-import)", e.Flow.ID, len(res.Records))}
		}
		return manualDoneMsg{flowID: e.Flow.ID, failed: true,
			note: "import degraded: " + res.Status + " (" + res.GapReason + ") — flow stays pending, not done"}
	}
}

func (p *ManualPanel) runCmd(e tools.ManualPanelEntry) tea.Cmd {
	runDir, in, allowed, confirmed := p.runDir, p.inputs(), p.hostAllowed, p.confirmed[e.Flow.ID]
	argv, err := tools.ManualArgv(e, in, allowed, confirmed)
	if err != nil {
		p.note = err.Error()
		return nil
	}
	p.running[e.Flow.ID] = true
	p.note = "running " + strings.Join(argv, " ") + " … (hunt keeps running)"
	return func() tea.Msg {
		_ = tools.MarkManualRunning(runDir, e, argv, "operator")
		out, runErr := tools.RunManualTask(context.Background(), e, in, allowed, confirmed)
		if strings.TrimSpace(out) == "" && runErr != nil {
			// Journal the failure honestly; stays pending.
			_, _ = tools.ImportManualEvidence(runDir, e, "", "operator")
			return manualDoneMsg{flowID: e.Flow.ID, failed: true,
				note: "run failed: " + runErr.Error() + " — no output imported, flow stays pending"}
		}
		res, err := tools.ImportManualEvidence(runDir, e, out, "operator")
		if err != nil {
			return manualDoneMsg{flowID: e.Flow.ID, failed: true, note: "run import journal failed: " + err.Error()}
		}
		if res.Status == tools.FlowParseManualImported {
			note := fmt.Sprintf("run+import done: %s — %d record(s) journalled", e.Flow.ID, len(res.Records))
			if runErr != nil {
				note += " (tool exit noted: " + runErr.Error() + ")"
			}
			return manualDoneMsg{flowID: e.Flow.ID, note: note}
		}
		return manualDoneMsg{flowID: e.Flow.ID, failed: true,
			note: "run output degraded: " + res.Status + " — flow stays pending"}
	}
}

// --- update ---

func (p *ManualPanel) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case manualDoneMsg:
		delete(p.running, m.flowID)
		p.states = tools.LoadManualTaskStates(p.runDir)
		p.note = m.note
		return p, nil
	case tea.PasteMsg:
		if p.mode == manualModePasteWait {
			if e, ok := p.selected(); ok {
				p.mode = manualModeNone
				return p, p.pasteImportCmd(e, m.Content)
			}
		}
		if p.mode != manualModeNone && p.mode != manualModeConfirmRun {
			p.input += strings.TrimSpace(m.Content)
			if p.mode == manualModeSearch {
				// Paste filters live like typing does.
				p.query = p.input
				p.sel = 0
			}
		}
		return p, nil
	case tea.MouseWheelMsg:
		// Raw wheel (HandlesWheel): one tick = one row in the
		// list, three lines in detail — never the pgdn page
		// jump the stack synthesis used to deliver.
		down := m.Button == tea.MouseWheelDown
		up := m.Button == tea.MouseWheelUp
		if p.mode != manualModeNone || (!down && !up) {
			return p, nil
		}
		if p.view == manualViewList {
			if down && p.sel < len(p.visible())-1 {
				p.sel++
			} else if up && p.sel > 0 {
				p.sel--
			}
		} else if down {
			p.scroll += 3
		} else if p.scroll >= 3 {
			p.scroll -= 3
		} else {
			p.scroll = 0
		}
		return p, nil
	case tea.KeyPressMsg:
		p.trans.Step()
		return p.key(m.String())
	}
	// Spinner/anim ticks advance the transition + running glyph.
	p.frame++
	p.trans.Step()
	return p, nil
}

func (p *ManualPanel) key(k string) (Dialog, tea.Cmd) {
	if k == "ctrl+c" {
		// The stack only closes on ctrl+c while Dismissible
		// (plain list); in detail/mode the key reaches here
		// and must still close the panel, never type/swallow.
		return nil, nil
	}
	if p.mode != manualModeNone {
		return p.modeKey(k)
	}
	if p.view == manualViewList {
		return p.listKey(k)
	}
	return p.detailKey(k)
}

func (p *ManualPanel) modeKey(k string) (Dialog, tea.Cmd) {
	switch k {
	case "esc":
		p.mode = manualModeNone
		p.input = ""
		p.note = "cancelled"
		return p, nil
	case "backspace":
		if len(p.input) > 0 {
			r := []rune(p.input)
			p.input = string(r[:len(r)-1])
		}
		if p.mode == manualModeSearch {
			p.query = p.input
			p.sel = 0
		}
		return p, nil
	case "enter":
		return p.modeCommit()
	default:
		if k == "space" {
			k = " "
		}
		if len([]rune(k)) == 1 {
			p.input += k
			if p.mode == manualModeSearch {
				p.query = p.input
				p.sel = 0
			}
		}
		return p, nil
	}
}

func (p *ManualPanel) modeCommit() (Dialog, tea.Cmd) {
	mode, input := p.mode, strings.TrimSpace(p.input)
	p.mode, p.input = manualModeNone, ""
	e, hasEntry := p.selected()
	switch mode {
	case manualModeSearch:
		p.query = input
		p.sel = 0
		p.note = fmt.Sprintf("search %q — %d flow(s)", input, len(p.visible()))
	case manualModeEditTarget:
		p.target = input
		if reason := p.commandBlockReason(); reason != "" {
			p.note = reason
		} else {
			p.note = "target set: " + input + " (in scope)"
		}
	case manualModeEditArtifact:
		p.artifact = input
		p.note = "artifact set: " + input
	case manualModeImportPath:
		if !hasEntry || input == "" {
			p.note = "import needs an evidence file path"
			return p, nil
		}
		p.note = "importing " + input + " …"
		return p, p.importCmd(e, input)
	case manualModeSkipReason:
		if !hasEntry {
			return p, nil
		}
		if err := tools.SkipManualTask(p.runDir, e, input, "operator"); err != nil {
			p.note = err.Error()
			return p, nil
		}
		p.states = tools.LoadManualTaskStates(p.runDir)
		p.note = "skipped " + e.Flow.ID + " — " + input + " (journalled)"
	case manualModeConfirmOwn:
		if !hasEntry {
			return p, nil
		}
		if input != "OWN" {
			p.note = "confirm failed: type OWN exactly (own account/artifact only)"
			return p, nil
		}
		p.confirmed[e.Flow.ID] = true
		_ = tools.AppendManualTaskRecord(p.runDir, tools.ManualTaskRecord{
			FlowID: e.Flow.ID, Tool: e.Tool, Reason: e.Flow.ManualReason,
			Class: e.Class, Status: p.statusOf(e), Action: "confirm",
			Detail: "typed OWN: own-account/own-artifact use confirmed for this session",
			Actor:  "operator",
		})
		p.note = "OWN confirmed for " + e.Flow.ID + " — task card visible; run still never from panel"
	case manualModeConfirmRun:
		if !hasEntry {
			return p, nil
		}
		return p, p.runCmd(e)
	case manualModePasteWait:
		p.note = "paste evidence with ctrl+v, esc cancels"
		p.mode = manualModePasteWait
	}
	return p, nil
}

func (p *ManualPanel) listKey(k string) (Dialog, tea.Cmd) {
	vis := p.visible()
	switch k {
	case "esc", "q":
		return nil, nil
	case "down", "j":
		if p.sel < len(vis)-1 {
			p.sel++
		}
	case "up", "k":
		if p.sel > 0 {
			p.sel--
		}
	case "g":
		p.sel = 0
	case "G":
		if len(vis) > 0 {
			p.sel = len(vis) - 1
		}
	case "pgdn", "pgdown":
		p.sel += 10
		if p.sel >= len(vis) {
			p.sel = len(vis) - 1
		}
		if p.sel < 0 {
			p.sel = 0
		}
	case "pgup":
		p.sel -= 10
		if p.sel < 0 {
			p.sel = 0
		}
	case "/":
		p.mode, p.input = manualModeSearch, p.query
	case "f":
		cycle := p.reasonCycle()
		for i, r := range cycle {
			if r == p.reason {
				p.reason = cycle[(i+1)%len(cycle)]
				break
			}
		}
		p.sel = 0
		if p.reason == "" {
			p.note = "reason filter: all"
		} else {
			p.note = fmt.Sprintf("reason filter: %s (%d flow(s))", p.reason, len(p.visible()))
		}
	case "F":
		p.query, p.reason, p.sel = "", "", 0
		p.note = "filters cleared"
	case "enter":
		if _, ok := p.selected(); ok {
			p.switchView(manualViewDetail)
		}
	}
	return p, nil
}

func (p *ManualPanel) detailKey(k string) (Dialog, tea.Cmd) {
	e, ok := p.selected()
	if !ok {
		p.switchView(manualViewList)
		return p, nil
	}
	switch k {
	case "esc":
		p.switchView(manualViewList)
	case "pgdn", "pgdown":
		p.scroll += 10
	case "down", "j":
		p.scroll++
	case "pgup":
		p.scroll -= 10
		if p.scroll < 0 {
			p.scroll = 0
		}
	case "up", "k":
		if p.scroll > 0 {
			p.scroll--
		}
	case "e":
		p.mode, p.input = manualModeEditTarget, p.target
	case "a":
		p.mode, p.input = manualModeEditArtifact, p.artifact
	case "u":
		if e.Sensitive && !p.confirmed[e.Flow.ID] {
			p.mode, p.input = manualModeConfirmOwn, ""
			p.note = "type OWN to confirm own-account/own-artifact use"
		} else {
			p.note = "no OWN confirm needed for this flow"
		}
	case "r":
		if !e.Runnable {
			p.note = e.Flow.ID + " is " + e.Class + " (" + e.ReasonHead + "): task card only — the panel never runs it; run it yourself and import evidence"
			return p, nil
		}
		if p.running[e.Flow.ID] {
			p.note = "already running: " + e.Flow.ID
			return p, nil
		}
		argv, err := tools.ManualArgv(e, p.inputs(), p.hostAllowed, p.confirmed[e.Flow.ID])
		if err != nil {
			p.note = err.Error()
			return p, nil
		}
		p.mode = manualModeConfirmRun
		p.note = "run exactly: " + strings.Join(argv, " ") + " — enter confirms, esc cancels"
	case "i":
		p.mode, p.input = manualModeImportPath, ""
	case "p":
		p.mode = manualModePasteWait
		p.note = "paste evidence now (ctrl+v), esc cancels"
	case "s":
		p.mode, p.input = manualModeSkipReason, ""
	case "c":
		if cmd := p.currentCommand(); cmd != "" {
			p.note = CopyToast
			return p, CopyCmd(cmd)
		}
		p.note = "nothing to copy: " + p.commandBlockReason()
	}
	return p, nil
}

// HandleClick selects a list row (second click on the selected
// row opens its window) or closes via the footer.
func (p *ManualPanel) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	// Only the Close button itself closes — a click anywhere
	// else on the footer band used to close the panel.
	if p.geom.FooterRow >= 0 && y == p.geom.FooterRow {
		for _, rc := range p.geom.Buttons {
			if rc.Contains(x, y) {
				return nil, nil, true
			}
		}
		return p, nil, true
	}
	if p.view == manualViewList {
		vis := p.visible()
		for i, ry := range p.rowYs {
			if y == ry && i < len(vis) {
				if p.sel == i {
					p.switchView(manualViewDetail)
				} else {
					p.sel = i
				}
				return p, nil, true
			}
		}
	}
	return p, nil, true
}

// --- view ---

func (p *ManualPanel) countsLine() string {
	toolsSeen := map[string]bool{}
	byStatus := map[string]int{}
	for _, e := range p.entries {
		toolsSeen[e.Tool] = true
		byStatus[p.statusOf(e)]++
	}
	return fmt.Sprintf("%d manual flow(s) / %d tool(s) · pending %d · running %d · done %d · skipped %d",
		len(p.entries), len(toolsSeen),
		byStatus[tools.ManualStatusPending], byStatus[tools.ManualStatusRunning],
		byStatus[tools.ManualStatusDone], byStatus[tools.ManualStatusSkipped])
}

func (p *ManualPanel) listLines() []string {
	lines := []string{p.countsLine()}
	filter := "reason: all"
	if p.reason != "" {
		filter = fmt.Sprintf("reason: %s (%d)", p.reason, tools.ManualReasonCounts(p.entries)[p.reason])
	}
	if p.query != "" {
		filter += " · search: " + p.query
	}
	lines = append(lines, filter+" · target: "+p.target, "")
	lines = append(lines, "  "+padTo("tool", 20)+padTo("flow", 38)+padTo("reason", 24)+"status")
	vis := p.visible()
	p.rowYs = make([]int, len(vis))
	for i, e := range vis {
		marker := "  "
		if i == p.sel {
			marker = "▸ "
		}
		status := p.statusOf(e)
		if status == tools.ManualStatusRunning {
			status += " " + SpinnerFrameFor(e.Flow.ID, p.frame, currentMotionPrefs().Reduced)
		}
		line := marker + padTo(e.Tool, 20) + padTo(truncate(e.Flow.ID, 37), 38) + padTo(e.ReasonHead, 24) + status
		if i == p.sel {
			line = DefaultTheme.ActionFocused.Render(line)
		}
		lines = append(lines, line)
	}
	if len(vis) == 0 {
		lines = append(lines, "  no manual flow matches — F clears filters")
	}
	return lines
}

func (p *ManualPanel) detailLines() []string {
	e, ok := p.selected()
	if !ok {
		return []string{"no manual flow selected"}
	}
	lines := []string{
		e.Tool + " — " + e.Flow.Title,
		"flow: " + e.Flow.ID + " · phase: " + e.Flow.Phase + " · status: " + p.statusOf(e),
		"",
		"why manual: " + e.Flow.ManualReason + " (class: " + e.Class + ")",
		"next action: " + e.NextAction,
	}
	if e.OwnAccountOnly {
		lines = append(lines, "WARNING: own account / own device / own artifact only — never another person's data, never outside authorised scope.")
	}
	if e.Sensitive && !p.confirmed[e.Flow.ID] {
		lines = append(lines, "Sensitive flow: command hidden until you type OWN (u) confirming own-account/own-artifact use.")
	}
	lines = append(lines, "", "steps:")
	lines = append(lines, tools.ManualSteps(e)...)
	lines = append(lines, "",
		"inputs: target="+p.target+" (e to edit) · artifact="+emptyDash(p.artifact)+" (a to edit)")
	if cmd := p.currentCommand(); cmd != "" {
		lines = append(lines, "command: "+cmd)
	} else {
		lines = append(lines, "command: BLOCKED — "+p.commandBlockReason())
	}
	if e.Runnable {
		lines = append(lines, "run: r (exact argv confirm first; async, hunt keeps running)")
	} else {
		lines = append(lines, "run: never from panel (task card only) — run it yourself, import evidence here")
	}
	lines = append(lines, "import: i = evidence file · p = paste evidence · skip: s (reason mandatory) · copy command: c")
	if rec, ok := p.states[e.Flow.ID]; ok {
		lines = append(lines, fmt.Sprintf("journal: [%s] %s — %s (%s, %s)", rec.Status, rec.Action, rec.Detail, rec.Actor, rec.TS))
	}
	return lines
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func (p *ManualPanel) modePrompt() string {
	switch p.mode {
	case manualModeSearch:
		return "search: " + p.input + "▌ (enter apply, esc cancel)"
	case manualModeEditTarget:
		return "target (in-scope host only): " + p.input + "▌"
	case manualModeEditArtifact:
		return "artifact path (staged own artifact): " + p.input + "▌"
	case manualModeImportPath:
		return "evidence file path: " + p.input + "▌ (enter imports via manual-import)"
	case manualModeSkipReason:
		return "skip reason (mandatory): " + p.input + "▌"
	case manualModeConfirmOwn:
		return "type OWN (own account/artifact only): " + p.input + "▌"
	case manualModeConfirmRun:
		return p.note
	case manualModePasteWait:
		return "paste evidence now (ctrl+v), esc cancels"
	}
	return ""
}

func (p *ManualPanel) View(width, height int) string {
	var body []string
	if p.view == manualViewDetail {
		body = p.detailLines()
	} else {
		body = p.listLines()
	}
	// Animated transition bar (existing Transition + expiry
	// bar style; reduced motion = no bar). Content itself is
	// never masked: a task card must stay readable mid-switch.
	barLines := 0
	if p.trans.Active() && width > 16 {
		frac := EaseInOutCubic(float64(p.trans.frame) / float64(p.trans.frames))
		body = append([]string{ToastExpiryBar(frac, width-16)}, body...)
		barLines = 1
	}
	if prompt := p.modePrompt(); prompt != "" {
		body = append(body, "", prompt)
	} else if p.note != "" {
		body = append(body, "", p.note)
	}
	if p.view == manualViewList {
		body = append(body, "", "↑↓/jk move · enter tool window · / search · f reason filter · F clear · esc close (hunt keeps running)")
	} else {
		body = append(body, "", "r run · i import file · p paste · s skip · e target · a artifact · u OWN confirm · c copy · esc back")
	}
	// Scroll clamp + row click offsets (audit 24 Dec 2026):
	// adjust scroll FIRST, then map rows from the final offset
	// and the transition-bar line count — the old order mapped
	// rows from the pre-adjust scroll and ignored the bar, so
	// clicks landed one row off mid-transition / after a
	// selection jump. Detail scroll clamps to the body so
	// pgup never has an unbounded dead zone.
	if p.view == manualViewList && height > 12 {
		visBody := height - 10
		if p.sel+4 >= p.scroll+visBody {
			p.scroll = p.sel + 4 - visBody + 1
		}
		if p.sel+4 < p.scroll {
			p.scroll = p.sel + 4
		}
	}
	if p.scroll < 0 {
		p.scroll = 0
	}
	if height > 0 {
		// Fixed chrome (border/title/divider/footer band)
		// + the scroll note line eat ~7 rows.
		if max := MaxScroll(len(body), height-7); p.scroll > max {
			p.scroll = max
		}
	} else if max := len(body) - 1; p.scroll > max && max >= 0 {
		p.scroll = max
	}
	vis := p.visible()
	p.rowYs = make([]int, len(vis))
	for i := range vis {
		// Box chrome (border+title+divider = 3) + list header
		// lines (counts/filter/blank/columns = 4) + bar.
		p.rowYs[i] = 3 + barLines + 4 + i - p.scroll
	}
	layout := DialogLayout{Title: p.Title(), Body: body, Footer: p.footer, Scroll: p.scroll}
	box, geom := layout.Render(width, height)
	p.geom = geom
	return box
}
