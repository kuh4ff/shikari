package main

// Wave7-B: `shikari setup` full TUI screen. The SAME step
// functions, signals, state file and consent gates as the plain
// wizard run in a goroutine; a channel bridge turns their
// printf/ask/secret prompts into Bubble Tea messages, so the
// animated screen can never drift from the tested plain logic.
// Non-TTY, --non-interactive, --status and --plain keep the
// plain path byte-for-byte. Secrets are typed hidden, never
// logged; CA trust runs as a released-terminal subprocess so
// the OS consent UI and its output stay real.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/tui"
)

// setupStdoutIsTTY is the cross-platform stdout TTY gate
// (stdoutIsTTY exists only in the Windows CA seam file).
func setupStdoutIsTTY() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// --- bridge (setupIO seam) ---

type setupBridgeEvent struct {
	kind      string // log | gate | yesno | choice | text | secret | exec | step | done
	text      string
	stepID    string
	signal    setupSignal
	execArgs  []string
	reply     chan string
	execReply chan error
}

type setupBridge struct {
	events chan setupBridgeEvent
}

func newSetupBridge() *setupBridge {
	return &setupBridge{events: make(chan setupBridgeEvent, 256)}
}

func (b *setupBridge) log(text string) {
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			b.events <- setupBridgeEvent{kind: "log", text: strings.TrimRight(line, " \t")}
		}
	}
}

func (b *setupBridge) ask(kind, prompt string) string {
	reply := make(chan string, 1)
	b.events <- setupBridgeEvent{kind: kind, text: strings.TrimSpace(prompt), reply: reply}
	return <-reply
}

func (b *setupBridge) execSelf(args ...string) error {
	reply := make(chan error, 1)
	b.events <- setupBridgeEvent{kind: "exec", execArgs: args, execReply: reply}
	return <-reply
}

// --- runner goroutine: same loop contract as plain wizard ---

type setupTUIRunResult struct {
	failures int
	quit     bool
	err      error
}

func runSetupStepsBridged(home string, opts setupOpts, sio *setupIO, st *setupState, bridge *setupBridge) setupTUIRunResult {
	steps := setupStepFuncs(home, opts, sio, st)
	var signals []setupSignal
	quit := false
	for _, def := range setupStepDefs {
		if def.ID == "report" || quit {
			continue
		}
		if len(opts.only) > 0 && !opts.only[def.ID] {
			continue
		}
		bridge.events <- setupBridgeEvent{kind: "step", stepID: def.ID}
		if opts.skip[def.ID] {
			sig := setupSignal{def.ID, "SKIP", "skipped by flag - " + def.Consequence, "re-run `shikari setup` without --skip " + def.ID}
			signals = append(signals, sig)
			st.record(def.ID, sig.Status, sig.Detail)
			bridge.events <- setupBridgeEvent{kind: "signal", stepID: def.ID, signal: sig}
			continue
		}
		ans := strings.ToLower(bridge.ask("gate", fmt.Sprintf("Step %s: %s — Enter=do it, s=skip, q=save+quit", def.ID, def.Title)))
		if ans == "q" || ans == "quit" {
			quit = true
			bridge.log("setup: state saved - re-run `shikari setup` to continue")
			break
		}
		if ans == "s" || ans == "skip" {
			sig := setupSignal{def.ID, "SKIP", "skipped by operator - " + def.Consequence, "re-run `shikari setup` and do the " + def.ID + " step"}
			signals = append(signals, sig)
			st.record(def.ID, sig.Status, sig.Detail)
			_ = saveSetupState(home, st)
			bridge.events <- setupBridgeEvent{kind: "signal", stepID: def.ID, signal: sig}
			continue
		}
		sig := steps[def.ID]()
		signals = append(signals, sig)
		st.record(def.ID, sig.Status, sig.Detail)
		_ = saveSetupState(home, st)
		bridge.events <- setupBridgeEvent{kind: "signal", stepID: def.ID, signal: sig}
	}
	failures := 0
	for _, s := range signals {
		if s.Status == "FAIL" {
			failures++
		}
	}
	if !quit {
		reportStatus := "PASS"
		if failures > 0 {
			reportStatus = "WARN"
		}
		st.record("report", reportStatus, fmt.Sprintf("%d step(s) this run, %d failure(s)", len(signals), failures))
	}
	if err := saveSetupState(home, st); err != nil {
		return setupTUIRunResult{failures: failures, quit: quit, err: fmt.Errorf("setup: save state: %w", err)}
	}
	return setupTUIRunResult{failures: failures, quit: quit}
}

// --- Bubble Tea model ---

type setupBridgeMsg struct{ ev setupBridgeEvent }
type setupTickMsg struct{}

// setupExecCmd builds the released-terminal subprocess for
// tea.ExecProcess. NEXT24 live hang: with Stdin left nil,
// bubbletea substitutes the program input (boundaryInput, a
// non-file reader), so os/exec spawns a stdin copy goroutine
// and Cmd.Wait blocks in awaitGoroutines forever after the
// subprocess (ca install) already exited -- TUI setup froze
// 11+ minutes at the CA step (goroutine dump in lane log).
// Pinning the real terminal files makes exec pass the fds
// directly: no copy goroutine, Wait returns on exit, and the
// consent UI still owns the real terminal.
func setupExecCmd(self string, args []string, home string) *exec.Cmd {
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), "SHIKARI_HOME="+home)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd
}

type setupExecDoneMsg struct {
	err   error
	reply chan error
}

type setupTUIModel struct {
	state    *setupState
	home     string
	bridge   *setupBridge
	steps    []tui.SetupStepView
	current  int
	running  bool
	done     bool
	complete bool
	result   setupTUIRunResult
	log      []string
	scroll   int
	prompt   *setupBridgeEvent
	input    string
	overlay  string // "" | help | theme | palette
	palQ     string
	palSel   int
	themeIx  int
	note     string
	tick     int
	start    time.Time
	w, h     int
	inspect  int // clicked card index, -1 none
	// enterGuardUntil: after a single-key answer (y/n/s/q)
	// the Enter a user habitually presses after typing "y"
	// must not silently answer the NEXT prompt (NEXT21:
	// OAST managed y + Enter ate the install ask as No).
	enterGuardUntil time.Time
	lastKey         string
}

func newSetupTUIModel(home string, bridge *setupBridge, st *setupState) setupTUIModel {
	m := setupTUIModel{state: st, home: home, bridge: bridge, current: 0, running: true,
		start: time.Now(), w: 100, h: 32, inspect: -1}
	for _, d := range setupStepDefs {
		if d.ID == "report" {
			continue
		}
		status := "PENDING"
		if s, ok := st.Steps[d.ID]; ok && s.Status != "" && s.Status != "PENDING" {
			status = s.Status
		}
		m.steps = append(m.steps, tui.SetupStepView{ID: d.ID, Title: d.Title,
			Status: status, Consequence: d.Consequence})
	}
	return m
}

func (m setupTUIModel) Init() tea.Cmd {
	// NEXT24: never render at the 100x32 default on a smaller
	// terminal - ask for the real size up front (the 80x24
	// prompt/input/footer shed live).
	return tea.Batch(tea.RequestWindowSize, m.waitBridge(), setupTickCmd())
}

func setupTickCmd() tea.Cmd {
	return tea.Tick(90*time.Millisecond, func(time.Time) tea.Msg { return setupTickMsg{} })
}

func (m setupTUIModel) waitBridge() tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-m.bridge.events
		if !ok {
			return setupBridgeMsg{ev: setupBridgeEvent{kind: "closed"}}
		}
		return setupBridgeMsg{ev: ev}
	}
}

func (m *setupTUIModel) stepIndex(id string) int {
	for i, s := range m.steps {
		if s.ID == id {
			return i
		}
	}
	return -1
}

func (m setupTUIModel) paletteRows() []tui.PaletteRow {
	atGate := m.prompt != nil && m.prompt.kind == "gate"
	rows := []tui.PaletteRow{
		{ID: "step.do", Title: "do current step", Hint: "enter at gate", Enabled: atGate},
		{ID: "step.skip", Title: "skip current step (consequence on card)", Hint: "s at gate", Enabled: atGate},
		{ID: "setup.quit", Title: "save state and quit", Hint: "q at gate", Enabled: atGate || m.done},
		{ID: "copy.fix", Title: "copy current fix / command", Hint: "ctrl+y", Enabled: true},
		{ID: "view.help", Title: "help overlay", Hint: "?", Enabled: true},
		{ID: "view.theme", Title: "theme switcher (live preview)", Hint: "t", Enabled: true},
	}
	return tui.FilterPaletteRows(rows, m.palQ)
}

func (m setupTUIModel) copyTarget() string {
	if m.current >= 0 && m.current < len(m.steps) && m.steps[m.current].Fix != "" {
		return m.steps[m.current].Fix
	}
	for i := len(m.log) - 1; i >= 0; i-- {
		if j := strings.Index(m.log[i], "`shikari"); j >= 0 {
			rest := m.log[i][j+1:]
			if k := strings.Index(rest, "`"); k > 0 {
				return rest[:k]
			}
		}
	}
	return "shikari setup"
}

func (m setupTUIModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case setupTickMsg:
		m.tick++
		return m, setupTickCmd()
	case setupExecDoneMsg:
		msg.reply <- msg.err
		if msg.err != nil {
			m.note = "subprocess: " + msg.err.Error()
		} else {
			m.note = "subprocess finished — verifying signal live"
		}
		return m, m.waitBridge()
	case setupBridgeMsg:
		ev := msg.ev
		switch ev.kind {
		case "log":
			m.log = append(m.log, ev.text)
			if len(m.log) > 300 {
				m.log = m.log[len(m.log)-300:]
			}
			return m, m.waitBridge()
		case "step":
			if i := m.stepIndex(ev.stepID); i >= 0 {
				m.current = i
				m.steps[i].Status = "RUNNING"
			}
			m.running = true
			return m, m.waitBridge()
		case "signal":
			if i := m.stepIndex(ev.stepID); i >= 0 {
				m.steps[i].Status = ev.signal.Status
				m.steps[i].Detail = ev.signal.Detail
				m.steps[i].Fix = ev.signal.Fix
			}
			m.log = append(m.log, strings.TrimSpace(renderSetupSignal(ev.signal)))
			return m, m.waitBridge()
		case "exec":
			self, err := os.Executable()
			if err != nil {
				ev.execReply <- err
				return m, m.waitBridge()
			}
			cmd := setupExecCmd(self, ev.execArgs, m.home)
			reply := ev.execReply
			m.note = "terminal released for: shikari " + strings.Join(ev.execArgs, " ") + " (consent UI is yours)"
			return m, tea.ExecProcess(cmd, func(err error) tea.Msg {
				return setupExecDoneMsg{err: err, reply: reply}
			})
		case "done":
			m.done = true
			m.running = false
			m.prompt = nil
			m.current = -1
			if m.state != nil {
				m.complete = m.state.Complete
			}
			return m, nil
		default: // prompt kinds
			e := ev
			m.prompt = &e
			m.input = ""
			m.running = false
			return m, nil
		}
	case tea.MouseWheelMsg:
		before := m.scroll
		if msg.Button == tea.MouseWheelDown && m.scroll < len(m.log) {
			m.scroll++
		} else if msg.Button == tea.MouseWheelUp && m.scroll > 0 {
			m.scroll--
		}
		if m.scroll == before {
			m.note = "wheel: log already at the edge - up/down keys scroll, gate keys decide"
		}
		return m, nil
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			m.note = "click: left click a step card to inspect it - gate keys decide, click never skips/runs"
			return m, nil
		}
		if m.w >= 110 {
			headerRows := 4 // title, stepper, progress, home
			if idx := tui.SetupCardAtY(msg.Y, headerRows, len(m.steps)); idx >= 0 && msg.X < 44 {
				m.inspect = idx
				s := m.steps[idx]
				m.note = fmt.Sprintf("inspect %s [%s] %s — click never skips/runs; gate keys decide", s.ID, s.Status, s.Title)
				return m, nil
			}
		}
		// Click outside a step card used to be silent.
		m.note = "click: nothing actionable there - left click a step card (left column) to inspect it; gate keys decide, click never skips/runs"
		return m, nil
	case tea.PasteMsg:
		// Paste had no case at all: silent at every prompt.
		if m.prompt != nil && (m.prompt.kind == "text" || m.prompt.kind == "secret") {
			clean := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
				if r < 32 || r == 127 {
					return ' '
				}
				return r
			}, msg.Content)), " ")
			if clean == "" {
				m.note = "paste: nothing to insert - clipboard text was empty or whitespace/control only"
			} else {
				m.input += clean
				m.note = "pasted into the field (flattened to one line) - enter confirms, esc cancels"
			}
		} else {
			m.note = "paste ignored here - this gate is enter do / s skip / q save+quit; paste works in a text field"
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKey(msg.String())
	}
	return m, nil
}

func (m setupTUIModel) answer(text string) (tea.Model, tea.Cmd) {
	if m.prompt != nil && m.lastKey != "enter" {
		m.enterGuardUntil = time.Now().Add(700 * time.Millisecond)
	}
	if m.prompt != nil {
		m.prompt.reply <- text
		m.prompt = nil
		m.input = ""
		m.running = true
		// NEXT24: a valid answer clears the invalid-key
		// note - it used to ride along for steps, naming
		// a key from a question already answered.
		m.note = ""
	}
	return m, m.waitBridge()
}

func (m setupTUIModel) handleKey(key string) (tea.Model, tea.Cmd) {
	// Palette overlay first.
	if m.overlay == "palette" {
		switch key {
		case "esc":
			m.overlay = ""
		case "up":
			if m.palSel > 0 {
				m.palSel--
			} else {
				m.note = "setup palette: already at the first command - type to filter, enter runs, esc closes"
			}
		case "down":
			if m.palSel < len(m.paletteRows())-1 {
				m.palSel++
			} else {
				m.note = "setup palette: already at the last command - enter runs it, esc closes"
			}
		case "backspace":
			if len(m.palQ) > 0 {
				r := []rune(m.palQ)
				m.palQ = string(r[:len(r)-1])
			} else {
				m.note = "backspace: setup palette filter is already empty - type to filter, esc closes"
			}
			m.palSel = 0
		case "space":
			m.palQ += " "
			m.palSel = 0
		case "enter":
			rows := m.paletteRows()
			if m.palSel >= len(rows) || !rows[m.palSel].Enabled {
				// Enter on a disabled/no-match row used
				// to close the palette silently.
				m.note = "setup palette: that command is BLOCKED here - backspace clears the filter, esc closes"
				return m, nil
			}
			m.overlay = ""
			if m.palSel < len(rows) && rows[m.palSel].Enabled {
				switch rows[m.palSel].ID {
				case "step.do":
					return m.answer("")
				case "step.skip":
					return m.answer("s")
				case "setup.quit":
					if m.done {
						return m, tea.Quit
					}
					return m.answer("q")
				case "copy.fix":
					m.note = tui.CopyToast + " (fix/command)"
					return m, tui.CopyCmd(m.copyTarget())
				case "view.help":
					m.overlay = "help"
				case "view.theme":
					m.overlay = "theme"
				}
			}
		default:
			if len([]rune(key)) == 1 {
				m.palQ += key
				m.palSel = 0
			} else {
				m.note = "key " + key + ": setup palette is type to filter / up/down select / enter run / esc close"
			}
		}
		return m, nil
	}
	if m.overlay == "theme" {
		switch key {
		case "esc", "t":
			m.overlay = ""
		case "up", "k":
			if m.themeIx > 0 {
				m.themeIx--
			} else {
				m.note = "theme: already at the first theme - down/j moves, enter applies, esc closes"
			}
		case "down", "j":
			if m.themeIx < len(tui.ThemeNames)-1 {
				m.themeIx++
			} else {
				m.note = "theme: already at the last theme - up/k moves, enter applies, esc closes"
			}
		case "enter":
			m.note = "theme applied: " + tui.ApplyTheme(tui.ThemeNames[m.themeIx])
			m.overlay = ""
		default:
			m.note = "key " + key + ": theme is up/down select / enter apply / esc close"
		}
		return m, nil
	}
	if m.overlay == "help" {
		if key == "esc" || key == "?" || key == "q" {
			m.overlay = ""
		} else {
			m.note = "key " + key + ": help overlay - esc/?/q closes it"
		}
		return m, nil
	}
	if tui.IsPaletteKey(key) {
		m.overlay, m.palQ, m.palSel = "palette", "", 0
		return m, nil
	}
	if m.done {
		if key == "enter" || key == "q" || key == "esc" || key == "ctrl+c" {
			return m, tea.Quit
		}
		if key == "ctrl+y" {
			m.note = tui.CopyToast + " (fix/command)"
			return m, tui.CopyCmd(m.copyTarget())
		}
		if key == "?" {
			m.overlay = "help"
			return m, nil
		}
		m.note = "key " + key + ": setup summary - enter/q/esc exits, ? help, ctrl+y copy fix/cmd"
		return m, nil
	}
	m.lastKey = key
	// Prompt input.
	if m.prompt != nil {
		if key == "enter" && (m.prompt.kind == "gate" || m.prompt.kind == "yesno") && !m.enterGuardUntil.IsZero() && time.Now().Before(m.enterGuardUntil) {
			m.enterGuardUntil = time.Time{}
			m.note = "enter ignored - your previous key already answered; this is a new question (press y/n, or enter again for the default)"
			return m, nil
		}
		switch m.prompt.kind {
		case "gate":
			switch key {
			case "enter":
				return m.answer("")
			case "s":
				return m.answer("s")
			case "q", "ctrl+c":
				return m.answer("q")
			case "?":
				m.overlay = "help"
			case "t":
				m.overlay = "theme"
			case "ctrl+y":
				m.note = tui.CopyToast + " (fix/command)"
				return m, tui.CopyCmd(m.copyTarget())
			default:
				// NEXT18 live: tab/F1/z/esc at a step
				// gate were silent. Esc is NOT a skip
				// or quit here - name the real keys.
				m.note = "key " + key + ": step gate is enter do / s skip / q save+quit - esc does not skip or quit"
			}
			return m, nil
		case "yesno":
			switch key {
			case "y":
				return m.answer("y")
			case "n", "esc":
				return m.answer("n")
			case "enter":
				return m.answer("")
			default:
				m.note = "key " + key + ": answer y / n / enter (default) / esc = n"
			}
			return m, nil
		case "choice":
			switch key {
			case "enter", "y":
				return m.answer("")
			case "p":
				return m.answer("p")
			case "s", "n", "esc":
				return m.answer("s")
			default:
				m.note = "key " + key + ": answer enter/y / p / s/n/esc"
			}
			return m, nil
		default: // text | secret
			switch key {
			case "enter":
				return m.answer(m.input)
			case "esc":
				return m.answer("")
			case "backspace":
				r := []rune(m.input)
				if len(r) > 0 {
					m.input = string(r[:len(r)-1])
				} else {
					m.note = "backspace: input is already empty - type, enter confirms, esc cancels"
				}
			case "ctrl+c":
				return m.answer("")
			case "ctrl+u":
				if m.input == "" {
					m.note = "ctrl+u: input is already empty - type, enter confirms, esc cancels"
				} else {
					m.input = ""
				}
			default:
				if len([]rune(key)) == 1 {
					m.input += key
				} else if key == "space" {
					m.input += " "
				} else {
					m.note = "key " + key + ": typing here - backspace delete, ctrl+u clear, enter confirms, esc cancels"
				}
			}
			return m, nil
		}
	}
	// Running a live check: inspect-only keys, honest note on q.
	switch key {
	case "?":
		m.overlay = "help"
	case "t":
		m.overlay = "theme"
	case "ctrl+y":
		m.note = tui.CopyToast + " (fix/command)"
		return m, tui.CopyCmd(m.copyTarget())
	case "up", "k":
		if m.scroll > 0 {
			m.scroll--
		} else {
			m.note = "already at the newest log line - down/j scrolls back"
		}
	case "down", "j":
		if m.scroll < len(m.log) {
			m.scroll++
		} else {
			m.note = "already at the oldest log line - up/k scrolls forward"
		}
	case "q", "ctrl+c":
		m.note = "live check running — it is not killed mid-flight; q works at the next step gate"
	default:
		m.note = "key " + key + ": live check running - up/down scroll log, ? help, t theme, q works at the next step gate"
	}
	return m, nil
}

func (m setupTUIModel) View() tea.View {
	log := m.log
	if m.scroll > 0 && m.scroll < len(log) {
		log = log[:len(log)-m.scroll]
	}
	st := tui.SetupFrameState{
		Home: m.home, Steps: m.steps, Current: m.current,
		Running: m.running && !m.done, Tick: m.tick,
		Elapsed: time.Since(m.start), Log: log, Note: m.note,
		Complete: m.complete,
	}
	if m.done {
		st.Prompt = "summary above — Enter/q exits (state saved; re-runnable any time)"
		st.Input = ""
	} else if m.prompt != nil {
		st.Prompt = m.prompt.text
		if m.prompt.kind == "yesno" {
			st.Prompt += "  (press y or n - no Enter needed; Enter = default)"
		}
		st.Input = m.input
		st.Secret = m.prompt.kind == "secret"
	}
	switch m.overlay {
	case "help":
		st.Overlay, st.OverlayBody = "help", tui.RenderHelpOverlay("setup", m.w, 14)
	case "theme":
		st.Overlay, st.OverlayBody = "theme", tui.RenderThemeSwitcher(os.Getenv("SHIKARI_THEME"), m.themeIx, m.w, 8)
	case "palette":
		st.Overlay, st.OverlayBody = "palette", tui.RenderPalette(m.paletteRows(), m.palQ, m.palSel, m.w, 12)
	}
	v := tea.NewView(tui.RenderSetupFrame(st, m.w, m.h))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true
	return v
}

// runSetupWizardTUI is the interactive TTY path.
func runSetupWizardTUI(home string, opts setupOpts) error {
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return fmt.Errorf("setup: create config: %w", err)
	}
	st, err := loadSetupState(home)
	if err != nil {
		st = newSetupState()
	}
	opts.probe = true
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	resultCh := make(chan setupTUIRunResult, 1)
	go func() {
		res := runSetupStepsBridged(home, opts, sio, st, bridge)
		bridge.events <- setupBridgeEvent{kind: "done"}
		resultCh <- res
	}()
	model := newSetupTUIModel(home, bridge, st)
	final, err := tea.NewProgram(tui.WrapObserver(model), tui.ProgramOptions()...).Run()
	if err != nil {
		return fmt.Errorf("setup tui: %w (plain fallback: `shikari setup --plain`)", err)
	}
	res := <-resultCh
	if fm, ok := tui.UnwrapObserver(final).(setupTUIModel); ok {
		_ = fm
	}
	// Plain summary after alt-screen closes: scrollback keeps
	// the verdicts + fix lines (same text as plain report).
	fmt.Printf("\nSHIKARI setup report (state: %s)\n", setupStatePath(home))
	for _, d := range setupStepDefs {
		s := st.Steps[d.ID]
		fmt.Printf("  %-8s %-7s %s\n", d.ID, s.Status, s.Detail)
	}
	if st.Complete {
		fmt.Println("setup: COMPLETE (skips are operator choices with consequences stated above)")
	} else {
		fmt.Println("setup: INCOMPLETE - fix the FAIL/PENDING step(s) above, then re-run `shikari setup`")
	}
	fmt.Println("next: `shikari doctor --probe` (same live signals) | `shikari` (TUI - pick a target to start a session)")
	if res.err != nil {
		return res.err
	}
	if res.failures > 0 {
		return fmt.Errorf("setup: %d step(s) FAILED - see fix lines above", res.failures)
	}
	return nil
}
