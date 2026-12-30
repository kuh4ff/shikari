package tui

// Final integration: the bare-`shikari` app shell. It hosts the
// lane-2 screens on the lane-1 RenderShell contract with the
// shared ScrollPane scrollbar overlay, and dispatches tool-owned
// actions (new hunt, resume, keys, setup, book) back to the root
// host, which runs the existing session/live/dashboard flows.
// Nothing here fakes a hunt, a PASS, or a session: missing state
// renders BLOCKED/DEGRADED via the lane-2 builders.

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"shikari/core/ai"
	"shikari/core/keys"
	"shikari/core/sessions"

	tea "charm.land/bubbletea/v2"
)

// FrameStatus is the honest kept-60 coverage label.
type FrameStatus string

const (
	FrameBuilt   FrameStatus = "built"
	FramePartial FrameStatus = "partial"
	FrameMissing FrameStatus = "missing"
)

// FinalFrame is one kept-60 screen and where it really lives.
type FinalFrame struct {
	Num    int
	Old    int
	Title  string
	Status FrameStatus
	Host   string // native screen / lane2 screen / CLI / none
}

// Final60Screens is the audit merge map (frame78-audit.md) with
// per-frame honest status. Distinct count is 60; statuses are
// never summed into a completeness claim.
func Final60Screens() []FinalFrame {
	b, p := FrameBuilt, FramePartial // lane-A: 35 partials dedicated; lane-B: 26 tabs+isolation+parallel tab driver partial (engine emitter still process-global, engine hunts sequential); live-hunt re-skin 17 Dec: 29/30/31/39 built on the default-on shell-style live screen, 32 built (V0-V3 cycle + frame-17 filter chips all/hunter/tool/errors/429, [f]/click)
	return []FinalFrame{
		{1, 36, "Bare shikari first frame", b, "app shell start"},
		{2, 38, "Main menu", b, "lane2 start"},
		{3, 2, "Setup dashboard", b, "laneA setup dashboard + setup-state gates"},
		{4, 3, "Setup wizard", b, "native wizard via host dispatch"},
		{5, 41, "Setup detail Chrome", b, "laneA Chrome detail + setup-state"},
		{6, 42, "Setup detail CA/MITM", b, "laneA CA detail + setup-state (confirm install/yes/y any case or --confirm)"},
		{7, 43, "Setup detail OAST", b, "laneA OAST detail + setup-state"},
		{8, 44, "Setup detail WSL", b, "laneA WSL detail + setup-state"},
		{9, 45, "Setup detail tools", b, "laneA tools detail + setup-state/graph"},
		{10, 39, fmt.Sprintf("API keys %d", len(keys.Registry)), b, "lane2 keys + native keys screen"},
		{11, 40, "Luna AI setup", b, "lane2 luna (OFF degraded, advisory)"},
		{12, 57, "Doctor", b, "laneA doctor summary + doctor CLI guidance"},
		{13, 13, "Settings/themes", b, "laneA settings + theme/palette registry"},
		{14, 56, "Update check", b, "laneA update + executable/backup presence"},
		{15, 58, "Backup/restore", b, "laneA backup + backup/config listing"},
		{16, 62, "Offline bundle", b, "laneA offline + bundle/report listing"},
		{17, 4, "Target + scope", b, "native target/scope screens"},
		{18, 59, "Import scope", b, "laneA import scope + scope.yaml feed"},
		{19, 60, "Program presets", b, "laneA presets registry"},
		{20, 26, "Scope guard", b, "laneA scope guard + scope.yaml feed"},
		{21, 46, "Session list", b, "native session screen via host"},
		{22, 47, "Session create + capture a/b/c", b, "laneA capture a/b/c + stored roles"},
		{23, 48, "Session health check", b, "laneA session health + live state"},
		{24, 49, "Session swap matrix", b, "laneA swap matrix + pair readiness"},
		{25, 50, "Session delete confirm", b, "native session delete confirm"},
		{26, 34, "Multi-target tabs", p, "lane2 targets tabs + core TargetCtx isolation + parallel tab driver; engine hunts sequential until event emitter is per-target"},
		{27, 6, "Hunt config/approve", b, "laneA hunt config + target/sessions/keys/Luna"},
		{28, 77, "Approve + budget modal", b, "native gate dialog (typed)"},
		{29, 7, "Recon live", b, "live hunt shell re-skin (default-on, phase-aware main)"},
		{30, 8, "Crawl live", b, "live hunt shell re-skin (default-on, phase-aware main)"},
		{31, 9, "Hunt live", b, "live hunt shell re-skin (default-on, NAV/main/INSPECTOR)"},
		{32, 17, "Verbose stream V0-V3", b, "live V0-V3 cycle + filter chips all/hunter/tool/errors/429 ([f] key + chip click)"},
		{33, 54, "Log pane", b, "laneA log pane + events.jsonl tail"},
		{34, 20, "Chain graph", b, "laneA chain graph + chain lines"},
		{35, 64, "Hunt flow diagram", b, "shell pipeline + lane2 flows"},
		{36, 21, "Coverage map", b, "laneA coverage map + coverage lines"},
		{37, 22, "Budget/rate", b, "laneA budget/rate + events counts"},
		{38, 69, "Live graphs/sparklines", b, "laneA live graphs + events minute buckets"},
		{39, 71, "Hunter progress bars", b, "live hunt shell re-skin (hunter rail + progress)"},
		{40, 30, "Tool funnel drill", b, "laneA tool funnel + funnel lines"},
		{41, 31, "Hunter detail", b, "laneA hunter detail + events hunter counts"},
		{42, 23, "OAST inbox", b, "laneA OAST inbox + oast artifacts"},
		{43, 24, "AI plan", b, "laneA AI plan + Luna state (BLOCKED when OFF)"},
		{44, 25, "Replay/resend", b, "laneA replay + candidates (send approve-gated)"},
		{45, 51, "Windows/split layouts", b, "lane2 windows"},
		{46, 10, "Validate", b, "validate CLI + dashboard"},
		{47, 19, "Diff test-a vs test-b", b, "diff CLI"},
		{48, 18, "Request inspector", b, "laneA request inspector + candidate exchange"},
		{49, 11, "Finding detail markdown", b, "dashboard + markdown renderer"},
		{50, 27, "Triage workflow", b, "laneA triage + run counts"},
		{51, 29, "Timeline scrubber", b, "laneA timeline + events key events"},
		{52, 12, "Report/session book", b, "lane2 book + session_book backend"},
		{53, 28, "Export/share", b, "laneA export/share + report bundle listing"},
		{54, 16, "Exit summary", b, "native summary"},
		{55, 75, "Command palette", b, "lane2 palette + native palette dialog"},
		{56, 76, "Search results", b, "laneA search + palette/screen registry"},
		{57, 63, "Command reference", b, "lane2 commands tab"},
		{58, 78, "Keyboard map", b, "laneA keyboard map + keymap registry"},
		{59, 33, "Notifications", b, "laneA notifications + derived state"},
		{60, 74, "States empty/loading/error", b, "lane2 honest labels + empty state"},
	}
}

// Final60Counts returns distinct built/partial/missing counts.
func Final60Counts() (built, partial, missing int) {
	for _, f := range Final60Screens() {
		switch f.Status {
		case FrameBuilt:
			built++
		case FramePartial:
			partial++
		case FrameMissing:
			missing++
		}
	}
	return
}

// AppHostActions are dispatched to the root host and quit the
// shell; the host runs the real flow then may re-enter.
var AppHostActions = map[string]bool{
	"new": true, "resume": true, "setup": true, "keys.add": true,
	"keys.import": true, "keys.rotate": true, "keys.test": true,
	"setup.fix": true, "sessions.capture": true, "book.open": true,
	"book.folder": true, "luna.edit": true, "luna.test": true,
	// Lane-A host guidance/refresh actions (cmd host prints the
	// exact next step or re-enters to reload feeds; never fakes).
	"lanea.refresh": true, "doctor": true, "update.check": true,
	"backup": true, "offline": true, "scope.import": true,
	"scope.guard": true, "presets": true, "sessions.test": true,
	"swap.matrix": true, "log.open": true, "budget": true,
	"graphs.live": true, "hunter.detail": true, "oast.inbox": true,
	"replay": true, "exchange.inspect": true, "triage": true,
	"timeline": true, "export": true,
}

// AppModel hosts Lane2Model with scrollbar overlay + host dispatch.
type AppModel struct {
	Lane       Lane2Model
	Action     string // host action chosen, "" while browsing
	mainOffset int
	inspOffset int
	panes      [2]*ScrollPane
}

func NewAppModel(data Lane2Data) AppModel {
	return AppModel{Lane: NewLane2Model(data)}
}

func (m AppModel) Init() tea.Cmd { return m.Lane.Init() }

// windowedState slices rows by the main scroll offset so the
// scrollbar thumb and the visible content agree.
func (m AppModel) windowedState() ShellState {
	st := m.Lane.State()
	st.MainOffset, st.InspOffset = m.mainOffset, m.inspOffset
	if m.Lane.Note != "" {
		st.Pills = append(st.Pills, "note")
		st.InspectorMD = "# Note\n\n" + lane2Redact(m.Lane.Note) + "\n\n" + st.InspectorMD
	}
	return st
}

func (m AppModel) View() tea.View {
	ensureHits(&m.Lane.hits)
	w, h := m.Lane.width, m.Lane.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	st := m.windowedState()
	frame := RenderShell(st, w, h, m.Lane.hits)
	frame = OverlayScrollbars(frame, m.Lane.State(), w, h, m.mainOffset, m.inspOffset, m.Lane.hits)
	v := tea.NewView(frame)
	v.AltScreen = true
	if !m.Lane.mouseOff {
		v.MouseMode = tea.MouseModeCellMotion
	}
	v.ReportFocus = true
	return v
}

func (m *AppModel) refreshPanes() {
	w, h := m.Lane.width, m.Lane.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	main, insp := ShellPanes(m.Lane.State(), w, h, m.mainOffset, m.inspOffset)
	if m.panes[0] != nil {
		main.dragging, main.dragGrab = m.panes[0].dragging, m.panes[0].dragGrab
	}
	if m.panes[1] != nil && insp != nil {
		insp.dragging, insp.dragGrab = m.panes[1].dragging, m.panes[1].dragGrab
	}
	m.panes = [2]*ScrollPane{main, insp}
}

// scrollNote is the honest feedback for a scroll input: where
// the window landed, or why it could not move (content fits /
// already at the edge). A clamped scroll used to be a silent
// visual no-op (NEXT17 human lane, live-proven on main/help).
func scrollNote(key string, p *ScrollPane, before int) string {
	total := len(p.Lines)
	lo := p.Offset + 1
	hi := p.Offset + p.visible()
	if hi > total {
		hi = total
	}
	if total == 0 {
		return key + ": nothing to scroll here - no rows on this screen"
	}
	if p.Offset == before && key != "home" && key != "end" {
		switch {
		case !p.Scrollable():
			return fmt.Sprintf("%s: no scroll - all %d line(s) fit on this screen", key, total)
		case before <= 0:
			return fmt.Sprintf("%s: already at the top - lines %d-%d of %d, pgdn/end for more", key, lo, hi, total)
		default:
			return fmt.Sprintf("%s: already at the bottom - lines %d-%d of %d, pgup/home to go back", key, lo, hi, total)
		}
	}
	if key == "home" || key == "end" {
		return fmt.Sprintf("lines %d-%d of %d", lo, hi, total)
	}
	return fmt.Sprintf("scroll %s: lines %d-%d of %d", key, lo, hi, total)
}

func (m AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	typingSurface := false
	switch msg := msg.(type) {
	case shellTickMsg:
		nm, cmd := m.Lane.Update(msg)
		if lm, ok := nm.(Lane2Model); ok {
			m.Lane = lm
		}
		return m, cmd
	case tea.WindowSizeMsg:
		// Dynamic window: keep scroll offsets across resize
		// (render + scrollbar clamp them); resetting to 0
		// yanked the reader to the top on every resize.
		m.Lane.width, m.Lane.height = msg.Width, msg.Height
		return m, nil
	case tea.MouseWheelMsg, tea.MouseMotionMsg, tea.MouseReleaseMsg:
		m.refreshPanes()
		for i, p := range m.panes {
			if p == nil {
				continue
			}
			before := p.Offset
			if handled, _ := p.HandleMouse(msg); handled {
				if i == 0 {
					m.mainOffset = p.Offset
				} else {
					m.inspOffset = p.Offset
				}
				if _, isWheel := msg.(tea.MouseWheelMsg); isWheel && p.Offset == before {
					m.Lane.Note = scrollNote("wheel", p, before)
				}
				return m, nil
			}
		}
		// fall through to lane hover handling for motion
		if _, isWheel := msg.(tea.MouseWheelMsg); isWheel {
			// Wheel over nav/header/footer used to be a
			// silent no-op (NEXT18 live): name where the
			// wheel does scroll.
			m.Lane.Note = "wheel: nothing to scroll there - wheel over the main pane or inspector, pgup/pgdn scrolls main, shift+pgup/pgdn inspector"
			return m, nil
		}
		if _, isMotion := msg.(tea.MouseMotionMsg); !isMotion {
			return m, nil
		}
	case tea.MouseClickMsg:
		m.refreshPanes()
		for i, p := range m.panes {
			if p == nil {
				continue
			}
			// Only scrollbar column clicks go to the pane; row
			// clicks stay with the lane hit registry.
			if msg.X == p.barX() && p.Rect.Contains(msg.X, msg.Y) {
				before := p.Offset
				if handled, _ := p.HandleMouse(msg); handled {
					if i == 0 {
						m.mainOffset = p.Offset
					} else {
						m.inspOffset = p.Offset
					}
					if p.Offset == before {
						// Track click at the edge (or
						// content-fit) used to be
						// silent when scrollable
						// (NEXT18 live).
						m.Lane.Note = scrollNote("scrollbar", p, before)
					}
					return m, nil
				}
			}
		}
	case tea.KeyPressMsg:
		// Typing modes own every key: in ":" command mode or
		// the palette filter, n/s/K/enter are text/run, not
		// shell shortcuts (typing ":keys" quit into keys.add
		// before this guard existed in spirit).
		typing := m.Lane.CmdMode || m.Lane.Screen == "palette" ||
			(m.Lane.Screen == "lanea" && m.Lane.LaneAFrame == 56)
		typingSurface = typing
		switch msg.String() {
		case "shift+pgdn", "shift+pgdown", "ctrl+pgdn", "ctrl+pgdown",
			"shift+pgup", "shift+pageup", "ctrl+pgup", "ctrl+pageup",
			"shift+home", "shift+end":
			// Inspector keyboard scroll (NEXT18): the
			// inspector pane was wheel/track-only, so a
			// keyboard-only user could never read past
			// its first window. Shift/ctrl+page keys
			// scroll it; typing surfaces keep the key
			// (their default note names it).
			if !typing {
				m.refreshPanes()
				if len(m.panes) > 1 && m.panes[1] != nil {
					p := m.panes[1]
					before := p.Offset
					plain := map[string]string{
						"shift+pgdn": "pgdn", "shift+pgdown": "pgdn",
						"ctrl+pgdn": "pgdn", "ctrl+pgdown": "pgdn",
						"shift+pgup": "pgup", "shift+pageup": "pgup",
						"ctrl+pgup": "pgup", "ctrl+pageup": "pgup",
						"shift+home": "home", "shift+end": "end",
					}[msg.String()]
					if p.HandleKey(plain) {
						m.inspOffset = p.Offset
						m.Lane.Note = "inspector " + scrollNote(msg.String(), p, before)
						return m, nil
					}
				}
				m.Lane.Note = "inspector: not shown at this size - widen the terminal, pgup/pgdn scrolls the main pane"
				return m, nil
			}
		case "pgdn", "pgdown", "pagedown", "pgup", "pageup", "ctrl+d", "ctrl+u", "home", "end":
			// Typing surfaces own every scroll key, not just
			// ctrl+u clear (NEXT16B): pgdn/home/end/ctrl+d
			// used to scroll (or silently clamp) the pane
			// behind the palette/cmd/search filter with no
			// note, contradicting those footers (NEXT17
			// live). Lane2 now page-moves the palette/search
			// selection and names the key in cmd mode.
			if !typing {
				m.refreshPanes()
				if m.panes[0] != nil {
					p := m.panes[0]
					before := p.Offset
					if p.HandleKey(msg.String()) {
						m.mainOffset = p.Offset
						// home/end also move the selection
						// (g/G parity): scroll-only end left
						// the selected row offscreen while
						// enter still opened it (NEXT17 live
						// on all-screens).
						switch msg.String() {
						case "home":
							m.Lane.Sel = 0
							m.Lane.Note = "home: top row - " + scrollNote("home", p, before)
						case "end":
							if n := len(m.Lane.State().Rows); n > 0 {
								m.Lane.Sel = n - 1
							}
							m.Lane.Note = "end: bottom row - " + scrollNote("end", p, before)
						default:
							m.Lane.Note = scrollNote(msg.String(), p, before)
						}
						return m, nil
					}
				}
			}
		case "n":
			if !typing && m.Lane.Screen == "start" {
				m.Action = "new"
				return m, tea.Quit
			}
		case "s":
			if !typing && m.Lane.Screen == "start" {
				m.Action = "setup"
				return m, tea.Quit
			}
		case "K":
			// K is advertised only on start/keys; elsewhere
			// (palette, graphs, book...) it must not quit
			// the shell into keys.add unannounced.
			if typing || (m.Lane.Screen != "start" && m.Lane.Screen != "keys") {
				break
			}
			m.Action = "keys.add"
			return m, tea.Quit
		}
		// No enter shortcut here: enter opens the SELECTED
		// main-menu row in Lane2Model (new hunt -> host
		// target form via LastAction below). The old fixed
		// enter=resume made Enter dead on the new-hunt row
		// whenever resume was blocked (25 Dec FAIL 3).
	}
	prevScreen := m.Lane.Screen
	nm, cmd := m.Lane.Update(msg)
	if lm, ok := nm.(Lane2Model); ok {
		m.Lane = lm
	}
	if m.Lane.Screen != prevScreen {
		m.mainOffset, m.inspOffset = 0, 0
	}
	// Keep keyboard selection inside the scrollbar window
	// (display lines, wrapped rows included) — only when the
	// key actually moved the selection. Typing-surface page
	// keys move the palette/search selection (NEXT17), so
	// they follow too; pane scroll keys never reach here.
	selKey := false
	if kp, ok := msg.(tea.KeyPressMsg); ok {
		switch kp.String() {
		case "up", "down", "j", "k":
			selKey = true
		case "pgdn", "pgdown", "pagedown", "pgup", "pageup", "home", "end", "ctrl+d":
			selKey = typingSurface
		}
	}
	if selKey {
		w, h := m.Lane.width, m.Lane.height
		if w <= 0 {
			w = defaultWidth
		}
		if h <= 0 {
			h = defaultHeight
		}
		if pane, _ := ShellPanes(m.Lane.State(), w, h, m.mainOffset, m.inspOffset); pane != nil && pane.Selected >= 0 {
			if pane.Selected < m.mainOffset {
				m.mainOffset = pane.Selected
			} else if pane.Selected >= m.mainOffset+pane.Rect.H {
				m.mainOffset = pane.Selected - pane.Rect.H + 1
			}
		}
	}
	if m.Lane.LastAction != "" && AppHostActions[m.Lane.LastAction] {
		m.Action = m.Lane.LastAction
		m.Lane.LastAction = ""
		return m, tea.Quit
	}
	if m.Lane.Quit {
		m.Action = "quit"
		return m, tea.Quit
	}
	return m, cmd
}

// RunAppShell runs the shell on a TTY; on a non-TTY it prints
// the honest plain summary and returns "summary" (never hangs).
func RunAppShell(data Lane2Data) (string, error) {
	if !IsTTY() {
		b, p, miss := Final60Counts()
		fmt.Printf("SHIKARI app shell (non-TTY summary)\n")
		fmt.Printf("hunt sessions stored: %d\n", data.Start.Sessions)
		fmt.Printf("auth roles captured: %d\n", data.Start.AuthSessions)
		if data.Start.KeysSummary != "" {
			fmt.Printf("keys: %s\n", data.Start.KeysSummary)
		} else {
			fmt.Printf("keys: DEGRADED not checked\n")
		}
		fmt.Printf("kept-60 screens: %d built / %d partial / %d missing (distinct)\n", b, p, miss)
		fmt.Printf("run bare `shikari` in a terminal for the interactive shell; `shikari tui` session screen, `shikari doctor` health\n")
		return "summary", nil
	}
	prog := tea.NewProgram(WrapObserver(NewAppModel(data)), ProgramOptions()...)
	final, err := prog.Run()
	if err != nil {
		return "", err
	}
	if fm, ok := UnwrapObserver(final).(AppModel); ok && fm.Action != "" {
		return fm.Action, nil
	}
	return "quit", nil
}

// BuildLane2Data reads real display state for the shell: stored
// hunt sessions, key rows (display state only, never values),
// login-session rows, palette registry, Luna env presence
// (bool only) and latest session-book presence. Anything not
// probed stays empty so builders render DEGRADED, never PASS.
func BuildLane2Data(base string) Lane2Data {
	abs, err := filepath.Abs(base)
	if err != nil {
		abs = base
	}
	// A hunt chdirs into <base>/sessions/<id> and never chdirs
	// back, so a caller rebuilding with a relative base ("."
	// from bare `shikari`) lands inside the session dir and
	// the main menu read <session>/sessions: "0 hunt sessions
	// stored" with the session on disk (26 Dec human test
	// issue 4). Same convention as the host's tuiBaseDir: a
	// dir directly under sessions/ is a session, its
	// grandparent is the base.
	if filepath.Base(filepath.Dir(abs)) == SessionsDirName {
		abs = filepath.Dir(filepath.Dir(abs))
	}
	entries := ListSessions(abs)
	target := scopeTargetFor(abs)
	if target == "" && len(entries) > 0 {
		target = entries[0].Target
	}
	keys.SetStoreBase(abs)
	st := keys.NewStore(keys.DefaultPath(abs))
	_ = st.Load()
	keyRows := BuildKeyRows(st, nil, time.Now())
	var sessRows []sessionRow
	sameAccount := false
	if stored, err := sessions.NewStore(sessions.DefaultPath(abs)).Load(); err == nil {
		sessRows = buildSessionRows(stored, nil)
		// Distinct-principal hard fail re-check (NEXT187):
		// SameAccount was never set in the shell snapshot,
		// so frames 22-24/27 could show a same-account
		// stored pair as ready. Compare the stored
		// test-a/test-b auth material here (hashes only,
		// values never leave sessions.SameAccount).
		var pairA, pairB *sessions.Session
		for i := range stored {
			switch stored[i].Role {
			case "test-a":
				if pairA == nil {
					pairA = &stored[i]
				}
			case "test-b":
				if pairB == nil {
					pairB = &stored[i]
				}
			}
		}
		if pairA != nil && pairB != nil {
			sameAccount = sessions.SameAccount(*pairA, *pairB)
		}
	}
	// Hunt-flow lane: graphs/flows/funnel/coverage/chain tabs
	// read the latest session run dir's real backend artifacts
	// (events/funnel/coverage/graph/inventory). No session =
	// zero input = BLOCKED rows, never invented counts.
	graph := GraphFlowInput{}
	if len(entries) > 0 {
		graph = BuildGraphFlowInput(entries[0].Dir, len(sessRows))
	}
	gates, setupPresent, setupComplete, setupUpdated := LoadSetupGates(abs)
	laneA := BuildLaneAData(abs, entries, gates, setupPresent, setupComplete, setupUpdated)
	// Multi-target tabs (frame 34): one tab per stored hunt
	// session, counts from that session dir only, never merged.
	targets := TargetRowsFromSessions(entries)
	book := BookInput{CaptureOn: true}
	bookCands := []string{}
	if len(entries) > 0 {
		bookCands = append(bookCands,
			filepath.Join(entries[0].Dir, "report", "index.html"),
			filepath.Join(entries[0].Dir, "index.html"))
	}
	if dl := LatestReportBundleDir(); dl != "" {
		bookCands = append(bookCands, filepath.Join(dl, "index.html"))
	}
	for _, cand := range bookCands {
		if _, err := os.Stat(cand); err == nil {
			book.Present, book.Path, book.BookVer = true, cand, 1
			// Real chapter count: .html files beside the
			// index (never invented URLs/exchanges).
			if files, err := filepath.Glob(filepath.Join(filepath.Dir(cand), "*.html")); err == nil {
				book.Chapters = len(files)
			}
			break
		}
	}
	setupPass := 0
	for _, g := range gates {
		if lbl, _ := gateLabel(g); lbl == LabelOK {
			setupPass++
		}
	}
	setupSummary := ""
	if setupPresent {
		setupSummary = fmt.Sprintf("setup %d/%d gates PASS (recorded %s, complete=%v)",
			setupPass, len(CanonicalSetupGates), setupUpdated, setupComplete)
	}
	keysOK := 0
	for _, r := range keyRows {
		if r.Status == keys.StatusOK {
			keysOK++
		}
	}
	return Lane2Data{
		Base: abs,
		Start: StartInput{
			Target: target, Sessions: len(entries),
			SetupSummary: setupSummary,
			KeysSummary:  KeysSummary(keyRows),
			SetupPass:    setupPass, SetupTotal: len(CanonicalSetupGates),
			KeysOK: keysOK, KeysTotal: len(keyRows),
			AuthSessions: len(sessRows),
		},
		Gates: gates,
		LaneA: laneA,
		Keys:  keyRows,
		Luna: LunaInput{
			Provider: os.Getenv(ai.EnvProvider), Model: os.Getenv(ai.EnvModel),
			BaseURLSet: os.Getenv(ai.EnvBaseURL) != "",
			KeySet:     os.Getenv(ai.EnvAPIKey) != "",
		},
		Sessions:    sessRows,
		SameAccount: sameAccount,
		Target:      target,
		Palette:     annotateShellPalette(PaletteEntries(DefaultKeymap()), abs, len(entries)),
		Graph:       graph,
		Book:        book,
		Targets:     targets,
	}
}
