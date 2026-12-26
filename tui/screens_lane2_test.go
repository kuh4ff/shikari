package tui

// Lane-2 frame tests: every screen renders an exact frame at
// 80x24 / 120x36 / 150x44 through the lane-1 shell, every
// registered hit region lies inside the frame and resolves at
// its centre, and the honest label each fixture earns is the
// label on screen (BLOCKED/DEGRADED never upgraded).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core/keys"
)

func lane2KeyRows() []KeyRow {
	rows := make([]KeyRow, 0, len(keys.Registry))
	statuses := []keys.Status{
		keys.StatusOK, keys.StatusOK, keys.StatusOK,
		keys.StatusUnknown,
	}
	for i := 0; i < len(keys.Registry); i++ {
		st := keys.StatusMissing
		if i < len(statuses) {
			st = statuses[i]
		}
		rows = append(rows, KeyRow{
			IdentityID: fmt.Sprintf("id%02d", i),
			Name:       fmt.Sprintf("identity-%02d", i),
			Unlocks:    "hunter feed",
			SignupURL:  "https://example.test/signup",
			Status:     st, Source: "store",
		})
	}
	return rows
}

func lane2Fixtures() map[string]ShellState {
	off, on := false, true
	return map[string]ShellState{
		"start-empty": StartMenuState(StartInput{}),
		"start-ready": StartMenuState(StartInput{
			Target: "example.test", Sessions: 2,
			SetupSummary: "setup 5/5 OK", KeysSummary: "keys 3/14 ok",
			AILine: "AI: ON - advisory",
		}),
		"keys14":      Keys15State(lane2KeyRows(), 0),
		"keys-drift":  Keys15State(lane2KeyRows()[:13], 0),
		"luna-nokey":  LunaSetupState(LunaInput{}),
		"luna-off":    LunaSetupState(LunaInput{Provider: "agentrouter", Model: "gpt-6-luna", KeySet: true, ProbeOn: &off, Reason: "relay DNS dead"}),
		"luna-on":     LunaSetupState(LunaInput{Provider: "agentrouter", Model: "gpt-6-luna", KeySet: true, ProbeOn: &on}),
		"luna-unprob": LunaSetupState(LunaInput{Provider: "xingchi", KeySet: true}),
		"setup-mixed": SetupGatesState([]SetupGate{
			{ID: "chrome", Status: "PASS", Detail: "Chrome found, CDP probe ok"},
			{ID: "ca", Status: "PASS"}, // no detail: must degrade
			{ID: "oast", Status: "FAIL", Detail: "callback test timed out"},
			{ID: "wsl", Status: "WARN", Detail: "distro present, linux tools not installed"},
			// tools gate absent: must render PENDING/DEGRADED
		}, 0),
		"sessions-none": SessionsABCState(nil, "example.test", false),
		"sessions-pair": SessionsABCState([]sessionRow{
			{Role: "test-a", Cookies: 2, Names: "session", Live: "live"},
			{Role: "test-b", Cookies: 2, Names: "session", Live: "—"},
		}, "example.test", false),
		"sessions-same": SessionsABCState([]sessionRow{
			{Role: "test-a", Cookies: 1, Names: "session", Live: "live"},
			{Role: "test-b", Cookies: 1, Names: "session", Live: "expired"},
		}, "example.test", true),
		"windows-80":   WindowsPanesState(80, 24, "", 0),
		"windows-150":  WindowsPanesState(150, 44, "keys", 1),
		"palette":      PaletteScreenState(PaletteEntries(nil), "", 0),
		"palette-none": PaletteScreenState(PaletteEntries(nil), "zzzznope", 0),
		"palette-dis": PaletteScreenState([]PaletteEntry{
			{Name: "validate", Title: "validate", Desc: "re-prove", Enabled: false, DisabledReason: "hunt running"},
		}, "", 0),
		"graphs-empty": GraphsFlowsState(GraphFlowInput{}, 0),
		"graphs-full": GraphsFlowsState(GraphFlowInput{
			Nodes: 42, Edges: 57, ToolsRun: 18, ToolsMissing: 3,
			ChainLines: []string{"entry -[assets]-> hop(H13) -> impact"},
			LaneLines:  RenderLaneStrip(map[string]int{}),
		}, 0),
		"flows":      GraphsFlowsState(GraphFlowInput{PhaseStatus: []string{"done", "running"}}, 1),
		"commands":   GraphsFlowsState(GraphFlowInput{}, 5),
		"accounting": GraphsFlowsState(GraphFlowInput{AccountingLines: []string{"[DEGRADED] registry accounting: 374 rows distinct"}}, 4),
		"book-none":  SessionBookState(BookInput{BookVer: 1}),
		"book-full": SessionBookState(BookInput{
			Present: true, Path: "bundle/index.html", Chapters: 12,
			URLs: 100000, Exchanges: 50000, Retained: 500,
			CaptureOn: true, BookVer: 1,
		}),
		"book-nocapture": SessionBookState(BookInput{
			Present: true, Path: "bundle/index.html", Chapters: 4, BookVer: 1,
		}),
	}
}

var lane2Sizes = [][2]int{{80, 24}, {120, 36}, {150, 44}}

func TestLane2FramesExactAndClickable(t *testing.T) {
	for name, st := range lane2Fixtures() {
		for _, size := range lane2Sizes {
			w, h := size[0], size[1]
			reg := &HitRegistry{}
			frame := RenderShell(st, w, h, reg)
			lines := strings.Split(frame, "\n")
			if len(lines) != h {
				t.Fatalf("%s %dx%d: %d lines, want %d", name, w, h, len(lines), h)
			}
			for i, ln := range lines {
				if got := lipgloss.Width(ln); got != w {
					t.Fatalf("%s %dx%d line %d width %d, want %d: %q",
						name, w, h, i, got, w, stripANSI(ln))
				}
			}
			if reg.Len() == 0 {
				t.Fatalf("%s %dx%d: no hit regions registered", name, w, h)
			}
			for _, r := range reg.Regions() {
				if r.Rect.X < 0 || r.Rect.Y < 0 ||
					r.Rect.X+r.Rect.W > w || r.Rect.Y+r.Rect.H > h {
					t.Fatalf("%s %dx%d: region %s outside frame: %+v",
						name, w, h, r.ID, r.Rect)
				}
				cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
				hit, ok := reg.Hit(cx, cy)
				if !ok || !hit.Rect.Contains(cx, cy) {
					t.Fatalf("%s %dx%d: centre of %s does not resolve",
						name, w, h, r.ID)
				}
			}
			// Sidebar must offer every lane-2 screen exactly once.
			seen := map[string]int{}
			for _, r := range reg.Regions() {
				if strings.HasPrefix(r.ID, "sidebar:") {
					seen[r.Action]++
				}
			}
			for _, d := range Lane2Screens() {
				if seen[d.Action] != 1 {
					t.Fatalf("%s %dx%d: sidebar %s x%d, want 1",
						name, w, h, d.Action, seen[d.Action])
				}
			}
		}
	}
}

func lane2Plain(st ShellState) string {
	return stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
}

func TestLane2HonestLabels(t *testing.T) {
	fx := lane2Fixtures()
	cases := []struct {
		fixture string
		want    []string
		notWant []string
	}{
		{"start-empty", []string{"BLOCKED", "resume", "DEGRADED"}, nil},
		{"keys14", []string{"keys 3/14 ok", "DEGRADED", "identity-13"}, []string{"registry drift"}},
		{"keys-drift", []string{"DEGRADED", "registry drift", "13 identities"}, nil},
		{"luna-nokey", []string{"BLOCKED", "no API key", "advisory only"}, nil},
		{"luna-off", []string{"DEGRADED", "probe OFF", "deterministic fallback"}, nil},
		{"luna-on", []string{"[OK] Luna", "advisory only, never a verdict"}, nil},
		{"luna-unprob", []string{"DEGRADED", "not probed yet"}, nil},
		{"setup-mixed", []string{
			"[OK] Chrome", "PASS claimed with no proof detail",
			"[BLOCKED] OAST", "not checked yet", "setup 1/5 OK",
		}, nil},
		{"sessions-none", []string{"BLOCKED", "test-a", "test-b", "BLOCKED idor"}, nil},
		{"sessions-pair", []string{"[OK] test-a", "untested, not proven live", "optional third"}, nil},
		{"sessions-same", []string{"same account captured twice", "expired"}, nil},
		{"windows-80", []string{"inspector hidden under 100 cols"}, nil},
		{"windows-150", []string{"inspector pane", "modal open: keys"}, nil},
		{"palette-none", []string{"BLOCKED", "no command matches"}, nil},
		{"palette-dis", []string{"[BLOCKED] validate - hunt running"}, nil},
		{"graphs-empty", []string{"not built yet", "says nothing about the target", "never findings"}, nil},
		{"graphs-full", []string{"42 nodes, 57 edges", "chain (hypothesis)"}, nil},
		{"flows", []string{"discover (done)", "live hosts (running)", "unknown"}, nil},
		{"commands", []string{":validate", ":hunter"}, nil},
		{"book-none", []string{"no session book", "BLOCKED", "capture off"}, nil},
		{"book-full", []string{"[OK] session book v1", "100000 URLs", "50000 exchanges"}, nil},
		{"book-nocapture", []string{"exchanges are NOT invented"}, nil},
	}
	for _, c := range cases {
		plain := lane2Plain(fx[c.fixture])
		// Rows wider than the main pane truncate on screen; the
		// label contract is on the row text itself, so check both.
		rows := strings.Join(fx[c.fixture].Rows, "\n")
		hay := plain + "\n" + rows + "\n" + fx[c.fixture].InspectorMD
		for _, want := range c.want {
			if !strings.Contains(hay, want) {
				t.Errorf("%s: missing %q", c.fixture, want)
			}
		}
		for _, nw := range c.notWant {
			if strings.Contains(hay, nw) {
				t.Errorf("%s: must not contain %q", c.fixture, nw)
			}
		}
	}
}

func TestLane2DisabledButtonsCarryState(t *testing.T) {
	fx := lane2Fixtures()
	enabled := func(st ShellState, action string) (bool, bool) {
		for _, b := range st.Buttons {
			if b.Action == action {
				return b.Enabled, true
			}
		}
		return false, false
	}
	checks := []struct {
		fixture, action string
		want            bool
	}{
		{"start-empty", "resume", false},
		{"start-ready", "resume", true},
		{"luna-nokey", "luna.test", false},
		{"luna-on", "luna.test", true},
		{"sessions-none", "sessions.test", false},
		{"sessions-pair", "sessions.test", true},
		{"palette-dis", "palette.run", false},
		{"book-none", "book.open", false},
		{"book-full", "book.open", true},
		{"windows-80", "windows.inspector", false},
		{"windows-150", "windows.close", true},
	}
	for _, c := range checks {
		got, ok := enabled(fx[c.fixture], c.action)
		if !ok {
			t.Errorf("%s: button %s missing", c.fixture, c.action)
		} else if got != c.want {
			t.Errorf("%s: button %s enabled=%v, want %v",
				c.fixture, c.action, got, c.want)
		}
	}
}

func TestLane2NoSecretSurface(t *testing.T) {
	// Builders take no credential value by construction; assert
	// the rendered frames also never echo key-shaped canaries
	// planted in free-text fields.
	const canary = "sk-canary-1234567890abcdef"
	st := LunaSetupState(LunaInput{
		Provider: "agentrouter", Model: "gpt-6-luna",
		KeySet: true, Reason: "auth failed for " + canary,
	})
	plain := lane2Plain(st) + strings.Join(st.Rows, "\n")
	if strings.Contains(plain, canary) {
		t.Fatal("luna frame leaked caller-supplied canary from Reason")
	}
	keys := Keys15State(lane2KeyRows(), 0)
	if strings.Contains(lane2Plain(keys), "sk-") {
		t.Fatal("keys frame contains a key-shaped string")
	}
}

// TestExportLane2Frames writes one ANSI frame per screen per
// size for visual approval when SHIKARI_FRAMES_DIR is set.
func TestExportLane2Frames(t *testing.T) {
	dir := os.Getenv("SHIKARI_FRAMES_DIR")
	if dir == "" {
		t.Skip("SHIKARI_FRAMES_DIR unset")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, st := range lane2Fixtures() {
		for _, size := range lane2Sizes {
			frame := RenderShell(st, size[0], size[1], &HitRegistry{})
			fn := fmt.Sprintf("lane2-%s-%dx%d.ansi.txt", name, size[0], size[1])
			if err := os.WriteFile(filepath.Join(dir, fn), []byte(frame), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestLane2ModelNavigationAndClicks(t *testing.T) {
	m := NewLane2Model(Lane2Data{
		Keys:    lane2KeyRows(),
		Palette: PaletteEntries(nil),
		Target:  "example.test",
	})
	// Number keys jump screens (sidebar parity).
	for i, d := range Lane2Screens() {
		key := string(rune('1' + i))
		if i == 9 {
			key = "0" // tenth screen (lanea) on 0
		}
		if i == 10 {
			key = "T" // eleventh screen (targets) on T, digits exhausted
		}
		nm, _ := m.Update(tea.KeyPressMsg{Text: key})
		m = nm.(Lane2Model)
		if m.Screen != d.ID {
			t.Fatalf("key %d: screen %q, want %q", i+1, m.Screen, d.ID)
		}
	}
	// ctrl+k opens palette from anywhere; esc returns to
	// the origin screen (next7 overlay return, here targets).
	nm, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+k"})
	m = nm.(Lane2Model)
	if m.Screen != "palette" {
		t.Fatalf("ctrl+k: screen %q, want palette", m.Screen)
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = nm.(Lane2Model)
	if m.Screen != "targets" || m.Quit {
		t.Fatalf("esc: screen %q quit %v, want origin targets/false", m.Screen, m.Quit)
	}
	m = m.gotoScreen("start")
	// Mouse: click every sidebar region centre, land on its screen.
	_ = m.View()
	for _, d := range Lane2Screens() {
		_ = m.View()
		var found bool
		for _, r := range m.hits.Regions() {
			if r.Action == d.Action {
				cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
				nm, _ := m.Update(tea.MouseClickMsg{X: cx, Y: cy, Button: tea.MouseLeft})
				m = nm.(Lane2Model)
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("sidebar region %s not registered", d.Action)
		}
		if m.Screen != d.ID {
			t.Fatalf("click %s: screen %q, want %q", d.Action, m.Screen, d.ID)
		}
	}
	// Disabled button click explains, never dispatches.
	m = m.gotoScreen("start") // 0 sessions: resume BLOCKED
	_ = m.View()
	for _, r := range m.hits.Regions() {
		if r.Action == "resume" {
			if r.Enabled {
				t.Fatal("resume must be disabled with 0 sessions")
			}
			nm, _ := m.Update(tea.MouseClickMsg{
				X: r.Rect.X + 1, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = nm.(Lane2Model)
			if !strings.Contains(m.Note, "BLOCKED") {
				t.Fatalf("disabled click note %q, want BLOCKED explanation", m.Note)
			}
			if m.LastAction == "resume" {
				t.Fatal("disabled resume was dispatched")
			}
		}
	}
	// Tool-owned action is recorded, not fake-run.
	m = m.Dispatch("book.open")
	if m.LastAction != "book.open" || !strings.Contains(m.Note, "not run") {
		t.Fatalf("book.open: last=%q note=%q", m.LastAction, m.Note)
	}
	// Verbose cycles V0..V3..V0.
	for i := 0; i < 4; i++ {
		m = m.Dispatch("verbose.cycle")
	}
	if m.Verbose != VerboseV0 {
		t.Fatalf("verbose after 4 cycles = %v, want V0", m.Verbose)
	}
}
