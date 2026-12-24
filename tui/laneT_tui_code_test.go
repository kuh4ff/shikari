package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"

	"shikari/core"
)

// Lane TUI-CODE deep wave pins (23 Dec 2026).

func TestLaneTMaskKeyNeverLeaksPasteBurst(t *testing.T) {
	for in, want := range map[string]string{
		"sk-live-SECRETVALUE": "char(*)",
		"a":                   "char(*)",
		"enter":               "enter",
		"space":               "space",
		"pgdown":              "pgdown",
		"ctrl+c":              "ctrl+c",
		"shift+tab":           "shift+tab",
		"ctrl+shift+x":        "ctrl+shift+x",
		"hello world":         "char(*)",
	} {
		if got := maskKey(in); got != want {
			t.Errorf("maskKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestLaneTHuhFormObserverMasksAndCoalesces(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("SHIKARI_OBSERVER_LOG", log)
	t.Cleanup(closeObserverLog)
	obs := &formObserver{name: "auth.cookie", wheel: map[string]*observerWheelBucket{}}
	for _, r := range "s3cr3t" {
		obs.filter(nil, tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	obs.filter(nil, tea.PasteMsg{Content: "session=TOPSECRET"})
	for i := 0; i < 5; i++ {
		obs.filter(nil, tea.MouseWheelMsg{X: 1, Y: 2, Button: tea.MouseWheelDown})
	}
	msg := obs.filter(nil, tea.KeyPressMsg{Code: tea.KeyEnter})
	if msg.(tea.KeyPressMsg).Code != tea.KeyEnter {
		t.Fatal("filter must return the message unchanged")
	}
	obs.flushWheel()
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "s3cr3t") || strings.Contains(s, "TOPSECRET") {
		t.Fatalf("secret leaked:\n%s", s)
	}
	for _, want := range []string{`"screen":"auth.cookie"`, "char(*)", "len=17 content-masked", "wheel x5", `"key":"enter"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestLaneTSpaceActivatesButtonAndPgDownScrollsHelp(t *testing.T) {
	row := NewButtonRow(NewButton("Close", "close"))
	_, activated, _ := row.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	if activated != "close" {
		t.Fatalf("space must activate focused button, got %q", activated)
	}
	d := NewHelpDialog(nil)
	nd, _ := d.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	if nd.(*HelpDialog).scroll != 1 {
		t.Fatalf("pgdown must scroll help, scroll=%d", nd.(*HelpDialog).scroll)
	}
	if k, err := NormalizeKey("pgdn"); err != nil || k != "pgdown" {
		t.Fatalf("NormalizeKey(pgdn)=%q,%v want pgdown", k, err)
	}
}

func TestLaneTLiveDialogOwnsWheelAndPaste(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.width, m.height = 140, 44
	help := NewHelpDialog(nil)
	m.dialogs.Push(help, nil)
	nm, _ := m.Update(tea.MouseWheelMsg{X: 70, Y: 20, Button: tea.MouseWheelDown})
	m = nm.(LiveModel)
	if help.scroll != 1 {
		t.Fatalf("wheel over dialog must scroll it, scroll=%d", help.scroll)
	}
	ks := NewKeysScreen(nil, nil, nil, nil)
	m.dialogs.Push(ks, nil)
	nm, _ = m.Update(tea.PasteMsg{Content: "sk-whatever"})
	m = nm.(LiveModel)
	if !strings.Contains(ks.note, "paste works inside") {
		t.Fatalf("paste must reach top dialog, note=%q", ks.note)
	}
}

func TestLaneTDialogHostMouseAndFocus(t *testing.T) {
	host := dialogHostModel{width: 120, height: 40}
	host.stack.Push(NewHelpDialog(nil), nil)
	v := host.View()
	if v.MouseMode != tea.MouseModeCellMotion || !v.ReportFocus {
		t.Fatalf("dialog host view mouse=%v focus=%v", v.MouseMode, v.ReportFocus)
	}
}

func TestLaneTResizeKeepsSidebarToggle(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	nm, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 44})
	m = nm.(LiveModel)
	m.sidebarOpen = false
	nm, _ = m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m = nm.(LiveModel)
	if m.sidebarOpen {
		t.Fatal("height-only resize must not reopen the sidebar")
	}
	nm, _ = m.Update(tea.WindowSizeMsg{Width: 70, Height: 40})
	m = nm.(LiveModel)
	if m.sidebarOpen {
		t.Fatal("narrow crossing must close the drawer")
	}
}

func TestLaneTSessionEnterStaleCursorAndShellK(t *testing.T) {
	m := NewSessionModel(t.TempDir(), "")
	m.cursor = 5
	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd != nil {
		if _, isQuit := cmd().(tea.QuitMsg); isQuit {
			t.Fatal("stale-cursor enter must not quit with empty choice")
		}
	}
	app := NewAppModel(Lane2Data{})
	app.Lane.Screen = "palette"
	nm2, _ := app.Update(tea.KeyPressMsg{Code: 'K', Text: "K"})
	if nm2.(AppModel).Action == "keys.add" {
		t.Fatal("K on palette must not dispatch keys.add")
	}
}

func TestLaneTBlurPausesTicks(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	nm, _ := m.Update(tea.BlurMsg{})
	m = nm.(Lane2Model)
	nm, cmd := m.Update(shellTickMsg{})
	m = nm.(Lane2Model)
	if cmd != nil || m.frame != 0 {
		t.Fatal("blurred shell tick must pause")
	}
	_, cmd = m.Update(tea.FocusMsg{})
	if cmd == nil {
		t.Fatal("focus must re-arm the shell tick")
	}
}

func TestLaneTDashboardFilterTypingDoesNotQuit(t *testing.T) {
	m := NewDashboardModel(t.TempDir())
	m.width, m.height = 140, 44
	m.list.SetItems([]list.Item{findingItem{c: core.Candidate{ID: "F1", Title: "xss"}, status: "candidate"}})
	nm, _ := m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m = nm.(DashboardModel)
	if m.list.FilterState() != list.Filtering {
		t.Fatalf("slash must enter filtering, state=%v", m.list.FilterState())
	}
	nm, cmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	m = nm.(DashboardModel)
	if m.quit {
		t.Fatal("q typed into the list filter must not quit")
	}
	if cmd != nil {
		if _, isQuit := cmd().(tea.QuitMsg); isQuit {
			t.Fatal("filter q returned Quit")
		}
	}
}
