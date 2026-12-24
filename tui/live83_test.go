package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
)

// writeLive83Events writes an events.jsonl with one event of
// every type the live screen reads (two tool_done rows: katana +
// nmap — nothing else ever ran in this fixture).
func writeLive83Events(t *testing.T, dir string) {
	t.Helper()
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()
	exit := 0
	events.Emit(events.ToolStart([]string{"katana", "-u", "https://example.test"}))
	events.Emit(events.ToolDone([]string{"katana", "-u", "https://example.test"}, exit, 142, ""))
	events.Emit(events.ToolStart([]string{"nmap", "-sV", "example.test"}))
	events.Emit(events.ToolDone([]string{"nmap", "-sV", "example.test"}, exit, 900, ""))
	events.Emit(events.HunterStart("a01"))
	events.Emit(events.HunterDone("a01", 1, true, 120))
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/search?q=marker", 200, 45))
	events.Emit(events.Request("GET", "https://example.test/api/search?q=marker", 200, 45))
	events.Emit(events.Verdict("validate", "EV-A01-R001", "confirmed", ""))
	events.Emit(events.Rule("correlate", "R9", "api surface exposed"))
	events.Emit(events.Phase("hunt", "", "done", "2 candidate(s)"))
}

func lineIndex(t *testing.T, view, want string) int {
	t.Helper()
	for i, line := range strings.Split(view, "\n") {
		if strings.Contains(stripANSI(line), want) {
			return i
		}
	}
	t.Fatalf("view has no line containing %q:\n%s", want, view)
	return -1
}

// Full mode shows the event stream lines in the log view;
// compact does not; `v` toggles between them. (Plan/86: the
// bottom LIVE tail shows only the last 3 lines — the whole
// stream lives in the log center view, opened with 1 + enter.)
func TestLiveModelVerboseFrames(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	full := NewLiveModelVerbose(dir, nil, true)
	v := stripANSI(full.View().Content)
	for _, want := range []string{"events: 1 requests", "payloads: 1 · 2xx 1", "katana", "nmap", "exit=0"} {
		if !strings.Contains(v, want) {
			t.Fatalf("full view missing %q:\n%s", want, v)
		}
	}
	// Full mode: the log view shows the whole event stream.
	updated, _ := full.Update(tea.KeyPressMsg{Text: "1"})
	full = updated.(LiveModel)
	updated, _ = full.Update(tea.KeyPressMsg{Text: "enter"})
	full = updated.(LiveModel)
	v = stripANSI(full.View().Content)
	for _, want := range []string{"payload_sent sqli", "request_sent GET"} {
		if !strings.Contains(v, want) {
			t.Fatalf("full log view missing %q:\n%s", want, v)
		}
	}
	compact := NewLiveModelVerbose(dir, nil, false)
	cv := stripANSI(compact.View().Content)
	if strings.Contains(cv, "payload_sent sqli") || strings.Contains(cv, "request_sent GET") {
		t.Fatalf("compact view must not show event lines:\n%s", cv)
	}
	if !strings.Contains(cv, "events: 1 requests") {
		t.Fatalf("compact view must still show the event counters:\n%s", cv)
	}
	// Compact log view: the checkpoint tail, never event lines.
	updated, _ = compact.Update(tea.KeyPressMsg{Text: "1"})
	compact = updated.(LiveModel)
	updated, _ = compact.Update(tea.KeyPressMsg{Text: "enter"})
	compact = updated.(LiveModel)
	cv = compact.View().Content
	if strings.Contains(cv, "payload_sent sqli") || strings.Contains(cv, "request_sent GET") {
		t.Fatalf("compact log view must not show event lines:\n%s", cv)
	}
	// `v` toggles compact -> full (esc back, toggle, reopen log).
	updated, _ = compact.Update(tea.KeyPressMsg{Text: "esc"})
	compact = updated.(LiveModel)
	updated, _ = compact.Update(tea.KeyPressMsg{Text: "v"})
	toggled := updated.(LiveModel)
	updated, _ = toggled.Update(tea.KeyPressMsg{Text: "1"})
	toggled = updated.(LiveModel)
	updated, _ = toggled.Update(tea.KeyPressMsg{Text: "enter"})
	toggled = updated.(LiveModel)
	tv := toggled.View().Content
	if !strings.Contains(tv, "payload_sent sqli") {
		t.Fatalf("v must switch to full mode:\n%s", tv)
	}
}

// Tab cycles focus, Enter drills into the focused section's
// selection (plan/86: list → inspector → finding detail),
// Esc goes one level back along the crumbs.
func TestLiveModelDrillDown(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	if got := m.View().Content; !strings.Contains(got, "▸ tools running / ran:") {
		t.Fatalf("initial focus must be tools:\n%s", got)
	}
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "▸ hunters") {
		t.Fatalf("tab must move focus to hunters (plan/84):\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "▸ MAIN · FINDINGS") {
		t.Fatalf("tab must move focus to findings (shell title in border):\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := m.View().Content
	if !strings.Contains(got, "findings > EV-H01-001") || !strings.Contains(got, "replay proof") {
		t.Fatalf("enter must drill into the finding detail:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if got := m.View().Content; strings.Contains(got, "replay proof") || strings.Contains(got, "findings > EV-H01-001") {
		t.Fatalf("esc must go back to the findings table:\n%s", got)
	}
	// Numbered jump keys focus panels: 2 hunters, 1 live (log).
	updated, _ = m.Update(tea.KeyPressMsg{Text: "2"})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "▸ hunters") {
		t.Fatalf("2 must jump focus to hunters:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "1"})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "▸ LIVE · LOG TAIL") && !strings.Contains(got, "▸ LIVE · EVENT STREAM") {
		t.Fatalf("1 must jump focus to the live tail:\n%s", got)
	}
}

// Mouse: click a section header focuses it; click a tool row
// opens the tool inspector; click a findings row opens the
// finding detail (plan/86 drill-down — the 3-column layout puts
// findings in the center column, so the click lands there).
func TestLiveModelMouseClick(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	m := NewLiveModel(dir, nil)
	// Tab away from tools first, so the header click proves focus.
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	view := m.View().Content
	toolsY := lineIndex(t, view, "tools running / ran:")
	updated, _ = m.Update(tea.MouseClickMsg{X: 2, Y: toolsY, Button: tea.MouseLeft})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "▸ tools running / ran:") {
		t.Fatalf("click on the tools header must focus tools:\n%s", got)
	}
	// Click the katana row: the tool inspector opens in the center.
	katanaY := lineIndex(t, m.View().Content, "katana: exit=0")
	updated, _ = m.Update(tea.MouseClickMsg{X: 2, Y: katanaY, Button: tea.MouseLeft})
	m = updated.(LiveModel)
	got := m.View().Content
	if !strings.Contains(got, "tools > katana") || !strings.Contains(got, "exit=0") {
		t.Fatalf("click on a tool row must open the tool inspector:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	view = m.View().Content
	findY := lineIndex(t, view, "EV-H01-001")
	updated, _ = m.Update(tea.MouseClickMsg{X: leftRailWidth + 2, Y: findY, Button: tea.MouseLeft})
	m = updated.(LiveModel)
	got = m.View().Content
	if !strings.Contains(got, "findings > EV-H01-001") || !strings.Contains(got, "replay proof") {
		t.Fatalf("click on a findings row must open the finding detail:\n%s", got)
	}
}

// Honesty: exactly the tools that ran appear in the TOOLS rows
// — the checkpoint rows (hunt/a01) are NOT mixed into the tool
// rows once the event stream exists, and a tool that never ran
// (gobuster) never appears anywhere. (The log tail still shows
// the checkpoint event itself — that is the scan's own log, not
// a tool row. Plan/86: the layout is 3-column now, so sections
// share lines and the old line-slicing no longer isolates a
// section — the assertion moves to ToolRows() + the view.)
func TestLiveModelHonestyTools(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	m := NewLiveModel(dir, nil)
	rows := strings.Join(m.ToolRows(), "\n")
	for _, want := range []string{"katana", "nmap"} {
		if !strings.Contains(rows, want) {
			t.Fatalf("tool rows must show tool %q:\n%s", want, rows)
		}
	}
	if strings.Contains(rows, "hunt/a01") {
		t.Fatalf("tool rows must not mix in checkpoint rows:\n%s", rows)
	}
	got := stripANSI(m.View().Content)
	if !strings.Contains(got, "katana: exit=0") || !strings.Contains(got, "nmap: exit=0") {
		t.Fatalf("rendered tools section must show katana + nmap:\n%s", got)
	}
	if strings.Contains(got, "gobuster") {
		t.Fatalf("view must not show gobuster (never ran):\n%s", got)
	}
}
