package tui

// TUI-ADVANCED-NEXT7 (26 Dec 2026): shell navigation truth.
// Overlay screens (palette / help / search / lane-A drill)
// remember where they were opened from, so esc/q returns to
// the ORIGIN screen instead of dumping the user on start /
// all-screens. Typing surfaces get real editing (rune
// backspace, ctrl+u clear, ctrl+w word-delete, paste with
// secret-shape refusal). Search results are openable.
// Nothing here installs, approves, captures or sends: gates
// stay exactly where they were, secrets stay masked.

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// navEntry is one overlay return point.
type navEntry struct {
	Screen     string
	LaneAFrame int
	LaneATab   int
	Sel        int
	GraphTab   int
	TargetTab  int
	Query      string
}

func (m Lane2Model) navSnapshot() navEntry {
	return navEntry{Screen: m.Screen, LaneAFrame: m.LaneAFrame,
		LaneATab: m.LaneATab, Sel: m.Sel, GraphTab: m.GraphTab,
		TargetTab: m.TargetTab, Query: m.Query}
}

// pushReturn records the current screen as the esc/q return
// point for an overlay about to open. Consecutive pushes of
// the same screen collapse (palette over palette).
func (m *Lane2Model) pushReturn() {
	e := m.navSnapshot()
	if n := len(m.returnStack); n > 0 && m.returnStack[n-1] == e {
		return
	}
	m.returnStack = append(m.returnStack, e)
	if len(m.returnStack) > 8 {
		m.returnStack = m.returnStack[len(m.returnStack)-8:]
	}
}

// popReturn restores the last return point. ok=false when the
// stack is empty (caller falls back to start/quit).
func (m *Lane2Model) popReturn() bool {
	n := len(m.returnStack)
	if n == 0 {
		return false
	}
	e := m.returnStack[n-1]
	m.returnStack = m.returnStack[:n-1]
	m.Screen, m.LaneAFrame, m.LaneATab = e.Screen, e.LaneAFrame, e.LaneATab
	m.Sel, m.GraphTab, m.TargetTab, m.Query = e.Sel, e.GraphTab, e.TargetTab, e.Query
	m.PalQuery, m.CmdMode, m.CmdInput, m.Note = "", false, "", ""
	return true
}

// returnLabel names where esc/q will land ("" = start/quit
// default), for the visible pill + breadcrumb.
func (m Lane2Model) returnLabel() string {
	n := len(m.returnStack)
	if n == 0 {
		return ""
	}
	e := m.returnStack[n-1]
	if e.Screen == "lanea" {
		if e.LaneAFrame == 0 {
			return "all screens"
		}
		if def, ok := LaneADef(e.LaneAFrame); ok {
			return def.Title
		}
		return "all screens"
	}
	for _, d := range Lane2Screens() {
		if d.ID == e.Screen {
			return d.Title
		}
	}
	return e.Screen
}

// screenTitleOf is the human title for dead-key feedback.
func (m Lane2Model) screenTitleOf() string {
	if m.Screen == "lanea" {
		if def, ok := LaneADef(m.LaneAFrame); ok {
			return def.Title
		}
		return "All screens"
	}
	for _, d := range Lane2Screens() {
		if d.ID == m.Screen {
			return d.Title
		}
	}
	return m.Screen
}

// editText applies one editing key to a typing-surface string.
// handled=false means the key is not an editor key. Backspace
// deletes a RUNE (the old byte slice corrupted UTF-8 queries).
func editText(s, key string) (string, bool) {
	switch key {
	case "backspace":
		if s == "" {
			return s, true
		}
		_, size := utf8.DecodeLastRuneInString(s)
		if size <= 0 {
			size = 1
		}
		return s[:len(s)-size], true
	case "ctrl+u":
		return "", true
	case "ctrl+w":
		t := strings.TrimRight(s, " ")
		if i := strings.LastIndex(t, " "); i >= 0 {
			return t[:i+1], true
		}
		return "", true
	}
	return s, false
}

// sanitizePaste flattens pasted text for a single-line typing
// surface and refuses credential-shaped pastes outright: a
// secret pasted into :command / palette / search must never
// be echoed into the footer line or a screenshot.
func sanitizePaste(s string) (clean string, refused bool) {
	if lane2SecretRe.MatchString(s) {
		return "", true
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 256 {
		s = string(r[:256])
	}
	return s, false
}

// searchTarget is one openable search result, in the exact
// row order laneASearchBuild renders (offset +2 header rows).
type searchTarget struct {
	Frame   int    // lane-A frame, 0 = command
	Command string // shell command name when Frame==0
	Label   string
}

func searchTargets(data Lane2Data, query string) []searchTarget {
	q := strings.ToLower(strings.TrimSpace(query))
	match := func(s string) bool { return q == "" || strings.Contains(strings.ToLower(s), q) }
	var out []searchTarget
	for _, d := range LaneAScreens() {
		if match(d.Title) || match(d.Short) || match(fmt.Sprintf("%d", d.Num)) {
			out = append(out, searchTarget{Frame: d.Num, Label: d.Title})
		}
	}
	for _, e := range FilterPalette(data.Palette, query) {
		out = append(out, searchTarget{Command: firstNonEmpty(e.RunName, e.Name), Label: ":" + e.Name})
	}
	return out
}

// openSearchSelection runs the selected search result: a
// screen opens that frame, a command runs through the same
// shell mapping ":" uses (live-only commands explain, never
// fake-run). Header/no-match rows explain instead of silence.
func (m Lane2Model) openSearchSelection() Lane2Model {
	targets := searchTargets(m.Data, m.Query)
	idx := m.Sel - 2 // two header rows precede results
	if len(targets) == 0 {
		m.Note = "search: no result to open - backspace clears the filter, esc returns"
		return m
	}
	if idx < 0 || idx >= len(targets) {
		m.Sel = 2
		m.Note = fmt.Sprintf("search: %d result(s) - down/up selects, enter opens %s", len(targets), targets[0].Label)
		return m
	}
	t := targets[idx]
	if t.Frame != 0 {
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", t.Frame, 0, 0, ""
		return m
	}
	return m.runShellCommand(t.Command)
}

// cycleScreen moves to the next/previous sidebar screen
// (tab / shift+tab where no local tab owns the key).
func (m Lane2Model) cycleScreen(dir int) Lane2Model {
	defs := Lane2Screens()
	cur := 0
	for i, d := range defs {
		if d.ID == m.Screen {
			cur = i
			break
		}
	}
	next := defs[(cur+dir+len(defs))%len(defs)]
	m = m.gotoScreen(next.ID)
	m.Note = "screen: " + next.Title + " (tab/shift+tab cycles screens, 1-9/0/T jump, q back)"
	return m
}

// refreshShell re-reads the data snapshot in-shell, keeping
// screen/selection/return-stack. It only READS disk state:
// no install, no approve, no capture, no network.
func (m Lane2Model) refreshShell() Lane2Model {
	if m.Data.Base == "" {
		m.Note = "refresh BLOCKED here - no data root loaded in this shell"
		return m
	}
	keep := m.navSnapshot()
	stack := m.returnStack
	m.Data = BuildLane2Data(m.Data.Base)
	m.Screen, m.LaneAFrame, m.LaneATab = keep.Screen, keep.LaneAFrame, keep.LaneATab
	m.Sel, m.GraphTab, m.TargetTab, m.Query = keep.Sel, keep.GraphTab, keep.TargetTab, keep.Query
	m.returnStack = stack
	if rows := len(m.State().Rows); m.Sel >= rows && rows > 0 {
		m.Sel = rows - 1
	}
	m.Note = "refreshed " + time.Now().Format("15:04:05") +
		" - counts re-read from disk; no install/approve/capture ran"
	return m
}
