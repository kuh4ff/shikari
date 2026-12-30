package tui

// NEXT184 TUI audit: guidance tab (tab 1) ke baaki plain rows
// (blocked-when, feed source, refresh feed) ke daave handler
// se aadhe sach nikle. Blocked-when suffix "the main tab
// shows that state, never a fake PASS" bina-shart daava tha;
// feed source registry description hai, feed present hone ka
// proof nahi; refresh (r) sirf Data.Base set ho tab in-shell
// disk reload hai, Base khaali ho to host ko dispatched hota
// hai, aur typing (:cmd, frame 56 search — tab 1 par bhi) me
// r type hota hai. Rows plain hi rehte hain (NEXT177: guidance
// tab par state label nahi), wording asal state se bandhi hai.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func next184Key(m Lane2Model, key string) Lane2Model {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	lm, _ := nm.(Lane2Model)
	return lm
}

// Handler sach machine-prove: r typing surfaces me type hota
// hai; Base khaali par lanea.refresh host ko jata hai, in-shell
// reload nahi; Base set par in-shell reload note aata hai.
func TestNext184HandlerTruth(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame, m.LaneATab = "lanea", 58, 1
	m = next184Key(m, ":")
	m = next184Key(m, "r")
	if !m.CmdMode || m.CmdInput != "r" {
		t.Errorf(":cmd typing me r type hona chahiye, refresh nahi: input=%q note=%q", m.CmdInput, m.Note)
	}
	// Frame 56 search handler guidance tab par bhi jeet-ta hai.
	s := NewLane2Model(Lane2Data{})
	s.Screen, s.LaneAFrame, s.LaneATab = "lanea", 56, 1
	s = next184Key(s, "r")
	if s.Query != "r" {
		t.Errorf("frame 56 tab 1 par r query me type hona chahiye, refresh nahi: query=%q note=%q", s.Query, s.Note)
	}
	// Base khaali: dispatch host ko, in-shell reload nahi.
	h := NewLane2Model(Lane2Data{})
	h.Screen, h.LaneAFrame, h.LaneATab = "lanea", 58, 1
	h = next184Key(h, "r")
	if h.LastAction != "lanea.refresh" || strings.Contains(h.Note, "feeds refreshed") {
		t.Errorf("Base khaali par r host ko dispatched hona chahiye: action=%q note=%q", h.LastAction, h.Note)
	}
	// Base set: in-shell disk reload.
	b := NewLane2Model(Lane2Data{Base: t.TempDir()})
	b.Screen, b.LaneAFrame, b.LaneATab = "lanea", 58, 1
	b = next184Key(b, "r")
	if !strings.Contains(b.Note, "feeds refreshed") {
		t.Errorf("Base set par r in-shell reload kare: note=%q action=%q", b.Note, b.LastAction)
	}
}

func TestNext184GuidanceRowsBoundToState(t *testing.T) {
	// Frame 44 empty: feed absent; frame 58: registry present.
	st := LaneAState(Lane2Data{}, 44, 1, 0, "")
	if len(st.Rows) < 4 {
		t.Fatalf("guidance rows missing: %q", st.Rows)
	}
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "never a fake PASS") {
		t.Errorf("purana bina-shart blocked-when daava bacha hai: %q", st.Rows[1])
	}
	if !strings.Contains(st.Rows[1], "check the main tab") {
		t.Errorf("blocked-when row main tab check guidance nahi deta: %q", st.Rows[1])
	}
	if !strings.Contains(st.Rows[2], "registry") || !strings.Contains(st.Rows[2], "absent") {
		t.Errorf("feed source row registry-text + absent state named nahi: %q", st.Rows[2])
	}
	if !strings.Contains(st.Rows[3], "host") || !strings.Contains(st.Rows[3], "typing") {
		t.Errorf("refresh row Base-khaali host dispatch + typing shart named nahi: %q", st.Rows[3])
	}
	if strings.Contains(st.Rows[3], "reloads this snapshot from disk inside the shell") {
		t.Errorf("Base khaali par in-shell reload daava jhootha hai: %q", st.Rows[3])
	}
	// Guidance tab plain rehta hai (NEXT177 contract).
	for _, row := range st.Rows {
		for _, lbl := range []string{"[OK]", "[DEGRADED]", "[BLOCKED]"} {
			if strings.HasPrefix(row, lbl) {
				t.Errorf("guidance row par state label %s: %q", lbl, row)
			}
		}
		if len([]rune(row)) > 180 {
			t.Errorf("guidance row 180-char cap se lamba: %q", row)
		}
	}
	// Frame 58: feed present named, Base set par in-shell sach.
	st58 := LaneAState(Lane2Data{Base: "/data"}, 58, 1, 0, "")
	if !strings.Contains(st58.Rows[2], "present") {
		t.Errorf("frame 58 feed source present state named nahi: %q", st58.Rows[2])
	}
	if !strings.Contains(st58.Rows[3], "inside the shell") || !strings.Contains(st58.Rows[3], "typing") {
		t.Errorf("Base set refresh row in-shell + typing shart named nahi: %q", st58.Rows[3])
	}
	// Har frame: rows cap ke andar, purana daava kahin nahi.
	for _, def := range LaneAScreens() {
		g := LaneAState(Lane2Data{}, def.Num, 1, 0, "")
		for _, row := range g.Rows {
			if len([]rune(row)) > 180 {
				t.Errorf("frame %d guidance row cap se lamba: %q", def.Num, row)
			}
			if strings.Contains(row, "never a fake PASS") {
				t.Errorf("frame %d purana daava bacha: %q", def.Num, row)
			}
		}
	}
}
