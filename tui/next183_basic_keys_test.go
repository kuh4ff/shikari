package tui

// NEXT183 TUI audit: frame 58 ka plain "basic:" row bina-shart
// daava karta tha (1-9/0/T/ctrl+k/tab/enter/esc/q). Asal shell
// handler (screens_lane2.go Update) me ye keys wired hain lekin
// shartein hain: typing surfaces (: command, palette filter,
// search frame 56) me printable keys type hoti hain aur ctrl+k
// command mode me palette nahi kholta; tab local tab/chip wali
// screens par tab, baaki par agla screen cycle karta hai (pane
// nahi); enter drawn [enter] button chalata hai, disabled par
// BLOCKED note, bina button menu/lanea open ya command/search/
// palette run, baaki jagah explained dead-note; esc shell me
// back/cancel/close hai, deny sirf gate dialog me; q back hai,
// quit sirf start par. Row ab DEGRADED + shartein named hai.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func next183Key(m Lane2Model, key string) Lane2Model {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	lm, _ := nm.(Lane2Model)
	return lm
}

func next183BasicRow(t *testing.T) string {
	t.Helper()
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame = "lanea", 58
	var basic []string
	for _, row := range m.State().Rows {
		if strings.Contains(row, "basic") {
			basic = append(basic, row)
		}
	}
	if len(basic) == 0 {
		t.Fatal("frame 58 has no basic keys row")
	}
	return strings.Join(basic, "\n")
}

// Handler sach machine-prove: typing surface me digit/q type
// hota hai, navigate nahi; tab bina local tab ke screen cycle
// karta hai; q quit sirf start par.
func TestNext183HandlerTruth(t *testing.T) {
	m := NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	m = next183Key(m, ":")
	m = next183Key(m, "5")
	if !m.CmdMode || m.CmdInput != "5" || m.Screen == "sessions" {
		t.Errorf("command mode me 5 type hona chahiye, navigate nahi: screen=%q input=%q", m.Screen, m.CmdInput)
	}
	m = next183Key(m, "esc")
	m = next183Key(m, "tab") // start: no local tab owns it
	if m.Screen != "keys" {
		t.Errorf("start par tab agla screen cycle kare, pane nahi: screen=%q", m.Screen)
	}
	m = next183Key(m, "q") // keys -> back to start, not quit
	if m.Quit || m.Screen != "start" {
		t.Errorf("q start ke bahar back hai, quit nahi: screen=%q quit=%v", m.Screen, m.Quit)
	}
	m = next183Key(m, "q") // start -> quit
	if !m.Quit {
		t.Error("q start par quit hona chahiye")
	}
}

func TestNext183BasicRowDegradedWithConditions(t *testing.T) {
	row := next183BasicRow(t)
	if !strings.HasPrefix(row, "[DEGRADED]") {
		t.Errorf("basic row DEGRADED hona chahiye (shartein hain): %q", row)
	}
	for _, want := range []string{
		"1-9", "0 all screens", "T targets", "ctrl+k palette",
		"typing", "tab", "next screen", "enter", "[enter]",
		"disabled", "esc back", "gate", "q back", "quit only on start",
	} {
		if !strings.Contains(row, want) {
			t.Errorf("row me %q named nahi: %q", want, row)
		}
	}
	if strings.Contains(row, "tab next tab/pane") {
		t.Errorf("purana bina-shart tab/pane daava bacha hai: %q", row)
	}
	if strings.Contains(row, "esc back/deny") {
		t.Errorf("purana esc deny daava bacha hai (deny sirf gate dialog): %q", row)
	}
}
