package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func TestFinal60DistinctHonest(t *testing.T) {
	frames := Final60Screens()
	if len(frames) != 60 {
		t.Fatalf("frames=%d want 60", len(frames))
	}
	seen := map[int]bool{}
	for i, f := range frames {
		if f.Num != i+1 || seen[f.Old] || f.Title == "" || f.Host == "" {
			t.Fatalf("bad frame %+v", f)
		}
		seen[f.Old] = true
	}
	b, p, m := Final60Counts()
	if b+p+m != 60 || m != 0 || b != 59 || p != 1 {
		t.Fatalf("counts %d/%d/%d want 59 built / 1 partial (frame 26) / 0 missing", b, p, m)
	}
	if f := Final60Screens()[25]; f.Num != 26 || f.Status != FramePartial {
		t.Fatalf("frame 26 = %+v want partial multi-target tabs", f)
	}
	// Live-hunt re-skin honesty: 29/30/31/39 built on the
	// default-on shell live screen; 32 built once the
	// frame-17 filter chips landed beside the V0-V3 cycle.
	for _, n := range []int{29, 30, 31, 39} {
		if f := Final60Screens()[n-1]; f.Status != FrameBuilt || !strings.Contains(f.Host, "live hunt shell re-skin") {
			t.Fatalf("frame %d = %+v want built live hunt shell re-skin", n, f)
		}
	}
	if f := Final60Screens()[31]; f.Num != 32 || f.Status != FrameBuilt {
		t.Fatalf("frame 32 = %+v want built verbose (V0-V3 + filter chips)", f)
	}
	t.Logf("kept60 built=%d partial=%d missing=%d", b, p, m)
}

func appFixture() Lane2Data {
	return Lane2Data{
		Start:   StartInput{Sessions: 0},
		Palette: PaletteEntries(nil),
	}
}

func TestAppShellAlignmentMouseScrollbar(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 36}, {150, 44}, {200, 50}} {
		m := NewAppModel(appFixture())
		m.Lane.width, m.Lane.height = size[0], size[1]
		for _, screen := range []string{"start", "keys", "setup", "sessions", "palette", "graphs", "book"} {
			m.Lane.Screen = screen
			m.mainOffset = 0
			frame := m.View().Content
			lines := strings.Split(frame, "\n")
			if len(lines) != size[1] {
				t.Fatalf("%s %v lines=%d", screen, size, len(lines))
			}
			for _, ln := range lines {
				if w := lipgloss.Width(ln); w != size[0] {
					t.Fatalf("%s %v width=%d line=%q", screen, size, w, stripANSI(ln))
				}
			}
			// scrollbar thumb/track registered + clickable centre resolves
			foundBar := false
			for _, r := range m.Lane.hits.Regions() {
				if strings.Contains(r.Action, "scroll") {
					foundBar = true
				}
				cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
				if _, ok := m.Lane.hits.Hit(cx, cy); !ok {
					t.Fatalf("%s %v region %s centre unresolved", screen, size, r.Action)
				}
			}
			if !foundBar {
				t.Fatalf("%s %v no scrollbar region", screen, size)
			}
		}
	}
}

func TestAppShellWheelPgdnAndHostDispatch(t *testing.T) {
	m := NewAppModel(appFixture())
	m.Lane.width, m.Lane.height = 80, 24
	m.Lane.Screen = "palette" // many rows: scrollable
	_ = m.View()
	nm, _ := m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 40, Y: 10})
	m = nm.(AppModel)
	if m.mainOffset == 0 {
		t.Fatal("wheel did not scroll main pane")
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	m = nm.(AppModel)
	off := m.mainOffset
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgUp})
	m = nm.(AppModel)
	if m.mainOffset >= off {
		t.Fatalf("pgup did not scroll back: %d -> %d", off, m.mainOffset)
	}
	// host dispatch: n on start quits with action new
	m.Lane.Screen = "start"
	nm, cmd := m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = nm.(AppModel)
	if m.Action != "new" || cmd == nil {
		t.Fatalf("action=%q cmd nil=%v", m.Action, cmd == nil)
	}
	// resume blocked at 0 sessions: enter must not dispatch
	m2 := NewAppModel(appFixture())
	nm, _ = m2.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nm.(AppModel).Action == "resume" {
		t.Fatal("resume dispatched with 0 sessions")
	}
}
