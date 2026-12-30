package tui

// NEXT182 TUI audit: frame 58 ka plain mouse-parity daava
// ("sidebar, tabs, rows, buttons, footer and scrollbar are
// all clickable") bina-shart tha. Asal wired state: mouse OFF
// (m toggle) par View MouseMode hi nahi deta, kuch clickable
// nahi; mouse ON par bhi sirf drawn/visible segments, sirf
// left-click, disabled button/footer BLOCKED note dete hain,
// narrow par footer shed hota hai aur typing mode me footer
// band hi nahi banta. Row ab asal mouse state se bandha hai;
// guidance tab ki button/scroll rows bhi.

import (
	"strings"
	"testing"
)

func next182MouseRow(t *testing.T, mouseOff bool) string {
	t.Helper()
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame = "lanea", 58
	m.mouseOff = mouseOff
	for _, row := range m.State().Rows {
		if strings.Contains(row, "mouse parity") {
			return row
		}
	}
	t.Fatalf("frame 58 has no mouse parity row (mouseOff=%v)", mouseOff)
	return ""
}

func TestNext182MouseOffParityBlocked(t *testing.T) {
	row := next182MouseRow(t, true)
	if strings.Contains(row, "are all clickable") {
		t.Errorf("mouse off par bhi all-clickable daava: %q", row)
	}
	if !strings.HasPrefix(row, "[BLOCKED]") {
		t.Errorf("mouse off parity row BLOCKED hona chahiye: %q", row)
	}
	if !strings.Contains(row, "mouse is OFF") || !strings.Contains(row, "not clickable") {
		t.Errorf("row ko wajah named karni chahiye: %q", row)
	}
}

func TestNext182MouseOnParityDegradedWithConditions(t *testing.T) {
	row := next182MouseRow(t, false)
	if strings.Contains(row, "are all clickable") {
		t.Errorf("bina-shart all-clickable daava bacha hai: %q", row)
	}
	if !strings.HasPrefix(row, "[DEGRADED]") {
		t.Errorf("mouse on parity row DEGRADED hona chahiye (shartein hain): %q", row)
	}
	for _, want := range []string{"left-click", "sidebar", "tabs", "rows", "buttons", "footer", "scrollbar", "disabled"} {
		if !strings.Contains(row, want) {
			t.Errorf("row me %q named nahi: %q", want, row)
		}
	}
}

func TestNext182GuidanceTabMouseOff(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame, m.LaneATab = "lanea", 58, 1
	m.mouseOff = true
	rows := strings.Join(m.State().Rows, "\n")
	if strings.Contains(rows, "every button here is clickable") {
		t.Errorf("guidance tab mouse off par bhi clickable daava: %q", rows)
	}
	if strings.Contains(rows, "wheel / drag scrollbar") {
		t.Errorf("guidance tab mouse off par bhi wheel/drag daava: %q", rows)
	}
	if !strings.Contains(rows, "mouse is OFF") {
		t.Errorf("guidance tab ko mouse off wajah named karni chahiye: %q", rows)
	}
}
