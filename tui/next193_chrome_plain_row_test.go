package tui

// NEXT193 TUI audit: frame 5 (setup-chrome) ke 2 static
// plain rows asal handler se kam sach bol rahe the. Skip row
// "degrade" kehti thi jabki chromeSignal no-Chrome par auth
// capture + browse/JS recon (R6) + IDOR "cannot run" kehta
// hai; launch test sirf interactive setup ya --probe par
// chalta hai (bina probe WARN, binary alone PASS nahi).
// Enter setup.fix poora wizard chalata hai, chrome-only nahi.

import (
	"strings"
	"testing"
)

func TestNext193ChromePlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"chrome recorded", Lane2Data{Gates: []SetupGate{
			{ID: "chrome", Status: "PASS"},
		}}},
	} {
		st := LaneAState(c.data, 5, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, old := range []string{
			"isolated Chrome profile; launch test proves CDP",
			"skip consequence: JS/DOM recon and Chrome session capture degrade",
		} {
			if strings.Contains(joined, old) {
				t.Errorf("%s: purana kam-sach row bacha hai: %q", c.name, st.Rows)
			}
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") {
				t.Errorf("%s: bina-label plain row bacha hai: %q", c.name, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("%s: row 180-char cap se lamba: %q", c.name, row)
			}
		}
		for _, want := range []string{
			"probe (interactive setup or --probe) launches headless Chrome, throwaway profile, local marker via CDP",
			"binary alone is WARN, not PASS; no probe = browse test not run",
			"auth capture (browser login), browse/JS recon (R6) and therefore IDOR cannot run",
			"static crawling still works; enter runs whole wizard, not chrome only",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		btnOK := false
		for _, b := range st.Buttons {
			if b.Key == "enter" && b.Action == "setup.fix" && b.Enabled {
				btnOK = true
			}
		}
		if !btnOK {
			t.Errorf("%s: enter setup.fix button enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext193ChromeDefHonest(t *testing.T) {
	def, ok := LaneADef(5)
	if !ok {
		t.Fatal("frame 5 def gayab hai")
	}
	if strings.Contains(def.Next+def.MD, "session capture degrade") ||
		strings.Contains(def.Next, "isolated profile, launch test") {
		t.Errorf("def me purana kam-sach bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "IDOR cannot run") ||
		!strings.Contains(def.MD, "--probe") ||
		!strings.Contains(def.Next, "whole wizard") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
