package tui

// NEXT196 TUI audit: frame 8 (setup-wsl) ke 2 static plain
// rows asal handler se aadha jhooth bol rahe the. "Boot
// test" hai hi nahi: WSLAvailable sirf `wsl --list --quiet`
// hai, distro boot/exec nahi; wslSignal bina --probe PASS
// sirf distro available deta hai, tool pack not probed;
// --probe core-pack presence batch hai. Install consent:
// interactive y/N (kali-linux, UAC/reboot user click, disk
// guard >=4GB), pack ask Enter=core/all/category/skip ya
// --wsl-install. Skip par windows-native chalte hain,
// non-Windows par WSL chahiye hi nahi. Enter poora wizard.

import (
	"strings"
	"testing"
)

func TestNext196WSLPlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"wsl recorded", Lane2Data{Gates: []SetupGate{
			{ID: "wsl", Status: "PASS"},
		}}},
	} {
		st := LaneAState(c.data, 8, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, old := range []string{
			"WSL boot test proves the distro runs; per-pack install/disk needs your approval",
			"skip consequence: linux-only catalog tools cannot run on this machine",
		} {
			if strings.Contains(joined, old) {
				t.Errorf("%s: purana plain/jhooth row bacha hai: %q", c.name, st.Rows)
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
			"no boot test: distro check is `wsl --list` only; without --probe tool pack not probed, --probe checks core-pack presence",
			"install needs consent: interactive y/N for kali-linux (UAC/reboot your click, disk guard >=4GB); pack ask or --wsl-install",
			"skip/no WSL: linux-only tools cannot run, windows-native still run; not needed off Windows; enter = whole wizard, not WSL only",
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

func TestNext196WSLDefHonest(t *testing.T) {
	def, ok := LaneADef(8)
	if !ok {
		t.Fatal("frame 8 def gayab hai")
	}
	if strings.Contains(def.Next+def.MD, "until WSL boots") ||
		strings.Contains(def.Next+def.MD, "boot test proves") {
		t.Errorf("def me boot-test jhooth bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "wsl --list") ||
		!strings.Contains(def.MD, "not probed") ||
		!strings.Contains(def.MD, "UAC") ||
		!strings.Contains(def.Next, "whole wizard") ||
		!strings.Contains(def.Next, "--only wsl") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
