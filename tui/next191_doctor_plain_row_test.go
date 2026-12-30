package tui

// NEXT191 TUI audit: frame 12 (doctor) ka 1 static plain row
// "full doctor adds PATH, DNS, disk and an exportable health
// report" aadha sach tha. PATH/disk checks asal hain
// (cmd_doctor.go), lekin DNS bina --probe sirf config hai
// (network nahi; --probe par example.com resolve + live
// setup tests), aur "exportable health report" hai hi nahi:
// cmdDoctor sirf stdout par print karta hai, koi export
// flag/file nahi. Enter button doctor run nahi karta, sirf
// host guidance deta hai; doctor dusre terminal me chalta hai.

import (
	"strings"
	"testing"
)

func TestNext191DoctorPlainRowBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"gates recorded", Lane2Data{Gates: []SetupGate{
			{ID: "chrome", Status: "PASS"},
			{ID: "ca", Status: "FAIL"},
		}}},
	} {
		st := LaneAState(c.data, 12, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"exportable health report",
			"full doctor adds PATH, DNS, disk",
		} {
			if strings.Contains(joined, fake) {
				t.Errorf("%s: purana daava %q bacha hai: %q", c.name, fake, st.Rows)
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
			"shikari doctor",
			"another terminal",
			"stdout only",
			"no export file",
			"DNS config-only",
			"--probe",
			"enter shows guidance only",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		btnOK := false
		for _, b := range st.Buttons {
			if b.Key == "enter" && b.Action == "doctor" && b.Enabled &&
				strings.Contains(b.Label, "guidance") {
				btnOK = true
			}
		}
		if !btnOK {
			t.Errorf("%s: enter button guidance label ke saath enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext191DoctorDefHonest(t *testing.T) {
	def, ok := LaneADef(12)
	if !ok {
		t.Fatal("frame 12 def gayab hai")
	}
	if strings.Contains(def.Feed+def.Next+def.MD, "exportable") {
		t.Errorf("def me exportable daava bacha hai: %+v", def)
	}
	if !strings.Contains(def.Next, "stdout only") ||
		!strings.Contains(def.MD, "no export file") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
