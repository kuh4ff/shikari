package tui

// NEXT197 TUI audit: frame 9 (setup-tools) ka bacha 1 static
// plain row asal handler se aadha jhooth bol raha tha.
// "checksum-verified" unconditional nahi hai: github-release
// bina checksums file/entry ke "installed unverified" hota
// hai (pin ho to pin-only), apt/pip/git/npm/go-install
// fallback par SHA-256 nahi; sirf pinned prebuilt +
// checksums-entry verified. Per-user BundledDir, sudo kabhi
// nahi, par prerequisites (python3/gcc) admin maang sakte
// hain aur linux-only tools ko Windows par WSL chahiye.
// Consent: interactive ask all/category/Enter=skip ya
// --tools-install, disk guard estimate+margin. Present =
// disk-resolve, run-verify nahi (`shikari tools status`).
// Enter poora wizard hai, tools-only nahi.

import (
	"strings"
	"testing"
)

func TestNext197ToolsPlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"tools recorded", Lane2Data{Gates: []SetupGate{
			{ID: "tools", Status: "WARN"},
		}}},
	} {
		st := LaneAState(c.data, 9, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if strings.Contains(joined, "installed ones run") ||
			strings.Contains(joined,
				"per-user install, checksum-verified, no admin; missing tools skip honestly per hunter") {
			t.Errorf("%s: purana plain/jhooth row bacha hai: %q", c.name, st.Rows)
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
			"checksum not unconditional: pinned prebuilt/checksums-entry SHA-256 verified; no checksums file/entry = installed unverified, other methods no SHA-256",
			"install needs consent: interactive all/category:<cat>/Enter=skip or --tools-install; disk guard estimate+margin; per-user dir, never sudo",
			"present = resolves on disk, not run-verified (`shikari tools status` checks binaries run); linux-only need WSL on Windows",
			"missing tools skip honestly per hunter; enter = whole wizard, not tools only (tools-only: `shikari setup --only tools`)",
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

func TestNext197ToolsDefHonest(t *testing.T) {
	def, ok := LaneADef(9)
	if !ok {
		t.Fatal("frame 9 def gayab hai")
	}
	if strings.Contains(def.Next, "checksum-verified per-user install, no admin") ||
		strings.Contains(def.MD, "installed ones run") {
		t.Errorf("def me purana jhooth bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "unverified") ||
		!strings.Contains(def.MD, "not run-verified") ||
		!strings.Contains(def.MD, "never sudo") ||
		!strings.Contains(def.Next, "whole wizard") ||
		!strings.Contains(def.Next, "--only tools") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
