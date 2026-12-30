package tui

// NEXT181 TUI audit: the shell's palette data was the static
// PaletteEntries registry (every entry Enabled=true), so the
// search screen (frame 56), settings screen (frame 13) and
// palette screen rendered live-hunt-only commands [OK] even
// though runShellCommandName can only answer them with a
// "runs on the live hunt screen" note — the live preconditions
// LiveModel.paletteEntries annotates (validate/reject/copy)
// never reached the shell. BuildLane2Data must annotate the
// shell preconditions from actual shell state: live-only
// commands disabled with the reason named, frame-open commands
// enabled but with the shell scope named in the description,
// refresh/resume bound to the real Base/Sessions state, and
// genuinely shell-runnable commands (help/keys/settings
// entries) left enabled.

import (
	"strings"
	"testing"
)

func next181Entry(t *testing.T, entries []PaletteEntry, name string) PaletteEntry {
	t.Helper()
	for _, e := range entries {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no palette entry %q", name)
	return PaletteEntry{}
}

func TestNext181ShellPaletteLiveOnlyDisabled(t *testing.T) {
	data := BuildLane2Data(t.TempDir())
	for _, name := range []string{
		"validate", "reject", "copy", "stop", "pause", "tool",
		"finding", "payloads", "waf", "stuck", "proxy",
		"endpoints", "manual",
	} {
		e := next181Entry(t, data.Palette, name)
		if e.Enabled {
			t.Errorf("live-only command %q enabled in shell palette (static all-enabled leak)", name)
		}
		if !strings.Contains(e.DisabledReason, "live hunt screen") {
			t.Errorf("live-only command %q reason %q does not name the live hunt screen", name, e.DisabledReason)
		}
	}
	// The search screen must render the same truth, not green.
	rows, _ := laneASearchBuild(data, "validate")
	row := next174CommandRow(t, rows, "validate")
	if !strings.HasPrefix(row, "[BLOCKED]") || strings.Contains(row, "[OK]") {
		t.Errorf("search row for validate not BLOCKED: %q", row)
	}
}

func TestNext181ShellPaletteFrameOpenNamed(t *testing.T) {
	data := BuildLane2Data(t.TempDir())
	// These open a real shell detail frame, so they stay
	// enabled — but the action itself runs on the live hunt
	// screen and the description must say so, never imply the
	// shell performs it.
	for _, name := range []string{
		"scope", "oast", "export", "hunter", "tools",
		"install", "doctor", "reportgen",
	} {
		e := next181Entry(t, data.Palette, name)
		if !e.Enabled {
			t.Errorf("frame-open command %q disabled; shell frame is real", name)
		}
		if !strings.Contains(e.Desc, "live hunt screen") {
			t.Errorf("frame-open command %q desc %q does not name live-screen scope", name, e.Desc)
		}
	}
}

func TestNext181ShellPaletteConditionalAndReal(t *testing.T) {
	data := BuildLane2Data(t.TempDir())
	if data.Start.Sessions != 0 {
		t.Fatalf("temp base sessions = %d, want 0 for this test", data.Start.Sessions)
	}
	// resume binds to the real stored-session count.
	resume := next181Entry(t, data.Palette, "resume")
	if resume.Enabled {
		t.Errorf("resume enabled with 0 stored sessions")
	}
	if !strings.Contains(resume.DisabledReason, "0 hunt sessions") {
		t.Errorf("resume reason %q does not name the session state", resume.DisabledReason)
	}
	// refresh binds to a loaded data root; BuildLane2Data
	// always loads one, so it stays enabled here.
	if e := next181Entry(t, data.Palette, "refresh"); !e.Enabled {
		t.Errorf("refresh disabled although data root %q is loaded", data.Base)
	}
	// Genuinely shell-runnable commands and every settings
	// entry stay enabled — annotation must not blanket-block.
	for _, name := range []string{"help", "keys", "mouse", "verbose", "settings"} {
		if e := next181Entry(t, data.Palette, name); !e.Enabled {
			t.Errorf("shell-runnable command %q disabled: %q", name, e.DisabledReason)
		}
	}
	for _, e := range data.Palette {
		if e.Category == "settings" && !e.Enabled {
			t.Errorf("settings entry %q disabled: %q", e.Name, e.DisabledReason)
		}
	}
}
