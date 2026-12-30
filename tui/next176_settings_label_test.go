package tui

// NEXT176 TUI audit: frame 13 (settings) rendered every
// palette settings row [OK] unconditionally, ignoring the
// entry's Enabled/DisabledReason, under a [DEGRADED] row
// saying prefs are not read in shell. A disabled settings
// entry therefore still showed green. Label now binds to
// the actual Enabled state, same as the search screen
// (NEXT174): Enabled is [OK] with its description kept;
// disabled is [BLOCKED] with its (redacted) reason named,
// never green.

import (
	"strings"
	"testing"
)

func next176SettingsData() Lane2Data {
	return Lane2Data{Palette: []PaletteEntry{
		{Name: "settings-mouse", Title: "settings: toggle mouse", Desc: "toggle the mouse (off restores native copy-paste)", Category: "settings", Enabled: true},
		{Name: "settings-verbose", Title: "settings: toggle verbose", Desc: "toggle full event-stream mode", Category: "settings", Enabled: false, DisabledReason: "hunt running"},
		{Name: "validate", Title: "validate", Desc: "validate candidates", Category: "command", Enabled: true},
	}}
}

func TestNext176SettingsRowsBindToEnabled(t *testing.T) {
	rows, _ := laneABuild(next176SettingsData(), LaneAScreenDef{Num: 13}, "")
	joined := strings.Join(rows, "\n")
	// Enabled settings entry stays green with desc kept.
	if !strings.Contains(joined, "[OK] setting settings: toggle mouse - toggle the mouse") {
		t.Errorf("enabled settings row not [OK] with desc: %q", rows)
	}
	// Disabled settings entry is BLOCKED with reason named,
	// never green.
	found := ""
	for _, row := range rows {
		if strings.Contains(row, "settings: toggle verbose") {
			found = row
			break
		}
	}
	if found == "" {
		t.Fatalf("no row for disabled settings entry: %q", rows)
	}
	if strings.HasPrefix(found, "[OK]") {
		t.Errorf("disabled settings row rendered green: %q", found)
	}
	if !strings.HasPrefix(found, "[BLOCKED]") || !strings.Contains(found, "hunt running") {
		t.Errorf("disabled settings row not BLOCKED with reason named: %q", found)
	}
	// Non-settings palette entries do not leak onto frame 13.
	if strings.Contains(joined, "validate candidates") {
		t.Errorf("command entry leaked onto settings screen: %q", rows)
	}
}

func TestNext176SettingsSummaryAndButtonUnchanged(t *testing.T) {
	rows, buttons := laneABuild(next176SettingsData(), LaneAScreenDef{Num: 13}, "")
	joined := strings.Join(rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] mouse/animation/rate/telemetry prefs not read in shell") {
		t.Fatalf("prefs-not-read row changed: %q", rows)
	}
	found := false
	for _, b := range buttons {
		if b.Action == "nav.palette" && b.Enabled {
			found = true
		}
	}
	if !found {
		t.Fatalf("palette settings button lost/disabled: %+v", buttons)
	}
	// Disabled entry with no reason still names a reason.
	data := Lane2Data{Palette: []PaletteEntry{
		{Name: "settings-help", Title: "settings: show help", Desc: "show the help dialog", Category: "settings", Enabled: false},
	}}
	rows, _ = laneABuild(data, LaneAScreenDef{Num: 13}, "")
	joined = strings.Join(rows, "\n")
	if strings.Contains(joined, "[OK] setting") {
		t.Fatalf("reasonless disabled settings row rendered green: %q", rows)
	}
	if !strings.Contains(joined, "[BLOCKED] setting settings: show help - precondition unmet") {
		t.Fatalf("reasonless disabled settings row not BLOCKED with fallback reason: %q", rows)
	}
}
