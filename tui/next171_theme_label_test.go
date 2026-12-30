package tui

// NEXT171 TUI audit: frame 13 (settings/themes) rendered the
// active-theme row [OK] unconditionally — an empty snapshot
// theme fell back to the literal word "unknown" and still
// showed green ("[OK] active theme: unknown"), and any
// unrecognized snapshot value showed green too. Label now
// binds to a known theme: OK only for a real palette name
// (dark/light/colorblind/mono), DEGRADED with the reason
// named for empty/unknown/unrecognized (settings still runs,
// theme is cosmetic, so not BLOCKED).

import (
	"strings"
	"testing"
)

func next171ThemeRow(theme string) string {
	data := Lane2Data{}
	data.LaneA.Theme = theme
	rows, _ := laneABuild(data, LaneAScreenDef{Num: 13}, "")
	if len(rows) == 0 {
		return ""
	}
	return rows[0]
}

func TestNext171ThemeRowLabelTable(t *testing.T) {
	cases := []struct {
		name  string
		theme string
		want  string // label prefix
		why   string // named reason substring, "" = none required
	}{
		{"dark", "dark", "[OK]", "active theme: dark"},
		{"light", "light", "[OK]", "active theme: light"},
		{"colorblind", "colorblind", "[OK]", "active theme: colorblind"},
		{"mono", "mono", "[OK]", "active theme: mono"},
		{"case and space normalized", " Dark ", "[OK]", "active theme: dark"},
		{"empty", "", "[DEGRADED]", "unknown"},
		{"literal unknown", "unknown", "[DEGRADED]", "unknown"},
		{"unrecognized", "neon", "[DEGRADED]", "neon"},
	}
	for _, c := range cases {
		row := next171ThemeRow(c.theme)
		if !strings.HasPrefix(row, c.want) {
			t.Errorf("%s: row %q does not start with %s", c.name, row, c.want)
		}
		if c.why != "" && !strings.Contains(row, c.why) {
			t.Errorf("%s: row %q does not name %q", c.name, row, c.why)
		}
	}
}

func TestNext171UnknownThemeNeverGreen(t *testing.T) {
	for _, theme := range []string{"", "unknown", "neon"} {
		row := next171ThemeRow(theme)
		if strings.Contains(row, "[OK]") {
			t.Fatalf("theme %q rendered green: %q", theme, row)
		}
	}
	// The clean case keeps its OK and the mono-words detail.
	ok := next171ThemeRow("dark")
	if !strings.HasPrefix(ok, "[OK]") || !strings.Contains(ok, "mono keeps the same words") {
		t.Fatalf("known theme lost its OK/detail: %q", ok)
	}
}
