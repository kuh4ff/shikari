package tui

// NEXT174 TUI audit: frame 56 (search) rendered every command
// result row [OK] unconditionally — a PaletteEntry with
// Enabled=false and a DisabledReason (e.g. validate while the
// hunt runs) showed green "command :validate - ..." on the
// search screen although the palette screen renders the same
// entry [BLOCKED] with its reason. Label now binds to the
// actual Enabled state: OK only when enabled, disabled is
// BLOCKED with the (redacted) DisabledReason named, and a
// disabled entry with no reason says "precondition unmet"
// instead of inventing one. Row count/order and the +2 header
// offset searchTargets relies on are unchanged.

import (
	"strings"
	"testing"
)

func next174CommandRow(t *testing.T, rows []string, name string) string {
	t.Helper()
	for _, row := range rows {
		if strings.Contains(row, "command :"+name) {
			return row
		}
	}
	t.Fatalf("no command row for %q in %q", name, rows)
	return ""
}

func TestNext174SearchCommandRowLabelTable(t *testing.T) {
	data := Lane2Data{Palette: []PaletteEntry{
		{Name: "validate", Title: "validate", Desc: "re-prove candidates", Enabled: false, DisabledReason: "hunt running"},
		{Name: "reject", Title: "reject", Desc: "drop a candidate", Enabled: false},
		{Name: "help", Title: "help", Desc: "show help", Enabled: true},
	}}
	rows, _ := laneASearchBuild(data, "")

	disabled := next174CommandRow(t, rows, "validate")
	if !strings.HasPrefix(disabled, "[BLOCKED]") {
		t.Errorf("disabled command row %q does not start with [BLOCKED]", disabled)
	}
	if !strings.Contains(disabled, "hunt running") {
		t.Errorf("disabled command row %q does not name its DisabledReason", disabled)
	}
	if strings.Contains(disabled, "[OK]") {
		t.Errorf("disabled command row rendered green: %q", disabled)
	}

	noReason := next174CommandRow(t, rows, "reject")
	if !strings.HasPrefix(noReason, "[BLOCKED]") || !strings.Contains(noReason, "precondition unmet") {
		t.Errorf("disabled-without-reason row %q is not BLOCKED with precondition named", noReason)
	}

	enabled := next174CommandRow(t, rows, "help")
	if !strings.HasPrefix(enabled, "[OK]") || !strings.Contains(enabled, "show help") {
		t.Errorf("enabled command row lost its OK/desc: %q", enabled)
	}
}

func TestNext174DisabledMatchKeepsStructure(t *testing.T) {
	// A typed query matching only a disabled command: the query
	// row truthfully reports the match, the command row itself
	// is BLOCKED, results still start at header offset +2 and
	// the all-screens button stays enabled.
	data := Lane2Data{Palette: []PaletteEntry{
		{Name: "validate", Title: "validate", Desc: "re-prove candidates", Enabled: false, DisabledReason: "hunt running"},
	}}
	rows, buttons := laneASearchBuild(data, "validate")
	if !strings.HasPrefix(rows[0], "[OK]") || !strings.Contains(rows[0], "match") {
		t.Fatalf("matching query row changed: %q", rows[0])
	}
	if !strings.HasPrefix(rows[1], "[DEGRADED]") || !strings.Contains(rows[1], "loaded run") {
		t.Fatalf("scope header row changed: %q", rows[1])
	}
	row := next174CommandRow(t, rows, "validate")
	if !strings.HasPrefix(row, "[BLOCKED]") || !strings.Contains(row, "hunt running") {
		t.Fatalf("disabled matched command not BLOCKED with reason: %q", row)
	}
	foundButton := false
	for _, b := range buttons {
		if b.Action == "lanea.hub" && b.Enabled {
			foundButton = true
		}
	}
	if !foundButton {
		t.Fatalf("all-screens button lost: %v", buttons)
	}
}
