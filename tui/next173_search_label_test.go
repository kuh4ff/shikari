package tui

// NEXT173 TUI audit: frame 56 (search) rendered its query row
// [OK] unconditionally — on a no-match query the screen showed
// "[OK] query ..." above a "[BLOCKED] no screen or command
// matches" row, contradictory green+blocked on one screen, and
// an empty/blank query was green although no filter was typed.
// Label now binds to the actual match state: OK only when a
// typed query really matches, no-match is BLOCKED with the
// reason named in the query row itself, empty/blank is
// DEGRADED (no filter typed, everything listed). The two
// header rows stay first so searchTargets' +2 offset holds.

import (
	"strings"
	"testing"
)

func next173Search(query string) ([]string, []FooterAction) {
	return laneASearchBuild(Lane2Data{}, query)
}

func TestNext173SearchQueryRowLabelTable(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  string // label prefix of the query row
		why   string // named reason substring
	}{
		{"typed query with match", "doctor", "[OK]", "match"},
		{"typed query no match", "zzqqxxyy", "[BLOCKED]", "no screen or command matches"},
		{"empty query", "", "[DEGRADED]", "no filter"},
		{"blank query", "   ", "[DEGRADED]", "no filter"},
	}
	for _, c := range cases {
		rows, _ := next173Search(c.query)
		if len(rows) == 0 {
			t.Errorf("%s: no rows", c.name)
			continue
		}
		row := rows[0]
		if !strings.HasPrefix(row, c.want) {
			t.Errorf("%s: query row %q does not start with %s", c.name, row, c.want)
		}
		if !strings.Contains(row, c.why) {
			t.Errorf("%s: query row %q does not name %q", c.name, row, c.why)
		}
	}
}

func TestNext173NoMatchNeverGreenAndMatchKeepsStructure(t *testing.T) {
	// No-match: no green anywhere beside the BLOCKED row.
	rows, _ := next173Search("zzqqxxyy")
	for _, row := range rows {
		if strings.Contains(row, "[OK]") {
			t.Fatalf("no-match search rendered green: %q", row)
		}
	}
	foundBlocked := false
	for _, row := range rows {
		if strings.HasPrefix(row, "[BLOCKED]") && strings.Contains(row, "no screen or command matches") {
			foundBlocked = true
		}
	}
	if !foundBlocked {
		t.Fatalf("no-match search lost its BLOCKED row: %q", rows)
	}
	// Match: OK query row, scope note still second header row,
	// results start at offset +2, hub button still enabled.
	rows, buttons := next173Search("doctor")
	if !strings.HasPrefix(rows[0], "[OK]") {
		t.Fatalf("matching query lost its OK: %q", rows[0])
	}
	if !strings.HasPrefix(rows[1], "[DEGRADED]") || !strings.Contains(rows[1], "loaded run") {
		t.Fatalf("scope header row changed: %q", rows[1])
	}
	if len(rows) < 3 || !strings.HasPrefix(rows[2], "[OK] screen ") {
		t.Fatalf("results no longer start at header offset +2: %q", rows)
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
	// Empty query still lists destinations, just not green.
	rows, _ = next173Search("")
	if len(rows) < 3 || !strings.HasPrefix(rows[2], "[OK] screen ") {
		t.Fatalf("empty query stopped listing screens: %q", rows)
	}
}
