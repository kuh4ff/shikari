package tui

// NEXT169 TUI audit: the registry-accounting header rendered
// [OK] unless no-record/failed rows existed — blocked,
// timeout, degraded-empty and skipped coverage, unknown
// statuses (hidden from the counts entirely) and an empty row
// set all showed green. Label now binds to every row status.

import (
	"strings"
	"testing"
)

func next169Projection(statuses ...string) AccountingProjection {
	p := AccountingProjection{Present: true, Counts: map[string]int{}}
	for i, st := range statuses {
		kind := "tool"
		if i%2 == 1 {
			kind = "hunter"
		}
		p.Rows = append(p.Rows, accountingRow{
			ID: st, Kind: kind, Status: st, Reason: "r",
		})
		p.Counts[st]++
		if kind == "tool" {
			p.Tools++
		} else {
			p.Hunters++
		}
	}
	return p
}

func TestNext169AccountingHeaderLabelTable(t *testing.T) {
	cases := []struct {
		name     string
		statuses []string
		want     HonestLabel
	}{
		{"all ran", []string{"ran", "ran"}, LabelOK},
		{"ran plus not-applicable honest-final", []string{"ran", "not-applicable"}, LabelOK},
		{"blocked only", []string{"blocked"}, LabelDegraded},
		{"timeout beside ran", []string{"ran", "timeout"}, LabelDegraded},
		{"degraded-empty beside ran", []string{"ran", "degraded-empty"}, LabelDegraded},
		{"skipped beside ran", []string{"ran", "skipped"}, LabelDegraded},
		{"failed beside ran", []string{"ran", "failed"}, LabelDegraded},
		{"no-record beside ran", []string{"ran", "no-record"}, LabelDegraded},
		{"unknown status beside ran", []string{"ran", "mystery"}, LabelDegraded},
		{"empty rows", nil, LabelDegraded},
	}
	for _, tc := range cases {
		p := next169Projection(tc.statuses...)
		if got, _ := p.accountingHeaderLabel(); got != tc.want {
			t.Errorf("%s: label %s, want %s", tc.name, got, tc.want)
		}
		header := p.AccountingLines(12)[0]
		if !strings.HasPrefix(header, "["+string(tc.want)+"]") {
			t.Errorf("%s: header %q does not start with [%s]", tc.name, header, tc.want)
		}
	}
}

func TestNext169AccountingBlockedNotGreenAndUnknownCounted(t *testing.T) {
	p := next169Projection("ran", "blocked", "blocked", "mystery")
	header := p.AccountingLines(12)[0]
	if strings.HasPrefix(header, "[OK]") {
		t.Fatalf("blocked+unknown coverage rendered green: %q", header)
	}
	for _, sub := range []string{
		"4 rows distinct", "blocked 2", `unknown-status "mystery" 1`,
		"not clean: blocked 2",
	} {
		if !strings.Contains(header, sub) {
			t.Errorf("header missing %q: %q", sub, header)
		}
	}
	// Clean coverage stays OK with no not-clean suffix.
	clean := next169Projection("ran", "not-applicable").AccountingLines(12)[0]
	if !strings.HasPrefix(clean, "[OK]") || strings.Contains(clean, "not clean") {
		t.Errorf("clean header changed: %q", clean)
	}
	// Missing file still BLOCKED, never zero.
	missing := AccountingProjection{}.AccountingLines(12)[0]
	if !strings.HasPrefix(missing, "[BLOCKED]") {
		t.Errorf("missing accounting header: %q", missing)
	}
}
