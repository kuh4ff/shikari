package tui

// Wave9 funnel visibility: per-tool in->parsed->deduped->
// in-scope->routed->hunted + orphan rate. Dead-end is WARN,
// never green. Pure rendering, unit-tested.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/discovery"
)

// RenderFunnelLines renders funnel rows for tool statuses that
// parsed records, sorted by orphan rate descending (worst first).
func RenderFunnelLines(statuses []discovery.ToolStatus) []string {
	var rows []discovery.ToolStatus
	for _, st := range statuses {
		if st.Funnel.Parsed > 0 {
			rows = append(rows, st)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Funnel.OrphanRate() > rows[j].Funnel.OrphanRate()
	})
	lines := []string{"tool funnel: in -> parsed -> deduped -> in-scope -> routed -> hunted (orphan)"}
	parsed, orphan := 0, 0
	for _, st := range rows {
		label := st.Feed
		if label == "" {
			label = discovery.ToolFeedLabel(st.Tool)
		}
		mark := "ok"
		if st.Funnel.DeadEnd() {
			mark = "WARN dead-end"
		} else if st.Funnel.OrphanRate() > 0.05 {
			mark = "WARN orphan>5%"
		}
		lines = append(lines, fmt.Sprintf("[%s] %s %s", label, st.Funnel.Line(st.Tool), mark))
		parsed += st.Funnel.Parsed
		orphan += st.Funnel.Orphaned
	}
	if parsed > 0 {
		lines = append(lines, fmt.Sprintf("orphan rate: %d/%d = %.0f%%", orphan, parsed, float64(orphan)/float64(parsed)*100))
	}
	return lines
}

// ToolFeedSuffix is the tools-screen honesty suffix.
func ToolFeedSuffix(name string) string {
	switch discovery.ToolFeedLabel(name) {
	case "MANUAL":
		return " [manual-only]"
	case "DEAD-END":
		return " [runs, does not feed hunt]"
	default:
		return " [feeds hunt]"
	}
}

var _ = strings.Join
