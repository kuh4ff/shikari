package tui

import (
	"strings"
	"testing"

	"shikari/discovery"
)

func TestWave9FunnelRenderDeadEndVisible(t *testing.T) {
	lines := RenderFunnelLines([]discovery.ToolStatus{
		{Tool: "katana", Funnel: discovery.Funnel{Parsed: 10, Routed: 8, Orphaned: 2}},
		{Tool: "uncover", Funnel: discovery.Funnel{Parsed: 5, Routed: 0, Orphaned: 5}},
	})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "WARN dead-end") || !strings.Contains(joined, "orphan rate") {
		t.Fatalf("funnel lines missing dead-end/orphan:\n%s", joined)
	}
	if ToolFeedSuffix("gowitness") != " [manual-only]" {
		t.Fatal("manual label missing")
	}
}
