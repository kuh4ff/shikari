package tui

import (
	"fmt"
	"strings"
	"testing"
)

// Wave8 frontend: COLUMNS/LINES sizing, mono has no bold ANSI,
// matrix distinct counts + showing range + extras labelled.
func TestWave8FrontendFrameSize(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "24")
	if w, h := FrontendFrameSize(); w != 80 || h != 24 {
		t.Fatalf("size = %dx%d, want 80x24", w, h)
	}
	t.Setenv("COLUMNS", "9999")
	t.Setenv("LINES", "bogus")
	if w, h := FrontendFrameSize(); w != 100 || h != 32 {
		t.Fatalf("out-of-range size = %dx%d, want default 100x32", w, h)
	}
	frame := FrontendFramesText(t.TempDir(), 80, 24)
	if !strings.Contains(frame, "80x24") {
		t.Fatal("frames must carry the requested size")
	}
	for _, line := range strings.Split(frame, "\n") {
		if len([]rune(stripANSI(line))) > 80 {
			t.Fatalf("frame line overflows 80 cols: %q", stripANSI(line))
		}
	}
}

func TestWave8MonoNoBold(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	frame := FrontendFramesText(t.TempDir(), 100, 32)
	if strings.Contains(frame, "\x1b[1m") {
		t.Fatal("NO_COLOR frame still carries bold ESC[1m")
	}
	if strings.Contains(frame, "\x1b[") {
		t.Fatal("NO_COLOR frame still carries ANSI escapes")
	}
}

func TestWave8HunterMatrixDistinctAndRange(t *testing.T) {
	var cells []HunterCell
	for i := 1; i <= 60; i++ {
		cells = append(cells, HunterCell{ID: fmt.Sprintf("H%02d", i), Status: "not run"})
	}
	cells = append(cells, HunterCell{ID: "H01", Status: "done", Candidates: 2}) // duplicate row
	cells = append(cells, HunterCell{ID: "a01_access", Name: "extra module", Status: "done", Candidates: 1})
	out := stripANSI(RenderHunterMatrix(cells, 0, 100, 32))
	if !strings.Contains(out, "60 distinct hunters") {
		t.Fatalf("matrix header must count distinct hunters:\n%s", out)
	}
	if !strings.Contains(out, "+1 extra module") {
		t.Fatalf("matrix must label extras:\n%s", out)
	}
	if !strings.Contains(out, "showing 1-") || !strings.Contains(out, "of 61 rows") {
		t.Fatalf("matrix must show the visible range:\n%s", out)
	}
	if strings.Contains(out, "62 hunters") || strings.Contains(out, "133") {
		t.Fatalf("matrix total inflated:\n%s", out)
	}
}
