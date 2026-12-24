package tui

import (
	"os"
	"path/filepath"
	"testing"
)

// TestExportRedesignFrames writes screenshot frames (raw ANSI)
// for user visual approval when SHIKARI_FRAMES_DIR is set.
// Normal test runs skip it.
func TestExportRedesignFrames(t *testing.T) {
	dir := os.Getenv("SHIKARI_FRAMES_DIR")
	if dir == "" {
		t.Skip("SHIKARI_FRAMES_DIR unset")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := t.TempDir()
	sdir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, sdir, "config/scope.yaml", "target: example.test\n")
	writeFile(t, sdir, "inventory.json", `{"target":"example.test","endpoints":[{"method":"GET","path":"/","url":"https://example.test/","params":[],"forms":[]}]}`)
	for _, size := range [][2]int{{80, 24}, {120, 36}, {160, 45}} {
		suffix := "-" + hitItoa(size[0]) + "x" + hitItoa(size[1]) + ".ansi.txt"
		m := NewSessionModel(base, "AI: OFF — no key. fallback: deterministic rule engine + lexical RAG.")
		m.width, m.height = size[0], size[1]
		write("session"+suffix, m.View().Content)
		m.overlay = "palette"
		write("session-palette"+suffix, m.View().Content)
		m.overlay = "theme"
		write("session-theme"+suffix, m.View().Content)
		m.overlay = "help-md"
		write("session-help-markdown"+suffix, m.View().Content)

		d := NewDashboardModel(fixtureDir(t))
		d.width, d.height = size[0], size[1]
		write("dashboard"+suffix, d.View().Content)
		if sel, ok := d.list.SelectedItem().(findingItem); ok {
			c := sel.c
			d.detail = &c
			d.detailStatus = sel.status
			write("dashboard-finding-markdown"+suffix, d.View().Content)
		}

		f := NewFrontendModel(fixtureDir(t))
		f.w, f.h = size[0], size[1]
		write("views-findings"+suffix, f.View().Content)
		f.tab = 3
		write("views-theme"+suffix, f.View().Content)

		l := NewLiveModel(fixtureDir(t), nil)
		l.width, l.height = size[0], size[1]
		write("live"+suffix, l.View().Content)
	}
}
