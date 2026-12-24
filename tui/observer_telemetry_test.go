package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestObserverTelemetryMasksSecretsAndLogsClick(t *testing.T) {
	log := filepath.Join(t.TempDir(), "tui-events.jsonl")
	t.Setenv("SHIKARI_OBSERVER_LOG", log)
	t.Cleanup(closeObserverLog)
	m := NewSessionModel(t.TempDir(), "")
	m.width, m.height = 120, 40
	_ = m.View() // register hit regions
	w := WrapObserver(m)
	// type a secret-ish string: no char may appear in the log
	for _, r := range "s3cr3t" {
		nm, _ := w.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		w = nm.(ObserverModel)
	}
	nm, _ := w.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	w = nm.(ObserverModel)
	// click first hit region if any
	if regs := observerHitsOf(w.Inner); regs != nil && regs.Len() > 0 {
		r := regs.Regions()[0]
		nm, _ = w.Update(tea.MouseClickMsg{X: r.Rect.X, Y: r.Rect.Y, Button: tea.MouseLeft})
		w = nm.(ObserverModel)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "s3cr3t") || strings.Contains(s, `"key":"s"`) {
		t.Fatalf("secret leaked into observer log:\n%s", s)
	}
	if !strings.Contains(s, "char(*)") || !strings.Contains(s, `"key":"enter"`) {
		t.Fatalf("masked char / enter missing:\n%s", s)
	}
	if !strings.Contains(s, `"kind":"click"`) {
		t.Fatalf("click missing:\n%s", s)
	}
	if _, ok := UnwrapObserver(w).(SessionModel); !ok {
		t.Fatal("unwrap failed")
	}
}
