package tui

// NEXT179 TUI audit: frame 58 (keyboard) rendered every
// DefaultKeymap binding [OK] on registry presence alone.
// Registry presence is not wired-in-this-shell: the shell
// key handler (screens_lane2.go) gives several of those keys
// a different job here (j = down, not jump mode; k = up, not
// Keys screen; q = back, not detach; g/G = row top/bottom,
// not log), some are live-hunt-only with an honest DEGRADED
// note when pressed (f/M/R/space), s has no shell action at
// all, and the dialog.* bindings only run while a dialog is
// open. The label is now bound to the actual wired scope:
// OK only where the key does the described job in this
// shell, DEGRADED with the real scope named otherwise.

import (
	"strings"
	"testing"
)

func next179BindingRow(t *testing.T, command string) string {
	t.Helper()
	st := LaneAState(Lane2Data{}, 58, 0, 0, "")
	for _, row := range st.Rows {
		if strings.Contains(row, "= "+command+" -") {
			return row
		}
	}
	t.Fatalf("frame 58 has no binding row for %s; rows=%q", command, st.Rows)
	return ""
}

func TestNext179LiveOnlyBindingsNotOKInShell(t *testing.T) {
	for _, cmd := range []string{
		"jump.mode", "keys.show", "sidebar.toggle",
		"verbose.filter", "markdown.toggle", "report.generate",
		"live.pause", "app.quit", "app.stop",
		"panel.next", "panel.prev", "log.top", "log.live",
	} {
		row := next179BindingRow(t, cmd)
		if strings.HasPrefix(row, "[OK]") {
			t.Errorf("%s green in shell though key does not do that job here: %q", cmd, row)
		}
		if !strings.HasPrefix(row, "[DEGRADED]") {
			t.Errorf("%s should be DEGRADED with scope named: %q", cmd, row)
		}
		if !strings.Contains(row, "live hunt") {
			t.Errorf("%s row should name live-hunt scope: %q", cmd, row)
		}
	}
}

func TestNext179DialogBindingsNotOKInShell(t *testing.T) {
	for _, cmd := range []string{
		"dialog.close", "dialog.confirm",
		"dialog.focus.next", "dialog.focus.prev",
		"dialog.focus.left", "dialog.focus.right",
	} {
		row := next179BindingRow(t, cmd)
		if strings.HasPrefix(row, "[OK]") {
			t.Errorf("%s green though it only runs with a dialog open: %q", cmd, row)
		}
		if !strings.HasPrefix(row, "[DEGRADED]") || !strings.Contains(row, "dialog") {
			t.Errorf("%s should be DEGRADED naming dialog scope: %q", cmd, row)
		}
	}
}

func TestNext179ShellWiredBindingsStayOK(t *testing.T) {
	for _, cmd := range []string{
		"help.show", "command.palette.show", "command.mode",
		"mouse.toggle", "verbose.toggle", "refresh",
		"selection.up", "selection.down",
		// selection.open removed NEXT180: enter on frame 58
		// runs the [enter] button, not the selected row.
		"selection.back",
	} {
		row := next179BindingRow(t, cmd)
		if !strings.HasPrefix(row, "[OK]") {
			t.Errorf("%s is wired in this shell as described, should stay OK: %q", cmd, row)
		}
	}
}

func TestNext179DifferentJobHereNamed(t *testing.T) {
	// The keys whose shell job differs must say so, so the
	// row never reads as "press j for jump mode" on frame 58.
	for cmd, want := range map[string]string{
		"jump.mode": "j moves down here",
		"keys.show": "k moves up here",
		"app.quit":  "q goes back here",
	} {
		row := next179BindingRow(t, cmd)
		if !strings.Contains(row, want) {
			t.Errorf("%s row should name shell job %q: %q", cmd, want, row)
		}
	}
}
