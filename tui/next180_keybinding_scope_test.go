package tui

// NEXT180 TUI audit (NEXT179 ka adhura verify poora karte hue):
// frame 58 par kuch binding rows ka scope text shell handler
// (screens_lane2.go) se mel nahi khata tha.
//   - selection.open [OK] "open the selected row" tha, par
//     frame 58 par enter registryKeyAction se [enter] button
//     (nav.graphs) chalata hai; selected row sirf hub/start
//     par khulti hai. OK jhootha-green tha.
//   - panel.next/prev DEGRADED text "runs on the live hunt
//     screen, not here" bolta tha, jabki tab/shift+tab shell
//     me tab/pane/screen cycle karta hai.
//   - app.stop DEGRADED text bhi "not here" bolta tha, jabki
//     ctrl+c shell ko quit karta hai (Update me sabse pehle).
// Label ab asal shell scope se bandha hai.

import (
	"strings"
	"testing"
)

func next180BindingRow(t *testing.T, command string) string {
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

func TestNext180SelectionOpenNotOKOnFrame58(t *testing.T) {
	row := next180BindingRow(t, "selection.open")
	if strings.HasPrefix(row, "[OK]") {
		t.Errorf("selection.open green on frame 58 though enter runs the [enter] button here: %q", row)
	}
	if !strings.HasPrefix(row, "[DEGRADED]") {
		t.Errorf("selection.open should be DEGRADED with scope named: %q", row)
	}
	if !strings.Contains(row, "[enter] button") {
		t.Errorf("selection.open row should name what enter does here: %q", row)
	}
}

func TestNext180PanelScopeNamesShellJob(t *testing.T) {
	for _, cmd := range []string{"panel.next", "panel.prev"} {
		row := next180BindingRow(t, cmd)
		if strings.Contains(row, "not here") {
			t.Errorf("%s claims tab does nothing here, shell cycles tab/pane/screen: %q", cmd, row)
		}
		if !strings.Contains(row, "cycles") {
			t.Errorf("%s row should name the shell tab job: %q", cmd, row)
		}
	}
}

func TestNext180AppStopNamesShellQuit(t *testing.T) {
	row := next180BindingRow(t, "app.stop")
	if strings.Contains(row, "not here") {
		t.Errorf("app.stop claims ctrl+c does nothing here, shell quits on ctrl+c: %q", row)
	}
	if !strings.Contains(row, "quits this shell") {
		t.Errorf("app.stop row should name the shell ctrl+c job: %q", row)
	}
}
