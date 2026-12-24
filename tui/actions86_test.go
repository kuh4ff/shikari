// Plan/86 Phase 4+5 tests — footer buttons, the shared command
// registry (`:` mode + ctrl+p palette), jump mode, help, the
// mouse toggle and the validate completion message. A button is
// either enabled (and does the thing) or disabled with a reason
// shown inline — never hidden, never a dead click.
package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// finishedModel is the fixture scan with the hunt marked
// finished, so Validate/Reject are reachable. findingSel picks
// the row the selection sits on (0 = EV-H01-001 CONFIRMED,
// 1 = EV-H01-001 candidate, 2 = EV-H05-001 candidate,
// 3 = EV-H05-001 rejected).
func finishedModel(t *testing.T, sel int) LiveModel {
	t.Helper()
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	m.finished = true
	m.findingSel = sel
	return m
}

// The footer buttons carry their disabled reason inline: a
// running hunt says so, a finished hunt with no selection says
// so, and a finished hunt with candidates enables Validate.
func TestFooterButtonsDisabledReasons(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	running := NewLiveModel(dir, nil)
	line := running.footerButtonsLine()
	for _, want := range []string{"[Validate: hunt running]", "[Reject: hunt running]"} {
		if !strings.Contains(line, want) {
			t.Fatalf("running hunt must show %q:\n%s", want, line)
		}
	}
	// Finished, selection on the CONFIRMED row: Validate is
	// enabled (candidates exist), Reject is not a candidate.
	m := finishedModel(t, 0)
	line = m.footerButtonsLine()
	if !strings.Contains(line, "[Validate]") || strings.Contains(line, "[Validate:") {
		t.Fatalf("finished hunt with candidates must enable Validate:\n%s", line)
	}
	if !strings.Contains(line, "[Reject: not a candidate]") {
		t.Fatalf("a CONFIRMED row must not be rejectable:\n%s", line)
	}
	if !strings.Contains(line, "[Export]") || !strings.Contains(line, "[Stop hunt]") {
		t.Fatalf("Export + Stop hunt are always enabled:\n%s", line)
	}
	// Finished, selection on a candidate: Reject is enabled.
	m = finishedModel(t, 2)
	line = m.footerButtonsLine()
	if !strings.Contains(line, "[Reject]") || strings.Contains(line, "[Reject:") {
		t.Fatalf("a selected candidate must enable Reject:\n%s", line)
	}
}

// Every button's recorded span points at exactly the button's
// text in the rendered line, so a click on the visible text
// hits the right action and nothing else.
func TestFooterButtonsLineSpans(t *testing.T) {
	m := finishedModel(t, 2)
	line := m.footerButtonsLine()
	if len(m.btnSpans) != 6 {
		t.Fatalf("want 6 button spans, got %d: %v", len(m.btnSpans), m.btnSpans)
	}
	for _, b := range m.footerButtons() {
		span, ok := m.btnSpans[b.label]
		if !ok {
			t.Fatalf("no span for %q", b.label)
		}
		if span[0] < 0 || span[1] > len(line) || span[0] >= span[1] {
			t.Fatalf("span for %q out of range %v (line %d chars)", b.label, span, len(line))
		}
		got := line[span[0]:span[1]]
		want := "[" + b.label + "]"
		if !b.enabled {
			want = "[" + b.label + ": " + b.reason + "]"
		}
		if got != want {
			t.Fatalf("span for %q is %q, want %q", b.label, got, want)
		}
	}
}

// Clicking [Export] writes export.json for the scan dir.
func TestClickFooterButtonExport(t *testing.T) {
	m := finishedModel(t, 2)
	line := m.footerButtonsLine()
	span := m.btnSpans["Export"]
	if cmd := m.clickFooterButton(span[0] + 1); cmd != nil {
		t.Fatalf("export is synchronous, want no cmd, got one")
	}
	if !strings.Contains(line, "[Export]") {
		t.Fatalf("Export must be enabled:\n%s", line)
	}
	data, err := os.ReadFile(filepath.Join(m.dir, "export.json"))
	if err != nil {
		t.Fatalf("export.json not written: %v", err)
	}
	var out struct {
		Target     string           `json:"target"`
		Confirmed  []CandidateAlias `json:"confirmed"`
		Candidates []CandidateAlias `json:"candidates"`
		Rejected   []RejectedEntry  `json:"rejected"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("export.json is not valid JSON: %v", err)
	}
	if out.Target != "example.test" || len(out.Confirmed) != 1 || len(out.Candidates) != 2 || len(out.Rejected) != 1 {
		t.Fatalf("export shape mismatch: %+v", out)
	}
	if !strings.Contains(m.lastAction, "exported to") {
		t.Fatalf("lastAction must name the export: %q", m.lastAction)
	}
}

// Clicking a disabled button does nothing — no file, no
// validation, no state change.
func TestClickFooterButtonDisabledNoop(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil) // hunt still running
	m.footerButtonsLine()
	span := m.btnSpans["Validate"]
	m.clickFooterButton(span[0] + 1)
	if m.validating {
		t.Fatal("a disabled Validate click must not start validation")
	}
	if _, err := os.Stat(filepath.Join(m.dir, "validate-tui.log")); !os.IsNotExist(err) {
		t.Fatal("a disabled Validate click must not spawn validate")
	}
}

// Unknown commands say so and name the closest match when
// there is one; they never fail silently.
func TestRunCommandUnknown(t *testing.T) {
	m := finishedModel(t, 2)
	m.runCommand("xyz", nil)
	if !strings.Contains(m.lastAction, "unknown command :xyz") || !strings.Contains(m.lastAction, ":help lists them") {
		t.Fatalf("unknown command must name itself + help: %q", m.lastAction)
	}
	m.runCommand("val", nil)
	if !strings.Contains(m.lastAction, "did you mean :validate") {
		t.Fatalf("a prefix must suggest the match: %q", m.lastAction)
	}
}

// :hunter opens the hunter inspector; the id is case-insensitive
// (H01, BC01) and an unknown id says so instead of opening.
func TestRunCommandHunter(t *testing.T) {
	m := finishedModel(t, 2)
	m.runCommand("hunter", []string{"h01"})
	if m.viewMode != modeHunter || m.inspectorHunter != "H01" {
		t.Fatalf("want hunter inspector H01, got mode %q hunter %q", m.viewMode, m.inspectorHunter)
	}
	if !strings.Contains(m.lastAction, "opened hunter H01") {
		t.Fatalf("lastAction must confirm the open: %q", m.lastAction)
	}
	m.runCommand("hunter", []string{"ZZZ"})
	if !strings.Contains(m.lastAction, "no hunter ZZZ in this run") {
		t.Fatalf("unknown hunter must say so: %q", m.lastAction)
	}
	m.runCommand("hunter", nil)
	if !strings.Contains(m.lastAction, "usage: :hunter <id>") {
		t.Fatalf("a bare :hunter must show usage: %q", m.lastAction)
	}
}

// Reject moves the selected candidate from candidates.json to
// rejected.json (canonical shape, reason "rejected from TUI")
// and refreshes the summary so the counts move immediately.
func TestRejectSelected(t *testing.T) {
	m := finishedModel(t, 1) // EV-H01-001, candidate row
	id, err := m.rejectSelected()
	if err != nil {
		t.Fatalf("rejectSelected: %v", err)
	}
	if id != "EV-H01-001" {
		t.Fatalf("want EV-H01-001, got %q", id)
	}
	data, err := os.ReadFile(filepath.Join(m.dir, "candidates.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cands []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &cands); err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].ID != "EV-H05-001" {
		t.Fatalf("candidates.json must keep only EV-H05-001: %+v", cands)
	}
	data, err = os.ReadFile(filepath.Join(m.dir, "rejected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rej []RejectedEntry
	if err := json.Unmarshal(data, &rej); err != nil {
		t.Fatal(err)
	}
	if len(rej) != 2 || rej[1].ID != "EV-H01-001" || rej[1].Reason != "rejected from TUI" {
		t.Fatalf("rejected.json must gain EV-H01-001 with the TUI reason: %+v", rej)
	}
	if m.sum.Candidates != 1 || m.sum.Rejected != 2 {
		t.Fatalf("summary must refresh: candidates=%d rejected=%d", m.sum.Candidates, m.sum.Rejected)
	}
	// A CONFIRMED row cannot be rejected.
	m2 := finishedModel(t, 0)
	if _, err := m2.rejectSelected(); err == nil {
		t.Fatal("rejecting a CONFIRMED row must fail")
	}
}

// Export writes the scan's three lists with the target and a
// timestamp, and never touches the scan's own files.
func TestExportFindings(t *testing.T) {
	m := finishedModel(t, 2)
	p, err := m.exportFindings()
	if err != nil {
		t.Fatalf("exportFindings: %v", err)
	}
	if p != filepath.Join(m.dir, "export.json") {
		t.Fatalf("want export.json in the scan dir, got %q", p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Target     string           `json:"target"`
		ExportedAt string           `json:"exported_at"`
		Confirmed  []CandidateAlias `json:"confirmed"`
		Candidates []CandidateAlias `json:"candidates"`
		Rejected   []RejectedEntry  `json:"rejected"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.Target != "example.test" || out.ExportedAt == "" || len(out.Confirmed) != 1 || len(out.Candidates) != 2 || len(out.Rejected) != 1 {
		t.Fatalf("export shape mismatch: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "candidates.json")); err != nil {
		t.Fatal("export must not touch candidates.json")
	}
}

// `m` toggles the mouse: off restores the terminal's native
// selection/copy-paste (the View stops setting a mouse mode),
// on brings the clicks back. The footer says which state it is.
func TestMouseToggleKey(t *testing.T) {
	m := finishedModel(t, 2)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "m"})
	m = updated.(LiveModel)
	if !m.mouseOff {
		t.Fatal("m must turn the mouse off")
	}
	if !strings.Contains(m.lastAction, "mouse off") {
		t.Fatalf("lastAction must say mouse off: %q", m.lastAction)
	}
	if !strings.Contains(m.footerLine(), "[mouse: off]") {
		t.Fatalf("the footer must show the mouse state:\n%s", m.footerLine())
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "m"})
	m = updated.(LiveModel)
	if m.mouseOff {
		t.Fatal("a second m must turn the mouse back on")
	}
}

// `?` opens the help dialog on the Batch-4 dialog stack
// (every key, mouse action, command and button in one place);
// `?` or esc closes it, and no other key leaks through while
// it is open. The 3-column live view keeps rendering behind
// the dialog. (Batch 4 migration of the old showHelp overlay:
// same title, same helpLines content, new host.)
func TestHelpOverlay(t *testing.T) {
	m := finishedModel(t, 2)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "?"})
	m = updated.(LiveModel)
	if m.dialogs.Len() != 1 {
		t.Fatal("? must open exactly one dialog")
	}
	top := m.dialogs.Top()
	if top == nil || top.Title() != "help — ? to close" {
		t.Fatalf("help title mismatch: %v", top)
	}
	joined := stripANSI(top.View(int(top.Size()), 0))
	for _, want := range []string{"keys:", "mouse:", "buttons (footer):", ":hunter H13", "ctrl+p", "Close"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("help must cover %q:\n%s", want, joined)
		}
	}
	// The 3-column live view still renders behind the dialog.
	view := stripANSI(m.View().Content)
	if !strings.Contains(view, "PHASES/TOOLS") {
		t.Fatal("the live view must keep rendering behind the help dialog")
	}
	if !strings.Contains(view, "help — ? to close") {
		t.Fatal("the dialog title must appear in the composed view")
	}
	// A navigation key must not leak through while help is open.
	focusBefore := m.focus
	updated, _ = m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	if m.dialogs.Len() != 1 || m.focus != focusBefore {
		t.Fatal("keys must not act while help is open")
	}
	// "?" closes the dialog too.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "?"})
	m = updated.(LiveModel)
	if m.dialogs.Len() != 0 {
		t.Fatal("? must close help")
	}
	// Reopen, then esc closes it and the saved focus returns.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "?"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if m.dialogs.Len() != 0 {
		t.Fatal("esc must close help")
	}
	if m.focus != focusBefore {
		t.Fatalf("closing help must restore the saved focus (want %d, got %d)", focusBefore, m.focus)
	}
}

// `j` opens jump mode; one letter jumps to that section, esc
// cancels, any other key cancels without jumping.
func TestJumpMode(t *testing.T) {
	m := finishedModel(t, 2)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "j"})
	m = updated.(LiveModel)
	if !m.jumpMode {
		t.Fatal("j must open jump mode")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "h"})
	m = updated.(LiveModel)
	if m.jumpMode {
		t.Fatal("a jump letter must close jump mode")
	}
	if m.focus != indexOf(focusSections, "hunters") {
		t.Fatalf("h must focus hunters, got focus %d", m.focus)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "j"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "x"})
	m = updated.(LiveModel)
	if m.jumpMode {
		t.Fatal("an unknown letter must cancel jump mode")
	}
	if m.focus != indexOf(focusSections, "hunters") {
		t.Fatal("an unknown letter must not move the focus")
	}
}

// `:` opens command mode; enter runs the typed command, esc
// cancels it. Typing flows through the text input.
func TestCmdModeRun(t *testing.T) {
	m := finishedModel(t, 2)
	updated, _ := m.Update(tea.KeyPressMsg{Text: ":"})
	m = updated.(LiveModel)
	if !m.cmdMode {
		t.Fatal(": must open command mode")
	}
	if !strings.HasPrefix(m.footerLine(), ":") {
		t.Fatalf("the footer must show the command input:\n%s", m.footerLine())
	}
	for _, r := range "hunter h01" {
		updated, _ = m.Update(tea.KeyPressMsg{Text: string(r)})
		m = updated.(LiveModel)
	}
	if m.cmdInput.Value() != "hunter h01" {
		t.Fatalf("typed text must reach the input, got %q", m.cmdInput.Value())
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	if m.cmdMode {
		t.Fatal("enter must close command mode")
	}
	if m.viewMode != modeHunter || m.inspectorHunter != "H01" {
		t.Fatalf("enter must run the command: mode %q hunter %q", m.viewMode, m.inspectorHunter)
	}
	// esc cancels without running.
	updated, _ = m.Update(tea.KeyPressMsg{Text: ":"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if m.cmdMode || m.cmdInput.Value() != "" {
		t.Fatal("esc must cancel command mode and clear the input")
	}
}

// The background `validate` reports back: success clears the
// validating flag and says so, failure says so (and names the log).
func TestValidateDoneMsg(t *testing.T) {
	m := finishedModel(t, 2)
	m.validating = true
	updated, _ := m.Update(validateDoneMsg{err: nil})
	m = updated.(LiveModel)
	if m.validating {
		t.Fatal("a clean validate must clear validating")
	}
	if !strings.Contains(m.lastAction, "validate done") {
		t.Fatalf("lastAction must confirm the validate: %q", m.lastAction)
	}
	m.validating = true
	updated, _ = m.Update(validateDoneMsg{err: fmt.Errorf("exit status 1")})
	m = updated.(LiveModel)
	if m.validating {
		t.Fatal("a failed validate must clear validating")
	}
	if !strings.Contains(m.lastAction, "validate failed") || !strings.Contains(m.lastAction, "validate-tui.log") {
		t.Fatalf("a failed validate must name the log: %q", m.lastAction)
	}
}

// The palette filters the shared registry by name + description;
// an empty filter lists every command.
func TestPaletteFilter(t *testing.T) {
	m := finishedModel(t, 2)
	m.paletteInput.SetValue("val")
	got := m.filteredPalette()
	if len(got) != 1 || got[0].name != "validate" {
		t.Fatalf("filter 'val' must match only validate, got %v", got)
	}
	m.paletteInput.SetValue("")
	if n := len(m.filteredPalette()); n != len(paletteCommands()) {
		t.Fatalf("an empty filter must list every command: %d vs %d", n, len(paletteCommands()))
	}
	m.paletteInput.SetValue("zzz-no-match")
	if n := len(m.filteredPalette()); n != 0 {
		t.Fatalf("a filter with no match must list nothing, got %d", n)
	}
}

// ctrl+p opens the palette; typing filters it, enter runs the
// selected command, esc closes it.
func TestPaletteKeys(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(false) // classic opt-out: inline palette (shell default is the dialog palette)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+p"})
	m = updated.(LiveModel)
	if !m.showPalette {
		t.Fatal("ctrl+p must open the palette")
	}
	g := liveLayout(m.width, m.height, m.sidebarOpen)
	title, _, lines := m.centerContent(g)
	if title != "command palette" {
		t.Fatalf("palette title mismatch: %q", title)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "validate") || !strings.Contains(joined, "export") {
		t.Fatalf("the palette must list the commands:\n%s", joined)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if m.showPalette {
		t.Fatal("esc must close the palette")
	}
}

// Copy proof records the proof on the model (so headless runs
// can assert it) and returns the OSC 52 command.
func TestCopyProofRecords(t *testing.T) {
	m := finishedModel(t, 1) // EV-H01-001, candidate row
	cmd := m.runCommand("copy", nil)
	if cmd == nil {
		t.Fatal("copy must return the OSC 52 command")
	}
	if m.lastCopied != "replay proof" {
		t.Fatalf("lastCopied must hold the proof, got %q", m.lastCopied)
	}
	if !strings.Contains(m.lastAction, "copied proof of EV-H01-001") {
		t.Fatalf("lastAction must name the finding: %q", m.lastAction)
	}
}
