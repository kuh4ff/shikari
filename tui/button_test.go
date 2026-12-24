// Batch 4 (cred-lane) tests — P2 button component,
// DialogLayout, DialogFooter.
package tui

import (
	"strings"
	"testing"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The four button states render distinctly — a user can tell
// them apart without reading a manual.
func TestButtonFourStatesDistinct(t *testing.T) {
	renders := map[ButtonState]string{}
	for _, st := range []ButtonState{ButtonNormal, ButtonFocused, ButtonHovered, ButtonDisabled, ButtonLoading} {
		b := NewButton("Save", "save")
		b.State = st
		if st == ButtonDisabled {
			b.DisabledReason = "no key yet"
		}
		renders[st] = b.View()
	}
	seen := map[string]ButtonState{}
	for st, r := range renders {
		if prev, ok := seen[r]; ok {
			t.Fatalf("button states %s and %s render identically: %q", prev, st, r)
		}
		seen[r] = st
	}
	// The disabled render names its reason; the loading render
	// carries a spinner frame + the label.
	if !strings.Contains(stripANSI(renders[ButtonDisabled]), "no key yet") {
		t.Fatalf("a disabled button must show its reason: %q", renders[ButtonDisabled])
	}
	if !strings.Contains(stripANSI(renders[ButtonLoading]), "Save") {
		t.Fatalf("a loading button must keep its label: %q", renders[ButtonLoading])
	}
	if !strings.Contains(stripANSI(renders[ButtonFocused]), "Save") {
		t.Fatal("a focused button must keep its label")
	}
}

// A loading button animates: successive spinner ticks change
// the frame.
func TestButtonLoadingSpinnerAnimates(t *testing.T) {
	b := NewButton("Test & save", "save")
	cmd := b.SetLoading(true)
	if b.State != ButtonLoading {
		t.Fatal("SetLoading(true) must set the loading state")
	}
	if cmd == nil {
		t.Fatal("SetLoading(true) must return the spinner tick command")
	}
	frames := map[string]bool{}
	cur := b
	for i := 0; i < 6; i++ {
		frames[stripANSI(cur.View())] = true
		// Drive the spinner with a real tick message.
		nb, c := cur.Update(spinner.TickMsg{})
		cur = nb
		_ = c
	}
	if len(frames) < 2 {
		t.Fatalf("a loading button must animate across ticks, saw %d distinct frames", len(frames))
	}
	off := NewButton("Test & save", "save")
	off.SetLoading(true)
	off.SetLoading(false)
	if off.State != ButtonNormal {
		t.Fatalf("SetLoading(false) must return to normal, got %s", off.State)
	}
}

// Focus cycles with Left/Right/Tab and skips disabled buttons;
// Enter activates the focused button; a disabled button never
// activates by keyboard or by click.
func TestButtonRowFocusAndActivation(t *testing.T) {
	row := NewButtonRow(
		NewButton("Allow once", "once"),
		func() Button {
			b := NewButton("Allow always", "always")
			b.State = ButtonDisabled
			b.DisabledReason = "needs confirm"
			return b
		}(),
		NewButton("Deny", "deny"),
	)
	if row.Focused != 0 {
		t.Fatalf("focus must start on the first enabled button, got %d", row.Focused)
	}
	row, act, _ := row.Update(tea.KeyPressMsg{Text: "right"})
	if row.Focused != 2 || act != "" {
		t.Fatalf("Right must skip the disabled button to index 2, got focus=%d act=%q", row.Focused, act)
	}
	row, act, _ = row.Update(tea.KeyPressMsg{Text: "right"})
	if row.Focused != 0 {
		t.Fatalf("Right must wrap to the first enabled button, got %d", row.Focused)
	}
	row, act, _ = row.Update(tea.KeyPressMsg{Text: "left"})
	if row.Focused != 2 {
		t.Fatalf("Left must wrap to the last enabled button, got %d", row.Focused)
	}
	row, act, _ = row.Update(tea.KeyPressMsg{Text: "enter"})
	if act != "deny" {
		t.Fatalf("Enter must activate the focused button, got %q", act)
	}
	// Clicking the disabled button does nothing.
	_, rects := row.Render()
	row2, act, _ := row.HandleClick(rects[1].X + 1)
	if act != "" {
		t.Fatalf("clicking a disabled button must not activate, got %q", act)
	}
	// Clicking an enabled button activates it.
	_, act, _ = row2.HandleClick(rects[0].X + 1)
	if act != "once" {
		t.Fatalf("clicking an enabled button must activate it, got %q", act)
	}
	// A row of only disabled buttons has no focus and Enter is a no-op.
	dead := NewButtonRow(func() Button { b := NewButton("Nope", "nope"); b.State = ButtonDisabled; return b }())
	if dead.Focused != -1 {
		t.Fatalf("an all-disabled row must have no focus, got %d", dead.Focused)
	}
	if _, act, _ := dead.Update(tea.KeyPressMsg{Text: "enter"}); act != "" {
		t.Fatalf("Enter on an all-disabled row must not activate, got %q", act)
	}
}

// Hover follows the mouse; leaving the row clears it.
func TestButtonRowHover(t *testing.T) {
	row := NewButtonRow(NewButton("One", "one"), NewButton("Two", "two"))
	_, rects := row.Render()
	row.HandleMotion(rects[1].X + 1)
	if row.Hovered != 1 {
		t.Fatalf("hover must follow the mouse, got %d", row.Hovered)
	}
	if got := row.effectiveState(1); got != ButtonHovered {
		t.Fatalf("a hovered button must render hovered, got %s", got)
	}
	row.HandleMotion(-1)
	if row.Hovered != -1 {
		t.Fatal("moving off the row must clear the hover")
	}
}

// DialogLayout: the box is exactly the requested width, the
// body is inset and wrapped (never truncated), and the footer
// band carries the buttons with geometry for mouse routing.
func TestDialogLayoutGeometry(t *testing.T) {
	layout := DialogLayout{
		Title: "credentials — wpscan",
		Body: []string{
			"short line",
			"This is a very long informational line that must wrap onto the next row instead of being silently cut by the dialog border, because long lines wrap, never truncate.",
		},
		Footer: DialogFooter{
			Primary:   NewButtonRow(NewButton("Test & save", "save")),
			Secondary: NewButtonRow(NewButton("Cancel", "cancel")),
		},
	}
	box, geom := layout.Render(88, 0)
	lines := strings.Split(box, "\n")
	for i, ln := range lines {
		if w := lipgloss.Width(ln); w != 88 {
			t.Fatalf("layout line %d must be 88 wide, got %d: %q", i, w, ln)
		}
	}
	plain := stripANSI(box)
	if !strings.Contains(plain, "This is a very long informational line") {
		t.Fatal("the body must keep its long line")
	}
	// The long line wrapped: its tail appears on a later line,
	// not cut off mid-word.
	if !strings.Contains(plain, "never truncate.") {
		t.Fatalf("a wrapped body line must keep its tail:\\n%s", plain)
	}
	if geom.FooterRow < 0 {
		t.Fatal("the layout must report its footer row")
	}
	if len(geom.Buttons) != 2 {
		t.Fatalf("the layout must report both footer buttons, got %d", len(geom.Buttons))
	}
	footerLine := stripANSI(lines[geom.FooterRow])
	if !strings.Contains(footerLine, "Test & save") || !strings.Contains(footerLine, "Cancel") {
		t.Fatalf("the footer line must carry both buttons: %q", footerLine)
	}
	// The raised footer band's background (48;5;236) must run
	// the whole inner width, not just under the button text.
	if !strings.Contains(lines[geom.FooterRow], "48;5;236") {
		t.Fatalf("the footer band must carry the raised-band background: %q", lines[geom.FooterRow])
	}
	// Button rects sit on the footer row, inside the box.
	for _, rc := range geom.Buttons {
		if rc.Y != geom.FooterRow || rc.X < 1 || rc.X+rc.Width > 88 {
			t.Fatalf("button rect out of place: %+v", rc)
		}
	}
}

// A maxHeight cap drops body lines (with a "… more" note)
// and keeps the header and footer band visible — a short
// terminal must never hide a dialog's Close button.
func TestDialogLayoutMaxHeightKeepsFooter(t *testing.T) {
	body := []string{"one", "two", "three", "four", "five", "six", "seven", "eight"}
	layout := DialogLayout{
		Title:  "tall dialog",
		Body:   body,
		Footer: DialogFooter{Primary: NewButtonRow(NewButton("Close", "close"))},
	}
	box, geom := layout.Render(60, 10)
	lines := strings.Split(box, "\n")
	if len(lines) != 10 {
		t.Fatalf("a capped layout must be exactly maxHeight lines, got %d:\\n%s", len(lines), box)
	}
	plain := stripANSI(box)
	if !strings.Contains(plain, "Close") {
		t.Fatalf("the footer must survive the cap:\\n%s", plain)
	}
	if !strings.Contains(plain, "more line(s)") {
		t.Fatalf("the cap must say lines were dropped:\\n%s", plain)
	}
	if geom.FooterRow != len(lines)-2 {
		t.Fatalf("the footer band must be the second-to-last line, got row %d of %d", geom.FooterRow, len(lines))
	}
}

// DialogFooter resolves key hints from the keymap registry —
// the hint is never hardcoded on the button.
func TestDialogFooterHintsFromKeymap(t *testing.T) {
	km := DefaultKeymap()
	footer := DialogFooter{
		Primary:   NewButtonRow(NewButton("Test & save", "save")),
		Secondary: NewButtonRow(NewButton("Cancel", "cancel")),
		Keymap:    km,
		HintCommands: map[string]CommandID{
			"save":   CmdDialogConfirm,
			"cancel": CmdDialogClose,
		},
	}
	footer.ResolveHints()
	if footer.Primary.Buttons[0].Hint != "enter" {
		t.Fatalf("save hint must resolve to enter, got %q", footer.Primary.Buttons[0].Hint)
	}
	if footer.Secondary.Buttons[0].Hint != "esc" {
		t.Fatalf("cancel hint must resolve to esc, got %q", footer.Secondary.Buttons[0].Hint)
	}
	// Disabling the command clears the hint (no stale hint).
	if err := km.Set(CmdDialogClose, "none"); err != nil {
		t.Fatal(err)
	}
	footer.ResolveHints()
	if footer.Secondary.Buttons[0].Hint != "" {
		t.Fatalf("a disabled command must leave no hint, got %q", footer.Secondary.Buttons[0].Hint)
	}
	// The rendered footer shows the hints.
	footer.Keymap = DefaultKeymap()
	footer.ResolveHints()
	line, _ := footer.Render(60)
	if !strings.Contains(stripANSI(line), "esc") {
		t.Fatalf("the rendered footer must show the resolved hint: %q", stripANSI(line))
	}
}
