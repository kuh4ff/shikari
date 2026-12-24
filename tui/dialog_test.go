// Batch 4 (cred-lane) tests — P1 dialog stack.
package tui

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// stubDialog is a minimal Dialog for stack tests. It records
// the keys and clicks it receives so routing is observable.
type stubDialog struct {
	title        string
	size         DialogSize
	dismissible  bool
	clickOutside bool
	closeSelf    bool
	keys         []string
	clicks       [][2]int
	motions      [][2]int
}

func (d *stubDialog) Title() string             { return d.title }
func (d *stubDialog) Size() DialogSize          { return d.size }
func (d *stubDialog) Dismissible() bool         { return d.dismissible }
func (d *stubDialog) CloseOnClickOutside() bool { return d.clickOutside }
func (d *stubDialog) OnClose() tea.Cmd          { return nil }
func (d *stubDialog) View(width, height int) string {
	layout := DialogLayout{Title: d.title, Body: []string{"stub body for " + d.title}}
	box, _ := layout.Render(width, height)
	return box
}
func (d *stubDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	if k, ok := msg.(tea.KeyPressMsg); ok {
		d.keys = append(d.keys, k.String())
	}
	if d.closeSelf {
		return nil, nil
	}
	return d, nil
}
func (d *stubDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	d.clicks = append(d.clicks, [2]int{x, y})
	return d, nil, true
}
func (d *stubDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	d.motions = append(d.motions, [2]int{x, y})
	return d, nil
}

func newStub(title string) *stubDialog {
	return &stubDialog{title: title, size: DialogMedium, dismissible: true, clickOutside: true}
}

// Push/Pop/Replace/Clear keep the stack and the saved focus
// in step.
func TestDialogStackPushPop(t *testing.T) {
	s := NewDialogStack()
	if !s.IsEmpty() || s.Len() != 0 || s.Top() != nil {
		t.Fatal("a new stack must be empty")
	}
	a, b := newStub("a"), newStub("b")
	s.Push(a, 1)
	s.Push(b, 2)
	if s.Len() != 2 || s.Top() != b {
		t.Fatal("Top must be the last pushed dialog")
	}
	d, saved, ok := s.Pop()
	if !ok || d != b || saved != 2 {
		t.Fatalf("Pop must return (b, 2), got (%v, %v, %v)", d, saved, ok)
	}
	old, ok := s.Replace(newStub("c"))
	if !ok || old != a {
		t.Fatalf("Replace must return the replaced dialog, got (%v, %v)", old, ok)
	}
	if s.Top().Title() != "c" {
		t.Fatal("Replace must leave the new dialog on top")
	}
	// Replace kept a's saved focus: popping c returns it.
	if _, saved, _ := s.Pop(); saved != 1 {
		t.Fatalf("Replace must keep the replaced dialog's saved focus, got %v", saved)
	}
	s.Push(newStub("d"), 3)
	if cleared := s.Clear(); len(cleared) != 1 || cleared[0].Title() != "d" {
		t.Fatalf("Clear must return the open dialogs, got %v", cleared)
	}
	if !s.IsEmpty() {
		t.Fatal("Clear must empty the stack")
	}
	if _, _, ok := s.Pop(); ok {
		t.Fatal("Pop on an empty stack must report false")
	}
}

// esc and ctrl+c close a dismissible dialog at the stack layer
// and never reach the dialog; a non-dismissible dialog keeps
// the key (a gate must be decided, not dismissed).
func TestDialogStackModalKeys(t *testing.T) {
	s := NewDialogStack()
	d := newStub("help")
	s.Push(d, 7)
	closed, saved, _ := s.Update(tea.KeyPressMsg{Text: "esc"})
	if closed != d || saved != 7 || !s.IsEmpty() {
		t.Fatal("esc must close a dismissible dialog and return its saved focus")
	}
	if len(d.keys) != 0 {
		t.Fatal("esc must not reach the dialog")
	}

	s.Push(d, 7)
	closed, _, _ = s.Update(tea.KeyPressMsg{Text: "ctrl+c"})
	if closed != d || !s.IsEmpty() {
		t.Fatal("ctrl+c must close a dismissible dialog at the modal layer")
	}

	nd := newStub("gate")
	nd.dismissible = false
	s.Push(nd, 9)
	closed, _, _ = s.Update(tea.KeyPressMsg{Text: "esc"})
	if closed != nil || s.Len() != 1 {
		t.Fatal("esc must not close a non-dismissible dialog")
	}
	if len(nd.keys) != 1 || nd.keys[0] != "esc" {
		t.Fatalf("a non-dismissible dialog must receive esc, got %v", nd.keys)
	}
	// Other keys route to the top dialog.
	closed, _, _ = s.Update(tea.KeyPressMsg{Text: "x"})
	if closed != nil || len(nd.keys) != 2 {
		t.Fatal("ordinary keys must route to the top dialog")
	}
}

// A dialog that returns nil from Update closes immediately,
// and DialogCloseMsg closes the top dialog the same way.
func TestDialogStackSelfClose(t *testing.T) {
	s := NewDialogStack()
	d := newStub("self")
	d.closeSelf = true
	s.Push(d, 4)
	closed, saved, _ := s.Update(tea.KeyPressMsg{Text: "x"})
	if closed != d || saved != 4 || !s.IsEmpty() {
		t.Fatal("a dialog returning nil from Update must close at once")
	}

	s.Push(newStub("async"), 5)
	closed, saved, _ = s.Update(DialogCloseMsg{})
	if closed == nil || closed.Title() != "async" || saved != 5 {
		t.Fatalf("DialogCloseMsg must close the top dialog, got (%v, %v)", closed, saved)
	}
}

// Click-outside-to-close: press outside + release with no drag
// closes; a drag between press and release (text selection)
// disarms the close; a click inside routes to the dialog.
func TestDialogStackClickOutside(t *testing.T) {
	s := NewDialogStack()
	s.SetSize(120, 40)
	d := newStub("help")
	s.Push(d, 0)
	rect, ok := s.Layout()
	if !ok {
		t.Fatal("Layout must report the open dialog's bounds")
	}
	if rect.X != 30 || rect.Width != 60 {
		t.Fatalf("a 60-col dialog must center at x=30 on 120 cols, got %+v", rect)
	}
	// Inside click: routed to the dialog, no close.
	closed, _, _ := s.HandleClick(rect.X+5, rect.Y+2)
	if closed != nil || len(d.clicks) != 1 {
		t.Fatalf("an inside click must route to the dialog, got closed=%v clicks=%v", closed, d.clicks)
	}
	if d.clicks[0][0] != 5 || d.clicks[0][1] != 2 {
		t.Fatalf("click coordinates must be dialog-local, got %v", d.clicks[0])
	}
	// Outside press + release: closes.
	closed, _, _ = s.HandleClick(0, 0)
	if closed != nil {
		t.Fatal("the press alone must not close the dialog")
	}
	closed, saved, _ := s.HandleRelease(0, 0)
	if closed != d || saved != 0 {
		t.Fatalf("press + release outside must close the dialog, got (%v, %v)", closed, saved)
	}

	// Outside press + drag + release: stays open (selection guard).
	s.Push(d, 0)
	s.HandleClick(0, 0)
	s.HandleMotion(10, 5, tea.MouseLeft)
	closed, _, _ = s.HandleRelease(10, 5)
	if closed != nil || s.Len() != 1 {
		t.Fatal("a drag between press and release must disarm the click-outside close")
	}
	// Motion with no button held is hover, not a drag.
	s.HandleClick(0, 0)
	s.HandleMotion(10, 5, tea.MouseNone)
	closed, _, _ = s.HandleRelease(10, 5)
	if closed != d {
		t.Fatal("button-free motion must not disarm the close")
	}
}

// Click-outside never closes a non-dismissible dialog, nor one
// that opts out of click-outside.
func TestDialogStackClickOutsideOptOut(t *testing.T) {
	s := NewDialogStack()
	s.SetSize(120, 40)
	nd := newStub("gate")
	nd.dismissible = false
	s.Push(nd, 0)
	s.HandleClick(0, 0)
	if closed, _, _ := s.HandleRelease(0, 0); closed != nil || s.Len() != 1 {
		t.Fatal("a non-dismissible dialog must survive click-outside")
	}
	s.Pop()
	nc := newStub("no-outside")
	nc.clickOutside = false
	s.Push(nc, 0)
	s.HandleClick(0, 0)
	if closed, _, _ := s.HandleRelease(0, 0); closed != nil || s.Len() != 1 {
		t.Fatal("a dialog with CloseOnClickOutside=false must survive click-outside")
	}
}

// Sizes 60/88/116 clamp to the terminal width (2-cell margin
// each side) and never collapse below the degenerate floor.
func TestDialogWidthResponsive(t *testing.T) {
	cases := []struct {
		size DialogSize
		term int
		want int
	}{
		{DialogMedium, 120, 60},
		{DialogLarge, 120, 88},
		{DialogXLarge, 120, 116},
		{DialogLarge, 60, 56},
		{DialogXLarge, 40, 36},
		{DialogMedium, 30, 26},
	}
	for _, c := range cases {
		if got := DialogWidth(c.size, c.term); got != c.want {
			t.Fatalf("DialogWidth(%d, %d) = %d, want %d", c.size, c.term, got, c.want)
		}
	}
}

// Render with no dialog returns the base untouched; with a
// dialog the base is dimmed behind the centered box.
func TestDialogStackRender(t *testing.T) {
	s := NewDialogStack()
	base := "line one\nline two"
	if got := s.Render(base, 120, 40); got != base {
		t.Fatalf("an empty stack must return the base unchanged, got %q", got)
	}
	s.Push(newStub("help"), 0)
	out := stripANSI(s.Render(base, 120, 40))
	if !strings.Contains(out, "help") || !strings.Contains(out, "stub body for help") {
		t.Fatalf("the rendered stack must contain the dialog:\\n%s", out)
	}
	if !strings.Contains(out, "line one") {
		t.Fatal("the base view must still show through behind the dialog")
	}
}

// Golden-frame test (P10 seed): the help dialog rendered from
// a fixture state at 120x40. The golden file holds the
// ANSI-stripped frame; regenerate it with
// SHIKARI_UPDATE_GOLDEN=1 go test ./tui/ -run TestHelpDialogGoldenFrame
func TestHelpDialogGoldenFrame(t *testing.T) {
	d := NewHelpDialog(DefaultKeymap())
	frame := stripANSI(d.View(int(DialogMedium), 0))
	// Every rendered line of the box is exactly the dialog width.
	for i, ln := range strings.Split(frame, "\n") {
		if w := len([]rune(ln)); w != int(DialogMedium) {
			t.Fatalf("golden frame line %d must be %d wide, got %d: %q", i, DialogMedium, w, ln)
		}
	}
	for _, want := range []string{
		"help — ? to close", "keys:", "mouse:", "buttons (footer):",
		":hunter H13", "ctrl+p", "Close", "esc",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("golden frame must contain %q:\\n%s", want, frame)
		}
	}
	const goldenPath = "testdata/help_dialog_golden.txt"
	if os.Getenv("SHIKARI_UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(frame+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("golden frame rewritten: %s", goldenPath)
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("golden file missing (%s) — run with SHIKARI_UPDATE_GOLDEN=1 once: %v", goldenPath, err)
	}
	if frame+"\n" != string(want) {
		t.Fatalf("help dialog frame differs from golden %s — diff the frame against the file (or re-run with SHIKARI_UPDATE_GOLDEN=1 if the change is intended):\n--- got ---\n%s\n--- want ---\n%s", goldenPath, frame, string(want))
	}
}

// The help dialog's Close button closes it by keyboard
// (Enter on the focused button) and by mouse click.
func TestHelpDialogCloseButton(t *testing.T) {
	d := NewHelpDialog(DefaultKeymap())
	d.View(int(DialogMedium), 0)
	// Enter activates the focused Close button.
	updated, _ := d.Update(tea.KeyPressMsg{Text: "enter"})
	if updated != nil {
		t.Fatal("Enter on the focused Close button must close help")
	}
	// Click on the Close button closes it too.
	d2 := NewHelpDialog(DefaultKeymap())
	d2.View(int(DialogMedium), 0)
	if len(d2.geom.Buttons) == 0 {
		t.Fatal("the help dialog must expose its Close button geometry")
	}
	rc := d2.geom.Buttons[0]
	updated, _, _ = d2.HandleClick(rc.X, rc.Y)
	if updated != nil {
		t.Fatalf("clicking Close at %+v must close help", rc)
	}
}
