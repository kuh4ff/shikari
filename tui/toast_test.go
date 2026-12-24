// Batch 4 (cred-lane) tests — P6 toast queue.
package tui

import (
	"strings"
	"testing"
	"time"
)

func fakeClock(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

// Variants render distinctly: icon + word + feedback role.
// (Three toasts here: the queue shows at most 3 at once, so a
// fourth would overflow into "+N more" — covered separately.)
func TestToastVariantsDistinct(t *testing.T) {
	q := NewToastQueue()
	q.PushInfo("plain note")
	q.PushSuccess("saved")
	q.PushWarning("quota low", "", "")
	block, _ := q.Render(120, 40)
	plain := stripANSI(block)
	for _, want := range []string{"• plain note", "✓ saved", "! quota low"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("toast block must contain %q:\\n%s", want, plain)
		}
	}
	// Distinct variants render distinctly even with the same message.
	q2 := NewToastQueue()
	q2.Push(ToastInfo, "same", 0, "", "")
	info, _ := q2.Render(120, 40)
	q3 := NewToastQueue()
	q3.Push(ToastError, "same", 0, "", "")
	errBlock, _ := q3.Render(120, 40)
	if info == errBlock {
		t.Fatal("info and error toasts must render distinctly")
	}
}

// Beyond maxVisible (3) the queue shows "+N more".
func TestToastOverflowMore(t *testing.T) {
	q := NewToastQueue()
	for i := 0; i < 5; i++ {
		q.PushInfo("toast number")
	}
	visible, overflow := q.Visible()
	if len(visible) != 3 || overflow != 2 {
		t.Fatalf("5 toasts must show 3 + overflow 2, got %d + %d", len(visible), overflow)
	}
	block, _ := q.Render(120, 40)
	if !strings.Contains(stripANSI(block), "+2 more") {
		t.Fatalf("the block must show +2 more:\\n%s", stripANSI(block))
	}
	// The newest toast renders (newest first).
	if !strings.Contains(stripANSI(block), "toast number") {
		t.Fatal("the block must render toasts")
	}
}

// An action button renders on the toast and a click on it
// returns the action id and dismisses the toast.
func TestToastActionButton(t *testing.T) {
	q := NewToastQueue()
	id := q.PushWarning("WPScan key invalid", "Open keys", "open-keys")
	block, _ := q.Render(120, 40)
	if !strings.Contains(stripANSI(block), "[Open keys]") {
		t.Fatalf("the toast must show its action button:\\n%s", stripANSI(block))
	}
	bounds, ok := q.bounds[id]
	if !ok {
		t.Fatal("Render must record the toast's bounds")
	}
	action, consumed := q.HandleClick(bounds.X+2, bounds.Y)
	if !consumed || action != "open-keys" {
		t.Fatalf("clicking the toast must run its action, got (%q, %v)", action, consumed)
	}
	if q.Len() != 0 {
		t.Fatal("clicking a toast must dismiss it")
	}
	// A click on empty space is not consumed.
	if _, consumed := q.HandleClick(0, 0); consumed {
		t.Fatal("a click outside every toast must not be consumed")
	}
}

// Auto-dismiss: a toast expires after its duration; Tick
// reports the expired ids.
func TestToastAutoDismiss(t *testing.T) {
	now := time.Date(2026, 11, 27, 23, 0, 0, 0, time.UTC)
	q := NewToastQueue()
	q.SetNow(fakeClock(now))
	id := q.Push(ToastInfo, "short-lived", 5*time.Second, "", "")
	if expired := q.Tick(); len(expired) != 0 {
		t.Fatalf("nothing must expire before its duration, got %v", expired)
	}
	now = now.Add(6 * time.Second)
	q.SetNow(fakeClock(now))
	expired := q.Tick()
	if len(expired) != 1 || expired[0] != id {
		t.Fatalf("Tick must expire the due toast, got %v", expired)
	}
	if q.Len() != 0 {
		t.Fatal("the expired toast must leave the queue")
	}
}

// NextExpiry/TickCmd follow the queue's clock, and a paused
// toast never expires while hovered.
func TestToastPauseOnHover(t *testing.T) {
	now := time.Date(2026, 11, 27, 23, 0, 0, 0, time.UTC)
	q := NewToastQueue()
	q.SetNow(fakeClock(now))
	id := q.Push(ToastInfo, "read me slowly", 5*time.Second, "", "")
	if d, ok := q.NextExpiry(); !ok || d != 5*time.Second {
		t.Fatalf("NextExpiry must be 5s, got (%v, %v)", d, ok)
	}
	if q.TickCmd() == nil {
		t.Fatal("TickCmd must arm while a toast can expire")
	}
	// Render to record bounds, then hover the toast.
	q.Render(120, 40)
	bounds := q.bounds[id]
	q.HandleMotion(bounds.X+1, bounds.Y)
	// Advance past the original expiry: hovered, so it survives.
	now = now.Add(10 * time.Second)
	q.SetNow(fakeClock(now))
	if expired := q.Tick(); len(expired) != 0 {
		t.Fatalf("a hovered toast must not expire, got %v", expired)
	}
	if q.TickCmd() != nil {
		t.Fatal("TickCmd must not arm while every toast is paused")
	}
	// Move the mouse away: the remaining time resumes, then it expires.
	q.HandleMotion(0, 0)
	now = now.Add(6 * time.Second) // remaining was 5s
	q.SetNow(fakeClock(now))
	if expired := q.Tick(); len(expired) != 1 {
		t.Fatalf("the un-hovered toast must expire after its remaining time, got %v", expired)
	}
}

// An empty queue overlays nothing and arms no tick.
func TestToastQueueEmpty(t *testing.T) {
	q := NewToastQueue()
	if q.Len() != 0 {
		t.Fatal("a new queue must be empty")
	}
	if got := q.Overlay("base view", 120, 40); got != "base view" {
		t.Fatalf("an empty queue must not touch the base view, got %q", got)
	}
	if q.TickCmd() != nil {
		t.Fatal("an empty queue must arm no tick")
	}
	if _, overflow := q.Visible(); overflow != 0 {
		t.Fatal("an empty queue must have no overflow")
	}
}

// Overlay composites bottom-right without moving the base
// content: base lines above the toast block survive verbatim
// (modulo dimming), and the toast text appears at the bottom.
func TestToastOverlayPosition(t *testing.T) {
	q := NewToastQueue()
	q.PushSuccess("validate done")
	base := strings.Join([]string{"row0", "row1", "row2", "row3", "row4"}, "\n")
	out := stripANSI(q.Overlay(base, 40, 5))
	lines := strings.Split(out, "\n")
	if len(lines) != 5 {
		t.Fatalf("the overlay must keep the base height, got %d lines", len(lines))
	}
	if !strings.Contains(lines[0], "row0") {
		t.Fatalf("base lines above the toast must survive: %q", lines[0])
	}
	if !strings.Contains(lines[4], "validate done") {
		t.Fatalf("the toast must sit at the bottom-right: %q", lines[4])
	}
}
