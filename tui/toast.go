// P6 toast queue (cred-lane DESIGN.md §7.3): queued toasts in
// the root model, lipgloss-rendered bottom-right, variants
// info/success/warning/error, auto-dismiss with duration,
// pause-on-hover via mouse position tracking, an action button
// (e.g. "Open keys"), and "+N more" when toasts are queued
// beyond the visible count.
//
// Feedback that does not steal focus or scroll the log away:
// toasts never take keyboard focus, and a toast click only
// dismisses it (or runs its action) — it never opens a dialog
// by itself.
package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// ToastVariant is a toast's kind. The icon + word + feedback
// role together carry the meaning — never colour alone.
type ToastVariant int

const (
	// ToastInfo is neutral feedback ("keys imported").
	ToastInfo ToastVariant = iota
	// ToastSuccess is a completed action ("WPScan key saved").
	ToastSuccess
	// ToastWarning is a degraded state ("quota exhausted").
	ToastWarning
	// ToastError is a failed action ("401 — invalid key").
	ToastError
)

// Label names the variant.
func (v ToastVariant) Label() string {
	switch v {
	case ToastSuccess:
		return "success"
	case ToastWarning:
		return "warning"
	case ToastError:
		return "error"
	default:
		return "info"
	}
}

// Icon is the variant's monospace-safe glyph (plan/86 §5 set).
func (v ToastVariant) Icon() string {
	switch v {
	case ToastSuccess:
		return "✓"
	case ToastWarning:
		return "!"
	case ToastError:
		return "✗"
	default:
		return "•"
	}
}

// style renders the toast's icon+label in its feedback role.
func (v ToastVariant) style() lipgloss.Style {
	switch v {
	case ToastSuccess:
		return DefaultTheme.FeedbackOK
	case ToastWarning:
		return DefaultTheme.FeedbackWarning
	case ToastError:
		return DefaultTheme.FeedbackError
	default:
		return DefaultTheme.FeedbackInfo
	}
}

// DefaultToastDuration is the auto-dismiss delay per variant.
func DefaultToastDuration(v ToastVariant) time.Duration {
	switch v {
	case ToastError:
		return 8 * time.Second
	case ToastWarning:
		return 6 * time.Second
	case ToastSuccess:
		return 5 * time.Second
	default:
		return 4 * time.Second
	}
}

// toastExpireMsg is delivered when the next toast expiry falls
// due. The host re-arms the queue's TickCmd after handling it.
type toastExpireMsg struct{}

// Toast is one queued toast. ExpiresAt is set on Push; a
// hovered toast pauses (paused + remaining) until the mouse
// leaves, so reading a toast never races its dismissal.
type Toast struct {
	ID          string
	Variant     ToastVariant
	Message     string
	Duration    time.Duration
	ActionLabel string
	ActionID    string
	ExpiresAt   time.Time
	paused      bool
	remaining   time.Duration
}

// ToastQueue is the queued-toast store. maxVisible caps how
// many render at once; the rest count as "+N more". now is
// injectable for tests (nil means time.Now).
type ToastQueue struct {
	toasts     []Toast
	maxVisible int
	now        func() time.Time
	hoverID    string
	bounds     map[string]Rect
	seq        int
}

// NewToastQueue returns an empty queue showing at most 3
// toasts at once.
func NewToastQueue() ToastQueue {
	return ToastQueue{maxVisible: 3, bounds: map[string]Rect{}}
}

// SetNow injects the clock (tests). Pass nil to restore time.Now.
func (q *ToastQueue) SetNow(fn func() time.Time) { q.now = fn }

func (q *ToastQueue) clock() time.Time {
	if q.now != nil {
		return q.now()
	}
	return time.Now()
}

// Push queues a toast and returns its id. A non-positive
// duration means the variant's default. The action (label + id)
// is optional; an empty ActionID means no action button.
func (q *ToastQueue) Push(variant ToastVariant, message string, duration time.Duration, actionLabel, actionID string) string {
	if duration <= 0 {
		duration = DefaultToastDuration(variant)
	}
	q.seq++
	id := fmt.Sprintf("toast-%d", q.seq)
	q.toasts = append(q.toasts, Toast{
		ID: id, Variant: variant, Message: message, Duration: duration,
		ActionLabel: actionLabel, ActionID: actionID,
		ExpiresAt: q.clock().Add(duration),
	})
	return id
}

// PushInfo queues an info toast.
func (q *ToastQueue) PushInfo(message string) string {
	return q.Push(ToastInfo, message, 0, "", "")
}

// PushSuccess queues a success toast.
func (q *ToastQueue) PushSuccess(message string) string {
	return q.Push(ToastSuccess, message, 0, "", "")
}

// PushWarning queues a warning toast, optionally with an action.
func (q *ToastQueue) PushWarning(message, actionLabel, actionID string) string {
	return q.Push(ToastWarning, message, 0, actionLabel, actionID)
}

// PushError queues an error toast, optionally with an action.
func (q *ToastQueue) PushError(message, actionLabel, actionID string) string {
	return q.Push(ToastError, message, 0, actionLabel, actionID)
}

// Len returns the number of queued toasts.
func (q *ToastQueue) Len() int { return len(q.toasts) }

// All returns the queued toasts in arrival order.
func (q *ToastQueue) All() []Toast {
	out := make([]Toast, len(q.toasts))
	copy(out, q.toasts)
	return out
}

// Visible returns the toasts that render plus the overflow
// count ("+N more" when N > 0). Newest first: the most recent
// toast is the one the user most likely needs to read.
func (q *ToastQueue) Visible() (visible []Toast, overflow int) {
	if len(q.toasts) <= q.maxVisible {
		visible = make([]Toast, len(q.toasts))
		for i, t := range q.toasts {
			visible[len(q.toasts)-1-i] = t
		}
		return visible, 0
	}
	overflow = len(q.toasts) - q.maxVisible
	visible = make([]Toast, q.maxVisible)
	for i := 0; i < q.maxVisible; i++ {
		visible[i] = q.toasts[len(q.toasts)-1-i]
	}
	return visible, overflow
}

// Dismiss removes a toast by id.
func (q *ToastQueue) Dismiss(id string) bool {
	for i, t := range q.toasts {
		if t.ID == id {
			q.toasts = append(q.toasts[:i], q.toasts[i+1:]...)
			delete(q.bounds, id)
			if q.hoverID == id {
				q.hoverID = ""
			}
			return true
		}
	}
	return false
}

// Tick expires due toasts (paused ones never expire) and
// returns the expired ids.
func (q *ToastQueue) Tick() []string {
	now := q.clock()
	var expired []string
	kept := q.toasts[:0]
	for _, t := range q.toasts {
		if !t.paused && !now.Before(t.ExpiresAt) {
			expired = append(expired, t.ID)
			delete(q.bounds, t.ID)
			if q.hoverID == t.ID {
				q.hoverID = ""
			}
			continue
		}
		kept = append(kept, t)
	}
	q.toasts = kept
	return expired
}

// NextExpiry returns the delay until the next unpaused toast
// expires (false when the queue is empty or all paused).
// The delay is measured against the queue's clock, so tests
// with an injected clock see deterministic values.
func (q *ToastQueue) NextExpiry() (time.Duration, bool) {
	now := q.clock()
	var best time.Duration
	found := false
	for _, t := range q.toasts {
		if t.paused {
			continue
		}
		d := t.ExpiresAt.Sub(now)
		if d < 0 {
			d = 0
		}
		if !found || d < best {
			best, found = d, true
		}
	}
	return best, found
}

// TickCmd returns the command that delivers a toastExpireMsg
// when the next toast falls due (nil when nothing can expire).
func (q *ToastQueue) TickCmd() tea.Cmd {
	d, ok := q.NextExpiry()
	if !ok {
		return nil
	}
	return tea.Tick(d, func(time.Time) tea.Msg { return toastExpireMsg{} })
}

// toastLines renders one toast as lines (already wrapped to
// width) plus its action hint. The first line carries the
// variant icon + message; the action, when present, rides on
// the same line as "[label]".
func (q *ToastQueue) toastLines(t Toast, width int) []string {
	text := t.Variant.Icon() + " " + t.Message
	if t.ActionLabel != "" {
		text += "  [" + t.ActionLabel + "]"
	}
	lines := wrapLine(text, width)
	styled := make([]string, len(lines))
	for i, ln := range lines {
		styled[i] = t.Variant.style().Render(ln)
	}
	return styled
}

// Render builds the toast block (bottom-right overlay content)
// at the given terminal size and records each visible toast's
// screen bounds for hover/click routing. It returns the block
// and its placed rect. An empty queue returns ("", zero Rect).
func (q *ToastQueue) Render(width, height int) (string, Rect) {
	return q.renderReserve(width, height, 0)
}

// renderReserve is Render with bottomReserve rows kept clear
// at the bottom edge (the live footer band lives there: a
// toast spliced over it mangled both texts at 140 cols,
// NEXT21 live journey).
func (q *ToastQueue) renderReserve(width, height, bottomReserve int) (string, Rect) {
	visible, overflow := q.Visible()
	if len(visible) == 0 && overflow == 0 {
		return "", Rect{}
	}
	blockW := 0
	if width > 8 {
		blockW = width - 4
	}
	if blockW > 60 {
		blockW = 60
	}
	if blockW < 10 {
		blockW = 10
	}
	// Lay out newest-first top-to-bottom: the block is built
	// bottom-up in screen terms (newest toast nearest the
	// bottom edge), so reverse the visible order for lines.
	var lines []string
	bounds := map[string]Rect{}
	// lines are appended top-down; the last visible toast is
	// the oldest, the first is the newest — render newest at
	// the bottom by iterating in reverse.
	ordered := make([]Toast, len(visible))
	for i, t := range visible {
		ordered[len(visible)-1-i] = t
	}
	for _, t := range ordered {
		tLines := q.toastLines(t, blockW-4)
		start := len(lines)
		for _, ln := range tLines {
			lines = append(lines, "  "+ln+"  ")
		}
		bounds[t.ID] = Rect{X: 0, Y: start, Width: blockW, Height: len(tLines)}
		lines = append(lines, "") // one blank line between toasts
	}
	if len(lines) > 0 {
		lines = lines[:len(lines)-1] // drop the trailing blank
	}
	if overflow > 0 {
		lines = append(lines, DefaultTheme.Muted.Render(fmt.Sprintf("+%d more", overflow)))
	}
	blockH := len(lines)
	x := width - blockW
	if x < 0 {
		x = 0
	}
	y := height - bottomReserve - blockH
	if y < 0 {
		y = 0
	}
	// Translate per-toast bounds into screen coordinates.
	for id, r := range bounds {
		r.X = x
		r.Y = y + r.Y
		bounds[id] = r
	}
	// Update the bounds map IN PLACE (never replace it): the
	// LiveModel renders through a value-receiver View, so a
	// replaced map would be lost with the View copy and toast
	// clicks/hover would never find a toast. Mutating the
	// shared map keeps the bounds visible to the stored model
	// (the same reason the footer buttons keep btnSpans in a
	// map). Batch 5 fix, recorded in the Batch 5 REPORT.
	if q.bounds == nil {
		q.bounds = map[string]Rect{}
	}
	for k := range q.bounds {
		delete(q.bounds, k)
	}
	for id, r := range bounds {
		q.bounds[id] = r
	}
	// Pad every line to the block width so the overlay splice
	// covers the block rectangle uniformly.
	for i, ln := range lines {
		if w := lipgloss.Width(ln); w < blockW {
			lines[i] = ln + strings.Repeat(" ", blockW-w)
		}
	}
	return strings.Join(lines, "\n"), Rect{X: x, Y: y, Width: blockW, Height: blockH}
}

// Overlay composites the toast block bottom-right over the base
// view. With no queued toasts it returns the base unchanged.
func (q *ToastQueue) Overlay(base string, width, height int) string {
	block, rect := q.Render(width, height)
	if block == "" {
		return base
	}
	return overlayAt(base, strings.Split(block, "\n"), rect.X, rect.Y, width, height)
}

// OverlayAboveFooter composites the toast block bottom-right
// but keeps the last row (the footer band) untouched, so the
// footer hints and the toast both stay readable.
func (q *ToastQueue) OverlayAboveFooter(base string, width, height int) string {
	block, rect := q.renderReserve(width, height, 1)
	if block == "" {
		return base
	}
	return overlayAt(base, strings.Split(block, "\n"), rect.X, rect.Y, width, height)
}

// HandleMotion updates pause-on-hover: the toast under the
// mouse freezes its remaining time; leaving it resumes the
// countdown from where it stopped. Toasts never expire while
// hovered.
func (q *ToastQueue) HandleMotion(x, y int) {
	now := q.clock()
	hovered := ""
	for id, r := range q.bounds {
		if r.Contains(x, y) {
			hovered = id
			break
		}
	}
	if hovered == q.hoverID {
		return
	}
	// Unpause the old hover.
	if q.hoverID != "" {
		for i := range q.toasts {
			if q.toasts[i].ID == q.hoverID && q.toasts[i].paused {
				q.toasts[i].ExpiresAt = now.Add(q.toasts[i].remaining)
				q.toasts[i].paused = false
			}
		}
	}
	q.hoverID = hovered
	// Pause the new hover. The remaining time is measured
	// against the queue's clock, not the wall clock, so tests
	// with an injected clock see deterministic values.
	if hovered != "" {
		for i := range q.toasts {
			if q.toasts[i].ID == hovered && !q.toasts[i].paused {
				q.toasts[i].remaining = q.toasts[i].ExpiresAt.Sub(now)
				if q.toasts[i].remaining < 0 {
					q.toasts[i].remaining = 0
				}
				q.toasts[i].paused = true
			}
		}
	}
}

// PeekClick reports what HandleClick would do at (x,y)
// without dismissing anything - the observer telemetry names
// the toast under a click before the model consumes it.
func (q *ToastQueue) PeekClick(x, y int) (actionID string, consumed bool) {
	for id, r := range q.bounds {
		if !r.Contains(x, y) {
			continue
		}
		for _, t := range q.toasts {
			if t.ID == id {
				return t.ActionID, true
			}
		}
		return "", true
	}
	return "", false
}

// HandleClick routes a click at terminal coordinates: a click
// on a toast's action runs it (returns the ActionID and
// dismisses the toast); a click on a toast body dismisses it.
// It returns the action id ("" when none) and whether the
// click was consumed.
func (q *ToastQueue) HandleClick(x, y int) (actionID string, consumed bool) {
	for id, r := range q.bounds {
		if !r.Contains(x, y) {
			continue
		}
		for _, t := range q.toasts {
			if t.ID == id {
				q.Dismiss(id)
				return t.ActionID, true
			}
		}
		return "", true
	}
	return "", false
}
