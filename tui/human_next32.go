package tui

// NEXT32 human-fails lane: q-detach transition frame, host
// detach heartbeat, welcome checking progress. (Palette,
// target, install and picker fixes live with their screens.)

import (
	"fmt"
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// detachTransitionDelay bounds how long the named detaching
// frame stays up before the program quits: long enough to
// replace the stale live frame (NEXT32 human FAIL 5: q, then
// 2s of stale IDOR/OAST log spray before the main menu),
// short enough to never feel stuck. A second q quits at once.
const detachTransitionDelay = 180 * time.Millisecond

// beginDetach is the q / :quit path. Semantics unchanged
// (verified in cmd_tui.go runWithLive): unfinished hunt =
// detach, the scan keeps running as a detached child and is
// resumable from the session screen; finished hunt = results
// dashboard, never a detached re-run. The wording matches
// exactly that. The frame replaces the whole live view, so
// no stale log line can spray after q.
func (m *LiveModel) beginDetach() tea.Cmd {
	if m.detaching {
		return tea.Quit // second q: leave immediately
	}
	m.detaching = true
	m.quit = true
	if !m.finished {
		m.detach = true
	}
	return tea.Tick(detachTransitionDelay, func(time.Time) tea.Msg { return tea.QuitMsg{} })
}

// detachFrame renders the full-screen transition. It carries
// no log tail, no findings, nothing stale.
func (m LiveModel) detachFrame() string {
	w, h := m.width, m.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	var lines []string
	if m.finished {
		lines = []string{
			"SHIKARI - hunt finished",
			"",
			"Opening results dashboard...",
			"Nothing is re-run; the report bundle on disk is final.",
		}
	} else {
		lines = []string{
			"SHIKARI - detaching",
			"",
			"Detaching from the live hunt - the scan keeps running in the background.",
			"Resume it from the session screen (shikari tui). Nothing was stopped.",
			"Returning to the main menu...",
		}
	}
	for i, ln := range lines {
		lines[i] = truncate(ln, w)
	}
	for len(lines) < h {
		lines = append(lines, "")
	}
	return strings.Join(lines[:h], "\n")
}

// DetachWaitHeartbeat waits up to bound for done, writing a
// named transition line to w immediately (clearing the stale
// alt-screen scrollback the user was left staring at) and an
// elapsed heartbeat each second until done or the bound.
// Returns true when done arrived inside the bound. The host
// (cmd_tui.go runWithLive) owns the actual detach/stop; this
// only makes the bounded wait visible and named.
func DetachWaitHeartbeat(w io.Writer, done <-chan error, bound time.Duration, label string) bool {
	fmt.Fprintf(w, "\x1b[2J\x1b[HSHIKARI - %s\n", label)
	start := time.Now()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return true
		case <-timer.C:
			return false
		case <-ticker.C:
			fmt.Fprintf(w, "still %s... %ds elapsed (bound %ds)\n",
				label, int(time.Since(start).Seconds()), int(bound.Seconds()))
		}
	}
}

// WelcomeProgress renders the welcome/readiness checking
// state (NEXT32 named gap: first ~1.5s was a blank frame
// while readiness checks ran with no spinner/checking sign).
// Start prints the immediate first frame; Step names each
// check as it completes (real progress, no invented %);
// Done clears the line and names the elapsed time. TTY only:
// the caller gates on IsTTY so plain output stays plain.
type WelcomeProgress struct {
	w     io.Writer
	start time.Time
	steps int
}

// NewWelcomeProgress builds a progress renderer writing to w.
func NewWelcomeProgress(w io.Writer) *WelcomeProgress {
	return &WelcomeProgress{w: w, start: time.Now()}
}

// WelcomeCheckingFrame is the immediate first frame text.
func WelcomeCheckingFrame() string {
	return "SHIKARI - checking readiness (setup, scope, CA, Chrome, OAST, keys, tools, disk, PATH) - local checks only, nothing scanned yet"
}

// Start prints the checking frame before any check runs.
func (p *WelcomeProgress) Start() {
	fmt.Fprintln(p.w, WelcomeCheckingFrame())
}

// Step names one completed check with its running count and
// elapsed time, rewriting the progress line in place.
func (p *WelcomeProgress) Step(name string) {
	p.steps++
	fmt.Fprintf(p.w, "\rchecking... [%d] %s done (%dms)   ",
		p.steps, name, time.Since(p.start).Milliseconds())
}

// Done finishes the progress line with the total elapsed.
func (p *WelcomeProgress) Done() {
	fmt.Fprintf(p.w, "\rchecking done: %d check(s) in %dms - opening welcome   \n",
		p.steps, time.Since(p.start).Milliseconds())
}
