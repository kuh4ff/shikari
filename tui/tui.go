package tui

import (
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"
)

// IsTTY reports whether stdout is a character device (a real
// terminal). Stdlib only.
func IsTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// RunSessionScreen runs the first screen: New session / past
// sessions / quit. On a non-TTY it prints the plain-text session
// summary (new session + old sessions list, with the honest AI
// probe line) and returns a "summary" choice — never the old
// dashboard dump. On a TTY the AI probe runs async so a slow
// gateway never blocks the start.
func RunSessionScreen(base string) (SessionChoice, error) {
	if !IsTTY() {
		fmt.Print(SessionSummaryText(base, ProbeAILine()))
		return SessionChoice{Kind: "summary"}, nil
	}
	m := NewSessionModel(base, AIProbingLine)
	p := tea.NewProgram(WrapObserver(m), ProgramOptions()...)
	final, err := p.Run()
	if err != nil {
		return SessionChoice{}, err
	}
	if fm, ok := UnwrapObserver(final).(SessionModel); ok {
		return fm.Choice(), nil
	}
	return SessionChoice{Kind: "quit"}, nil
}

// RunDashboard runs the interactive dashboard. On a non-TTY it
// prints the plain-text summary and returns nil (never hangs,
// never starts the alt screen).
func RunDashboard(dir string) error {
	if !IsTTY() {
		fmt.Print(PlainSummary(dir))
		return nil
	}
	p := tea.NewProgram(WrapObserver(NewDashboardModel(dir)), ProgramOptions()...)
	_, err := p.Run()
	return err
}

// RunLive runs the live scan screen over dir. doneCh, when
// non-nil, signals the end of the background scan (nil error =
// done). On a non-TTY it prints the AI probe line + the plain-text
// summary once and returns nil. It returns the run error delivered
// on doneCh, if any (the caller still shows the dashboard
// afterwards).
func RunLive(dir string, doneCh <-chan error) error {
	return RunLiveVerbose(dir, doneCh, false)
}

// RunLiveVerbose runs the live scan screen over dir. verbose
// starts it in full event-stream mode (plan/83 §11: `tui
// --verbose`, or the v key at runtime).
func RunLiveVerbose(dir string, doneCh <-chan error, verbose bool) error {
	if !IsTTY() {
		// Plan/82 #2: the scripted/non-TTY render shows the AI
		// line too — same synchronous probe the session screen
		// uses, so a piped live view is never silent about AI.
		fmt.Println(ProbeAILine())
		fmt.Print(PlainSummary(dir))
		return nil
	}
	m := NewLiveModelVerbose(dir, doneCh, verbose)
	p := tea.NewProgram(WrapObserver(m), ProgramOptions()...)
	final, err := p.Run()
	if err != nil {
		return err
	}
	if fm, ok := UnwrapObserver(final).(LiveModel); ok {
		return fm.RunErr()
	}
	return nil
}
