// TUI gate prompter (Resilience Phase A, DESIGN.md §6.1 A1):
// the fix for the 2026-11-29 stuck hunt.
//
// Root cause (proven from the session files + code): in TUI
// mode the gate's prompter was gate.CLIPrompter(os.Stdin,
// os.Stdout), but Bubble Tea owns stdin in TUI mode — the
// CLIPrompter's stdin read never completes, so the scan
// goroutine blocked forever on the arjun gate (main.go:2550)
// while the TUI kept ticking. Zero probes in 1.5 h.
//
// The fix: in TUI mode the gate's prompter is THIS hook. It
// sends a GatePromptMsg to the running LiveModel (via the
// registered *tea.Program) and blocks on a decision channel;
// the model opens the gate card dialog (tui/gate_dialog.go,
// reused — no new dialog) and the dialog's onDecide delivers
// the decision. The scan goroutine blocks, but on a channel
// the user can actually answer — never on stdin.
//
// Fail-closed: when no TUI program is registered (plain CLI,
// headless run, program not started), TUIPrompter returns nil
// and the gate's prompter stays nil — Consult denies without
// prompting (gate.go: `prompter == nil → Deny`), never hangs.
//
// The always-confirmation step (gate.go: a Prompter MUST
// implement it before returning DecisionAllowAlways) is done
// by the dialog itself: picking "Allow always" opens the
// in-dialog confirmation ("allow all <tool>/<effect> for this
// run? [y/N]") and the dialog returns AllowAlways only after
// the user confirms it there.
package tui

import (
	"fmt"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/gate"
)

// GatePromptMsg asks the running LiveModel to open a gate card
// dialog for one card. Reply is the decision channel: the
// dialog's onDecide sends exactly one decision on it (the
// channel is buffered, so the send never blocks the UI).
type GatePromptMsg struct {
	Card         gate.Card
	AllowSummary string
	Reply        chan<- gate.Decision
}

// gateSend is the current message sink for gate prompts: the
// registered program's Send, or a test override. Nil means
// "no TUI is running" — TUIPrompter returns nil (fail closed).
var (
	gateSendMu   sync.Mutex
	gateSend     func(tea.Msg)
	gateProg     *tea.Program
	testGateSend func(tea.Msg)
)

// RegisterGateProgram installs prog as the gate-prompt sink.
// Called by runWithLive once per TUI run, before the scan
// goroutine starts; ClearGateProgram removes it when the run
// ends. Only one program is ever registered at a time.
func RegisterGateProgram(prog *tea.Program) {
	gateSendMu.Lock()
	defer gateSendMu.Unlock()
	gateProg = prog
	if prog != nil {
		gateSend = prog.Send
	} else {
		gateSend = nil
	}
}

// ClearGateProgram removes the registration, but only when it
// is the program that registered (a stale clear from an older
// run must not drop a newer registration).
func ClearGateProgram(prog *tea.Program) {
	gateSendMu.Lock()
	defer gateSendMu.Unlock()
	if gateProg == prog {
		gateProg = nil
		gateSend = nil
	}
}

// SetTestGateSend installs a test-only message sink (mirrors
// the root package's testGatePrompter pattern): tests drive a
// LiveModel directly instead of a real *tea.Program.
// Production code never calls it.
func SetTestGateSend(send func(tea.Msg)) {
	gateSendMu.Lock()
	defer gateSendMu.Unlock()
	testGateSend = send
}

// ClearTestGateSend removes the test sink.
func ClearTestGateSend() {
	gateSendMu.Lock()
	defer gateSendMu.Unlock()
	testGateSend = nil
}

func currentGateSend() func(tea.Msg) {
	gateSendMu.Lock()
	defer gateSendMu.Unlock()
	if testGateSend != nil {
		return testGateSend
	}
	return gateSend
}

// TUIPrompter returns the TUI gate prompter, or nil when no
// TUI program is registered (fail closed — the caller must
// leave the gate's prompter nil so Consult denies).
func TUIPrompter() gate.Prompter {
	send := currentGateSend()
	if send == nil {
		return nil
	}
	return PrompterWithSend(send)
}

// PrompterWithSend builds a gate prompter over an arbitrary
// message sink (the registered program's Send in production;
// a test driver in tests). The prompter blocks until the user
// decides in the dialog — that block is the designed wait:
// the decision channel is answered by the TUI event loop,
// never by stdin.
//
// If the sink does not accept the card within 10 s (the
// program never started, or died), the prompter fails closed
// with Deny + an error instead of blocking forever: a gate
// that cannot be shown is a gate that denies.
// gatePromptMu serialises gate prompts process-wide: one card
// at a time, so a second consult queues instead of overwriting
// the first card's dialog state.
var gatePromptMu sync.Mutex

// GateReplyTimeout bounds the wait for a human decision. A
// dialog that never decides (program quit, stack cleared, user
// walked away) denies fail-closed instead of blocking the scan
// goroutine forever behind the stall-watchdog exemption.
var GateReplyTimeout = 15 * time.Minute

func PrompterWithSend(send func(tea.Msg)) gate.Prompter {
	return func(card gate.Card) (gate.Decision, error) {
		gatePromptMu.Lock()
		defer gatePromptMu.Unlock()
		reply := make(chan gate.Decision, 1)
		sent := make(chan struct{})
		go func() {
			send(GatePromptMsg{Card: card, Reply: reply})
			close(sent)
		}()
		select {
		case <-sent:
		case <-time.After(10 * time.Second):
			return gate.DecisionDeny, fmt.Errorf("tui gate: the live screen did not accept the gate card within 10s (fail closed — denied)")
		}
		select {
		case d, ok := <-reply:
			if !ok {
				return gate.DecisionDeny, fmt.Errorf("tui gate: the decision channel closed without a decision (fail closed — denied)")
			}
			return d, nil
		case <-time.After(GateReplyTimeout):
			return gate.DecisionDeny, fmt.Errorf("tui gate: no decision within %s (fail closed — denied)", GateReplyTimeout)
		}
	}
}
