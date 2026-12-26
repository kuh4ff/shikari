package sessions

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Expiry prompting (plan/56 §6): when a live check comes back
// expired, the run stops for that cookie and the surface
// re-prompts for a fresh one — never proceeds with a dead session,
// never fakes a result. Each surface prompts in its own style;
// this file is the shared contract.

// ErrPromptNeeded is returned by a surface prompter when the
// surface cannot prompt here (non-interactive run, headless web
// request): the caller must surface ExpiredMessage instead of
// proceeding. It is a sentinel — compare with errors.Is.
type ErrPromptNeeded struct {
	Role string
}

func (e *ErrPromptNeeded) Error() string {
	return "session " + e.Role + " expired — re-prompt for a fresh cookie: " + ExpiredMessage(e.Role)
}

// ExpiredMessage is the one-line re-prompt instruction every
// surface shows for an expired session. It names the exact
// recovery command for the CLI; the TUI/web/IDE surfaces show
// their own prompt and this text as the fallback.
func ExpiredMessage(role string) string {
	return RecaptureMessage(role, "")
}

// RecaptureMessage is the exact re-capture step for an expired
// session (NEXT21). The old text named only the paste path:
// a browser-captured session's owner was sent to DevTools
// cookie-copying when the one-step fix is re-running capture
// (login + Enter, same role, same target). Capture first,
// paste fallback second, then the live-check that proves it.
func RecaptureMessage(role, target string) string {
	target = NormalizeTarget(target)
	if target != "" {
		return fmt.Sprintf("degraded: %s session expired - re-capture it: `shikari auth capture --role %s --target %s --own-account` (browser login + Enter, same own account), then `shikari auth test`; paste fallback: `shikari auth add --role %s --target %s --paste`", role, role, target, role, target)
	}
	return fmt.Sprintf("degraded: %s session expired - re-capture it: `shikari auth capture --role %s --target <host> --own-account` (browser login + Enter, same own account), then `shikari auth test`; paste fallback: `shikari auth add --role %s --paste`", role, role, role)
}

// Prompter is the per-surface expiry prompter: given an expired
// role it collects a fresh session for that role. Implementations
// must never echo the pasted value back, and must validate it
// through ParseSessionInput before returning.
type Prompter interface {
	// PromptForSession collects a fresh session for role. It
	// returns ErrPromptNeeded when the surface cannot prompt in
	// this context.
	PromptForSession(role string) (Session, error)
}

// CLIPrompter is the CLI prompter: it reads one paste from r
// (stdin in production) and parses it as that role's session.
// The pasted value is never printed. A TTY prompt line is
// written to w when w is non-nil (stdout in production); the
// paste itself is read, not echoed.
type CLIPrompter struct {
	In  io.Reader
	Out io.Writer
}

// PromptForSession implements Prompter for the CLI.
func (p *CLIPrompter) PromptForSession(role string) (Session, error) {
	if p.In == nil {
		return Session{}, &ErrPromptNeeded{Role: role}
	}
	if p.Out != nil {
		fmt.Fprintf(p.Out, "session %s expired — paste a fresh cookie for %s (Cookie header or JSON), then Enter + Ctrl-D:\n", role, role)
	}
	data, err := io.ReadAll(bufio.NewReader(p.In))
	if err != nil {
		return Session{}, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return Session{}, fmt.Errorf("no cookie pasted for %s — %s", role, ExpiredMessage(role))
	}
	sess, err := ParseSessionInput(data, role)
	if err != nil {
		return Session{}, fmt.Errorf("fresh cookie for %s rejected: %v", role, err)
	}
	return sess, nil
}
