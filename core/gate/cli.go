package gate

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// StdinIsTTY reports whether stdin is a character device (a real
// terminal). A gate with no TTY on stdin cannot be answered, so
// it denies by default (fail closed).
func StdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// CLIPrompter is the synchronous CLI inline prompt (DESIGN.md
// §4.3): it prints the gate card and waits on stdin for one of
// the four decisions. It implements the always-confirmation step
// itself: after the user picks "Allow always for this run" it
// asks "allow all <tool>/<effect> for this run? [y/N] " and only
// returns DecisionAllowAlways on an explicit yes — any other
// answer re-prompts the four decisions (the "always" is never
// stored on an unconfirmed yes). EOF or an unreadable line fails
// closed to Deny. The prompt never auto-allows.
func CLIPrompter(in io.Reader, out io.Writer) Prompter {
	r := bufio.NewReader(in)
	return func(card Card) (Decision, error) {
		for _, line := range card.Lines() {
			fmt.Fprintln(out, "gate: "+line)
		}
		for {
			fmt.Fprintln(out, "gate: [1] Allow once  [2] Allow always for this run  [3] Deny  [q] Deny + stop the run")
			fmt.Fprint(out, "gate: decide [1/2/3/q]: ")
			answer, err := r.ReadString('\n')
			if err != nil && strings.TrimSpace(answer) == "" {
				// EOF / closed stdin: fail closed, no prompt
				// loop — the gate cannot be answered.
				fmt.Fprintln(out, "gate denied: non-interactive (stdin closed)")
				return DecisionDeny, nil
			}
			switch strings.ToLower(strings.TrimSpace(answer)) {
			case "1", "once", "allow once":
				return DecisionAllowOnce, nil
			case "2", "always", "allow always":
				fmt.Fprint(out, "gate: "+card.AlwaysConfirmText())
				confirm, err := r.ReadString('\n')
				if err != nil && strings.TrimSpace(confirm) == "" {
					fmt.Fprintln(out, "gate denied: non-interactive (stdin closed)")
					return DecisionDeny, nil
				}
				switch strings.ToLower(strings.TrimSpace(confirm)) {
				case "y", "yes":
					return DecisionAllowAlways, nil
				default:
					// Not confirmed: re-prompt the four
					// decisions instead of silently
					// downgrading to "once".
					fmt.Fprintln(out, "gate: allow-always not confirmed — decide again")
					continue
				}
			case "3", "deny":
				return DecisionDeny, nil
			case "q", "quit", "stop", "deny-stop":
				return DecisionDenyStop, nil
			default:
				fmt.Fprintln(out, "gate: unrecognised answer — type 1, 2, 3, or q")
				continue
			}
		}
	}
}
