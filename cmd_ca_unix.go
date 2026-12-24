//go:build !windows

package main

// Non-Windows platform seams (wave3-W1): there is no single
// CurrentUser Root store to query/install into portably, so
// trust state is honestly "unknown" with manual instructions -
// never a claimed success.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func interactiveSession() (bool, string) {
	if !stdinIsTTY() {
		return false, "stdin is not a terminal (non-interactive session)"
	}
	return true, "interactive terminal"
}

func platformCATrustStatus(info caInfo) (trusted, known bool, detail string) {
	return false, false, "no portable trust-store query on " + runtime.GOOS
}

func platformCAInstall(info caInfo) error {
	return fmt.Errorf("automatic trust install is Windows-only; import %s into your browser/OS trust store manually (thumbprint %s)", info.PEMPath, info.Thumbprint)
}

func platformCARemove(info caInfo) error {
	return fmt.Errorf("automatic trust remove is Windows-only; remove thumbprint %s from your browser/OS trust store manually", info.Thumbprint)
}

// readSecretNoEcho disables terminal echo via stty when a TTY
// is attached; a pipe never echoes. The value is never printed.
func readSecretNoEcho(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	if stdinIsTTY() {
		off := exec.Command("stty", "-echo")
		off.Stdin = os.Stdin
		if err := off.Run(); err == nil {
			defer func() {
				on := exec.Command("stty", "echo")
				on.Stdin = os.Stdin
				_ = on.Run()
				fmt.Fprintln(os.Stdout)
			}()
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line), err
}
