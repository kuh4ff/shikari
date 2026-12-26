//go:build windows

package main

import (
	"os"
	"os/exec"
)

// reexecSelf on Windows: no execve, so run the updated binary
// with the same args/terminal and exit with its code. Only
// returns when the child could not start.
func reexecSelf(exe, latest string) error {
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "SHIKARI_UPDATE_POPUP_REEXECED="+latest)
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		return err
	}
	os.Exit(0)
	return nil
}
