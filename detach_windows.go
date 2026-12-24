//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// startDetached re-executes the scan as a background child that
// survives this process exiting (plan/81: q detaches the live
// screen, the scan keeps running). Windows: DETACHED_PROCESS +
// CREATE_NEW_PROCESS_GROUP so the child outlives the console
// session, with stdout/stderr appended to the scan log.
func startDetached(exe string, args []string, logPath string) error {
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.Command(exe, args...)
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.Stdin = nil
	// The child hunt waits (bounded) for this process to exit
	// and release the run lock instead of refusing to start
	// (wave2-T concurrent-run guard).
	cmd.Env = append(os.Environ(), "SHIKARI_RUN_LOCK_WAIT=60s")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		// Raw constants (syscall has no DETACHED_PROCESS /
		// CREATE_NEW_PROCESS_GROUP names): 0x8 detaches the
		// child from this console, 0x200 makes it a new
		// process group so Ctrl+C in the parent cannot kill it.
		CreationFlags: 0x00000008 | 0x00000200,
		HideWindow:    true,
	}
	return cmd.Start()
}
