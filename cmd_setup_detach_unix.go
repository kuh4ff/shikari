//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// detachProcess puts a managed child in its own session so it
// survives the wizard/shell exiting.
func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func unixProcessAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
