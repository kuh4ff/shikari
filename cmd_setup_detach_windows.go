//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// detachProcess makes a managed child survive the wizard/shell
// exiting (DETACHED_PROCESS + new process group, hidden).
func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x00000008 | 0x00000200,
		HideWindow:    true,
	}
}

func unixProcessAlive(pid int) bool { return false }
