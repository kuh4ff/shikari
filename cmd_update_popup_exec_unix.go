//go:build !windows

package main

import (
	"os"
	"syscall"
)

// reexecSelf replaces this process with the updated binary
// (same args, same terminal). Only returns on failure.
func reexecSelf(exe, latest string) error {
	env := append(os.Environ(), "SHIKARI_UPDATE_POPUP_REEXECED="+latest)
	return syscall.Exec(exe, os.Args, env)
}
