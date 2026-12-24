//go:build unix

package store

// killSelf aborts the process mid-flight without closing the store,
// like a kill -9. Unix version: SIGKILL. Windows version: abrupt
// exit without Close (no POSIX signals on Windows).
// See kill_self_windows_test.go.

import "syscall"

func killSelf() {
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGKILL)
}
