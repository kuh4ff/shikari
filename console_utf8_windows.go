package main

// fix20261221 log encoding: SHIKARI prints UTF-8 but a default
// Windows console runs a legacy codepage, so hunt logs rendered
// as mojibake. Set console codepages to UTF-8 (65001) at start.
// Best-effort: redirected output has no console, calls fail and
// the byte stream is untouched.

import "syscall"

func init() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	setOut := kernel32.NewProc("SetConsoleOutputCP")
	setIn := kernel32.NewProc("SetConsoleCP")
	_, _, _ = setOut.Call(65001)
	_, _, _ = setIn.Call(65001)
}
