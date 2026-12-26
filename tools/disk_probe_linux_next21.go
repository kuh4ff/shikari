//go:build linux

package tools

import (
	"os"
	"syscall"
)

// reserveFile reserves n real blocks via fallocate(2): quota
// and filesystem-full both refuse it (EDQUOT/ENOSPC), unlike a
// sparse truncate which reserves nothing and proves nothing.
// Filesystems without fallocate return an error the caller
// names as probe-unavailable (statfs fallback, quota-blind).
func reserveFile(f *os.File, n int64) error {
	return syscall.Fallocate(int(f.Fd()), 0, 0, n)
}
