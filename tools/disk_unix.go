//go:build !windows

package tools

import "syscall"

// diskFreeBytes reports the bytes available to unprivileged
// callers on dir's filesystem (unix: statfs).
func diskFreeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
