//go:build !windows

package main

import "syscall"

// diskFreeBytesAt reports free bytes available to this user on
// dir's filesystem (statfs), for `shikari doctor`.
func diskFreeBytesAt(dir string) (uint64, error) {
	// NEXT32 fresh-HOME: measure nearest existing ancestor.
	dir = nearestExistingAncestor(dir)
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
