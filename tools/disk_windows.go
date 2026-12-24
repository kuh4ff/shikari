//go:build windows

package tools

import (
	"syscall"
	"unsafe"
)

// diskFreeBytes reports the bytes available to unprivileged
// callers on dir's filesystem (Windows: GetDiskFreeSpaceExW,
// lpFreeBytesAvailable — the same "available to caller" number
// statfs Bavail gives on unix). Implemented in plan/81: installs
// used to refuse on Windows because this check did not exist.
var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceEx = kernel32.NewProc("GetDiskFreeSpaceExW")
)

func diskFreeBytes(dir string) (uint64, error) {
	path, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	r, _, errno := procGetDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(path)),
		uintptr(unsafe.Pointer(&free)),
		0, 0)
	if r == 0 {
		if errno != nil {
			return 0, errno
		}
		return 0, syscall.EINVAL
	}
	return free, nil
}
