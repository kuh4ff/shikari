package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// diskFreeBytesAt reports free bytes available to this user on
// dir's volume (GetDiskFreeSpaceExW), for `shikari doctor`.
func diskFreeBytesAt(dir string) (uint64, error) {
	// NEXT32 fresh-HOME: measure nearest existing ancestor.
	dir = nearestExistingAncestor(dir)
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetDiskFreeSpaceExW")
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var freeAvail, total, totalFree uint64
	r, _, errno := proc.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r == 0 {
		return 0, fmt.Errorf("GetDiskFreeSpaceExW(%s): %v", dir, errno)
	}
	return freeAvail, nil
}
