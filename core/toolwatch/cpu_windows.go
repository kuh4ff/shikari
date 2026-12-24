//go:build windows

package toolwatch

import (
	"syscall"
	"unsafe"
)

// CPUMillis returns total user+kernel CPU milliseconds
// for pid, or -1 when unavailable (process gone, access
// denied). It is the child-activity signal for the tool stall
// watchdog: a rate-limited scanner silent on stdout still
// accumulates timer CPU, a hung process accumulates none.
// Direct child only; grandchildren are not summed (named
// limit: output growth and the per-tool normal duration still
// govern those tools). Stdlib only, no new dependency.
var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess    = kernel32.NewProc("OpenProcess")
	procGetProcessTime = kernel32.NewProc("GetProcessTimes")
	procCloseHandle    = kernel32.NewProc("CloseHandle")
)

const processQueryLimitedInformation = 0x1000

type filetime struct {
	Low  uint32
	High uint32
}

func (f filetime) millis() int64 {
	// FILETIME is 100ns units since 1601; durations here are
	// CPU totals, so the epoch cancels.
	return int64(uint64(f.High)<<32|uint64(f.Low)) / 10000
}

func CPUMillis(pid int) int64 {
	if pid <= 0 {
		return -1
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return -1
	}
	defer procCloseHandle.Call(h)
	var creation, exit, kernel, user filetime
	r, _, _ := procGetProcessTime.Call(h,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return -1
	}
	return kernel.millis() + user.millis()
}
