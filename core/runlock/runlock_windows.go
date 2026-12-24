//go:build windows

package runlock

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// tryLock takes a non-blocking exclusive byte-range lock on the whole
// file via LockFileEx. ERROR_LOCK_VIOLATION (33) means another
// process holds it.
func tryLock(f *os.File) error {
	var ol windows.Overlapped
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 0xFFFFFFFF, 0xFFFFFFFF, &ol)
	if err != nil {
		if err == windows.ERROR_LOCK_VIOLATION {
			return fmt.Errorf("%w (%s)", ErrHeld, f.Name())
		}
		return fmt.Errorf("run lock: %w", err)
	}
	return nil
}

func unlock(f *os.File) {
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 0xFFFFFFFF, 0xFFFFFFFF, &ol)
}

// pidAlive reports whether pid is a live process. A pid that
// cannot be opened because it does not exist is dead; any
// other open result (including access denied) is treated as
// alive - stale cleanup must never delete a live hunt's lock.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err != windows.ERROR_INVALID_PARAMETER
	}
	_ = windows.CloseHandle(h)
	return true
}
