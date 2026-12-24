//go:build linux || darwin

package runlock

import (
	"fmt"
	"os"
	"syscall"
)

// tryLock takes a non-blocking exclusive flock on the file.
// EWOULDBLOCK means another process holds it.
func tryLock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		if err == syscall.EWOULDBLOCK {
			return fmt.Errorf("%w (%s)", ErrHeld, f.Name())
		}
		return fmt.Errorf("run lock: %w", err)
	}
	return nil
}

func unlock(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// pidAlive reports whether pid is a live process (signal 0:
// ESRCH = dead, EPERM = alive but not ours).
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
