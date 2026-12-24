//go:build !windows && !linux && !darwin

package runlock

import (
	"fmt"
	"os"
)

// Fallback for platforms without flock/LockFileEx in the stdlib
// surface used here: no OS lock is taken, so concurrent runs are not
// guarded. SHIKARI ships windows/linux/darwin; this file only keeps
// other GOOS builds compiling, and says so instead of faking a lock.
func tryLock(f *os.File) error {
	fmt.Fprintf(os.Stderr, "run lock: no OS file lock on this platform - concurrent hunts in one dir are NOT guarded\n")
	return nil
}

func unlock(f *os.File) {}

// pidAlive is conservative on lockless platforms: assume alive,
// so CleanupStale never deletes anything it cannot prove dead.
func pidAlive(pid int) bool { return pid > 0 }
