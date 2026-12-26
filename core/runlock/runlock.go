// Package runlock is the concurrent-run guard for a scan directory
// (wave2-T robustness): two hunts writing the same run dir interleave
// checkpoints.jsonl appends and candidates.json rewrites, corrupting
// both. Acquire takes an OS-level exclusive lock on
// <dir>/.shikari-run.lock for the hunt's lifetime.
//
// The lock is held by the OS, not by the file's existence: if the
// process dies (Ctrl+C, crash, power loss) the OS releases it, so a
// stale lock file never blocks the next hunt.
//
// Cleanup (lane C, 23 Dec 2026 user hunt): a finished hunt left
// .shikari-run.lock + .running behind for hours (TUI finished
// screen stayed open), so the session list kept saying "running".
// Release now removes the lock file it owns, and CleanupStale
// removes leftovers when the holder pid is dead AND the run is
// proven finished (run-manifest.json finished=true, or a
// stop.json record). The unlink race the old keep-forever design
// feared - a waiter locking an unlinked inode while a third
// process creates a fresh file - cannot produce two ACTIVE
// hunts here: Release runs only after the hunt's writes are
// done, removal happens only while the file still names this
// process, and a waiter that then creates a fresh file starts
// after the previous hunt finished, which is the correct order.
package runlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FileName is the lock file inside the run directory.
const FileName = ".shikari-run.lock"

// RunningMarker is the session-list liveness marker beside the
// lock. Written while a hunt runs, removed when it ends;
// CleanupStale removes a leftover under the same proof as the
// lock (dead pid + finished run), or when the finished
// manifest is newer than the marker itself.
const RunningMarker = ".running"

// ErrHeld means another shikari process holds the run lock.
var ErrHeld = errors.New("run lock held by another shikari process")

// Lock is a held run lock. Release it when the run ends.
type Lock struct {
	f    *os.File
	path string
	pid  int
}

// Acquire takes the run lock for dir without waiting. It returns
// ErrHeld (wrapped) when another process holds it, and a plain error
// when the lock file cannot be created (unwritable/full disk) - the
// caller must refuse to run rather than proceed unlocked.
func Acquire(dir string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("run lock: %w", err)
	}
	// A previous finished hunt's leftovers never block or
	// mislabel this one.
	_, _ = CleanupStale(dir)
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("run lock: %w", err)
	}
	if err := tryLock(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	// Record the holder for diagnosis and stale detection.
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid %d started %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Sync()
	return &Lock{f: f, path: path, pid: os.Getpid()}, nil
}

// AcquireWait is Acquire with a bounded wait, for the TUI detach
// handover: the detached child starts while the parent process (whose
// in-process scan holds the lock) is still exiting, so it waits for
// the OS to release the parent's lock instead of failing. A timeout
// <= 0 means a single attempt.
func AcquireWait(dir string, timeout time.Duration) (*Lock, error) {
	deadline := time.Now().Add(timeout)
	for {
		l, err := Acquire(dir)
		if err == nil {
			return l, nil
		}
		if !errors.Is(err, ErrHeld) || timeout <= 0 || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// Release drops the lock and removes the lock file when it
// still names this process (finish/cancel/error paths all
// defer Release, so no path leaves the file behind).
// Idempotent; safe on a nil Lock.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	// Stamp the release before unlocking: if removal below
	// loses a race, the file at least reads as finished, and
	// CleanupStale can prove it later.
	_ = l.f.Truncate(0)
	_, _ = l.f.Seek(0, 0)
	_, _ = fmt.Fprintf(l.f, "pid %d released %s\n", l.pid, time.Now().UTC().Format(time.RFC3339))
	_ = l.f.Sync()
	unlock(l.f)
	_ = l.f.Close()
	l.f = nil
	if pid, ok := lockFilePID(l.path); ok && pid == l.pid {
		_ = os.Remove(l.path)
	}
}

// Path returns the lock file path.
func (l *Lock) Path() string { return l.path }

// PidAlive reports whether pid is a live process on this
// machine (NEXT22: the TUI report-auto lock uses it so a
// marker left by a killed TUI is replaced immediately
// instead of blocking report generation for the stale
// window). Conservative: unknown means alive.
func PidAlive(pid int) bool { return pidAlive(pid) }

// LockFilePID parses "pid N ..." from a lock/marker file.
func LockFilePID(path string) (int, bool) { return lockFilePID(path) }

// Liveness is the honest run state of a session dir (NEXT24
// human lane): a hunt killed mid-flight (SIGKILL, crash, power
// loss) leaves .running + a "running" checkpoint behind, and
// every surface kept saying "running" forever -- the picker
// even blocked delete with "stop it (Ctrl+C in its live
// screen)" for a process that no longer exists. The marker
// and lock both name their owner pid, so liveness is a pid
// check, never file existence alone:
//
//   - "running":     marker/lock pid is alive (or unparseable:
//     unknown stays conservative, never declared dead).
//   - "interrupted": marker/lock pid is provably dead and the
//     run never recorded finished -- partial results only.
//   - "":            no marker and no lock: nothing claims a
//     live run (finished/stopped/new all land here).
//
// The returned pid is the owner named in the file (0 when the
// marker is a legacy pid-less one).
func Liveness(dir string) (string, int) {
	marker := filepath.Join(dir, RunningMarker)
	if _, err := os.Stat(marker); err == nil {
		if pid, ok := lockFilePID(marker); ok {
			if pidAlive(pid) {
				return "running", pid
			}
			return "interrupted", pid
		}
		// Legacy pid-less marker: fall through to the lock's
		// pid before declaring anything.
		if pid, ok := lockFilePID(filepath.Join(dir, FileName)); ok {
			if pidAlive(pid) {
				return "running", pid
			}
			return "interrupted", pid
		}
		return "running", 0
	}
	if pid, ok := lockFilePID(filepath.Join(dir, FileName)); ok {
		if finished, _ := runFinished(dir); finished {
			return "", pid
		}
		if pidAlive(pid) {
			return "running", pid
		}
		return "interrupted", pid
	}
	return "", 0
}

// lockFilePID parses "pid N ..." from a lock file.
func lockFilePID(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 2 && fields[0] == "pid" {
		if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}

// runFinished reports whether dir's run is proven finished and
// when: run-manifest.json with finished=true (+ finished_at),
// or a stop.json record (TUI Ctrl+C stop). A manifest without
// the finished stamp is a run that started, not one that ended.
func runFinished(dir string) (bool, time.Time) {
	if data, err := os.ReadFile(filepath.Join(dir, "run-manifest.json")); err == nil {
		var mf struct {
			Finished   bool   `json:"finished"`
			FinishedAt string `json:"finished_at"`
		}
		if json.Unmarshal(data, &mf) == nil && mf.Finished {
			at, _ := time.Parse(time.RFC3339, mf.FinishedAt)
			return true, at
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "stop.json")); err == nil {
		return true, st.ModTime()
	}
	return false, time.Time{}
}

// CleanupStale removes a leftover .shikari-run.lock and
// .running marker when BOTH proofs hold: the lock holder pid
// is dead, and the run is proven finished. A live pid is never
// touched, and an unfinished run's files stay (a crashed hunt
// keeps its evidence; the OS lock itself is already free).
// A marker with no lock file is removed only when the finished
// stamp is newer than the marker, so a fresh scan's marker in
// a reused dir (old manifest, new hunt) is never deleted.
// Returns whether anything was removed.
func CleanupStale(dir string) (bool, error) {
	finished, finishedAt := runFinished(dir)
	if !finished {
		return false, nil
	}
	cleaned := false
	lockPath := filepath.Join(dir, FileName)
	if _, err := os.Stat(lockPath); err == nil {
		pid, ok := lockFilePID(lockPath)
		if !ok || pidAlive(pid) {
			// Unparseable or live holder: never touch.
			return false, nil
		}
		if err := os.Remove(lockPath); err == nil {
			cleaned = true
		}
		if err := os.Remove(filepath.Join(dir, RunningMarker)); err == nil {
			cleaned = true
		}
		return cleaned, nil
	}
	// No lock file: marker-only leftover.
	marker := filepath.Join(dir, RunningMarker)
	if st, err := os.Stat(marker); err == nil && !finishedAt.IsZero() && finishedAt.After(st.ModTime()) {
		if err := os.Remove(marker); err == nil {
			cleaned = true
		}
	}
	return cleaned, nil
}
