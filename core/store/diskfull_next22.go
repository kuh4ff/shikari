package store

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// ErrDiskFull is the named degraded outcome for a store write or
// open that failed because the disk/quota is full (NEXT22 Lane C).
// Before this, a quota-full hunt died with an unrecoverable SIGBUS
// in the WAL index (mmap'd -shm) — EXIT:2, no finished screen, no
// report. Now the journal is DELETE + mmap_size=0 (see store.go),
// so SQLite returns SQLITE_FULL and every write path wraps it in
// this sentinel: callers can name it on screen/report and keep the
// partial JSON results instead of crashing.
var ErrDiskFull = errors.New("store: disk full / quota exceeded")

// IsDiskFull reports whether err is a disk-full/quota failure from
// any layer: our sentinel, a raw ENOSPC/EDQUOT, or SQLite's
// SQLITE_FULL message ("database or disk is full (13)").
func IsDiskFull(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDiskFull) ||
		errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, syscall.EDQUOT) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database or disk is full") ||
		strings.Contains(msg, "no space left on device") ||
		strings.Contains(msg, "disk quota exceeded")
}

// wrapDiskFull names a disk-full failure with the recovery the
// user actually needs; any other error passes through unchanged.
func wrapDiskFull(op string, err error) error {
	if err == nil {
		return nil
	}
	if IsDiskFull(err) {
		return fmt.Errorf("%w: %s failed (%v) — free disk space / raise quota, then re-run; partial results already on disk stay valid", ErrDiskFull, op, err)
	}
	return err
}
