package runlock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Wave2-T: two hunts in the same run dir must not interleave
// checkpoint/candidates writes. The second acquire fails fast with
// ErrHeld; after release a new acquire succeeds.
func TestWave2TRunLockExclusive(t *testing.T) {
	dir := t.TempDir()
	a, err := Acquire(dir)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := Acquire(dir); !errors.Is(err, ErrHeld) {
		t.Fatalf("second acquire err = %v, want ErrHeld", err)
	}
	// A different dir is unaffected.
	b, err := Acquire(filepath.Join(dir, "other"))
	if err != nil {
		t.Fatalf("other dir acquire: %v", err)
	}
	b.Release()
	a.Release()
	c, err := Acquire(dir)
	if err != nil {
		t.Fatalf("reacquire after release: %v", err)
	}
	c.Release()
	// Release is idempotent.
	c.Release()
}

func TestWave2TRunLockWait(t *testing.T) {
	dir := t.TempDir()
	a, err := Acquire(dir)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.Release()
	}()
	start := time.Now()
	b, err := AcquireWait(dir, 5*time.Second)
	if err != nil {
		t.Fatalf("AcquireWait: %v", err)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Fatalf("AcquireWait returned before release")
	}
	b.Release()

	// Wait with a holder that never releases times out as ErrHeld.
	c, err := Acquire(dir)
	if err != nil {
		t.Fatalf("acquire c: %v", err)
	}
	defer c.Release()
	if _, err := AcquireWait(dir, 200*time.Millisecond); !errors.Is(err, ErrHeld) {
		t.Fatalf("AcquireWait timeout err = %v, want ErrHeld", err)
	}
}

// Disk-full/unwritable simulation: the run dir path is under a plain
// file, so creating the lock must error (never silently proceed
// unlocked).
func TestWave2TRunLockUnwritable(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(filepath.Join(file, "sub")); err == nil {
		t.Fatal("acquire under a file must error")
	}
}
