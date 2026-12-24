package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TUI crash fix (2026-11-29): the background scan goroutine in
// runWithLive had no panic recovery — a panic anywhere in the
// hunt pipeline killed the process with a raw goroutine dump
// and left the terminal in raw mode + mouse reporting on.
// runScanGuarded recovers it, writes the crash log, and
// delivers the error on done so the live screen finishes
// cleanly.

// writeScanCrashLog must write the panic value + stack to
// <dir>/crash.log (the fixed name the live screen watches).
func TestWriteScanCrashLog(t *testing.T) {
	dir := t.TempDir()
	p := writeScanCrashLog(dir, "test panic value")
	if p != filepath.Join(dir, "crash.log") {
		t.Fatalf("crash log path = %q, want the session crash.log", p)
	}
	data, err := os.ReadFile(filepath.Join(dir, "crash.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"test panic value", "panic:", "writeScanCrashLog"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("crash.log must contain %q:\n%s", want, data)
		}
	}
	// The %TEMP% copy exists too (same content).
	entries, err := filepath.Glob(filepath.Join(os.TempDir(), "shikari-tui-crash-*.log"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if b, err := os.ReadFile(e); err == nil && strings.Contains(string(b), "test panic value") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no TEMP crash-log copy carries the panic value")
	}
}

// An unwritable session dir falls back to the TEMP path
// (best-effort, never panics itself).
func TestWriteScanCrashLogFallback(t *testing.T) {
	p := writeScanCrashLog(filepath.Join(t.TempDir(), "no-such-dir"), "boom")
	if !strings.HasPrefix(p, os.TempDir()) {
		t.Fatalf("fallback path = %q, want a TEMP path", p)
	}
}

// A panicking scan delivers a "scan panic" error on done (the
// live screen's checkDone picks it up and finishes cleanly)
// and leaves crash.log behind.
func TestRunScanGuardedPanics(t *testing.T) {
	dir := t.TempDir()
	done := make(chan error, 1)
	go runScanGuarded(dir, func() error { panic("boom in scan") }, done)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a panicking scan must deliver an error on done")
		}
		if !strings.Contains(err.Error(), "scan panic") || !strings.Contains(err.Error(), "boom in scan") {
			t.Fatalf("error must name the panic: %v", err)
		}
		if !strings.Contains(err.Error(), "crash.log") {
			t.Fatalf("error must point at the crash log: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runScanGuarded never delivered on done")
	}
	if _, err := os.Stat(filepath.Join(dir, "crash.log")); err != nil {
		t.Fatalf("crash.log must exist after a scan panic: %v", err)
	}
}

// A normal scan error passes through unchanged, with no
// crash.log written.
func TestRunScanGuardedPassesThrough(t *testing.T) {
	dir := t.TempDir()
	sentinel := errors.New("scan failed normally")
	done := make(chan error, 1)
	go runScanGuarded(dir, func() error { return sentinel }, done)
	select {
	case err := <-done:
		if !errors.Is(err, sentinel) {
			t.Fatalf("error = %v, want the scan's own error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runScanGuarded never delivered on done")
	}
	if _, err := os.Stat(filepath.Join(dir, "crash.log")); !os.IsNotExist(err) {
		t.Fatalf("a non-panicking scan must not write crash.log (stat err = %v)", err)
	}
}
