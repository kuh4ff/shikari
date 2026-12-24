package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPipelinePhasePanicStillReportsLaneB is the silent-exit
// P0 regression (24 Dec 2026): the detached `tui pipeline`
// path ran hunt/validate/report bare, so a phase panic killed
// the process before validate/report and no bundle was made.
// A panicking validate must degrade to a named error and the
// report phase must still run; a panicking hunt (guardPhase)
// must return a named error instead of dying, so the pipeline
// tail can still validate/report from candidates.json.
func TestPipelinePhasePanicStillReportsLaneB(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var order []string
	err := runValidateReportAfterHunt(nil, true,
		func() error { order = append(order, "validate"); panic("validate boom") },
		func() error { order = append(order, "report"); return nil })
	if strings.Join(order, ",") != "validate,report" {
		t.Fatalf("order=%v, want validate,report (report runs after validate panic)", order)
	}
	if err == nil || !strings.Contains(err.Error(), "session validate") ||
		!strings.Contains(err.Error(), "validate boom") {
		t.Fatalf("err=%v, want named session validate panic error", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "crash.log")); serr != nil {
		t.Fatalf("phase panic must leave crash.log in the session dir: %v", serr)
	}

	// Hunt panic: named error, process alive, pipeline tail
	// still reaches validate+report when candidates exist.
	huntErr := guardPhase("hunt", func() error { panic("hunt boom") })
	if huntErr == nil || !strings.Contains(huntErr.Error(), "hunt panic") ||
		!strings.Contains(huntErr.Error(), "hunt boom") {
		t.Fatalf("huntErr=%v, want named hunt panic error", huntErr)
	}
	order = nil
	err = runValidateReportAfterHunt(huntErr, true,
		func() error { order = append(order, "validate"); return nil },
		func() error { order = append(order, "report"); return nil })
	if strings.Join(order, ",") != "validate,report" {
		t.Fatalf("order=%v, want validate,report after hunt panic", order)
	}
	if err == nil || !strings.Contains(err.Error(), "session hunt") {
		t.Fatalf("err=%v, want named session hunt error", err)
	}

	// Clean phases pass through untouched.
	if err := guardPhase("hunt", func() error { return nil }); err != nil {
		t.Fatalf("clean phase err=%v, want nil", err)
	}
	if err := guardPhase("hunt", func() error { return errors.New("plain") }); err == nil ||
		err.Error() != "plain" {
		t.Fatalf("plain error must pass through unchanged, got %v", err)
	}
}
