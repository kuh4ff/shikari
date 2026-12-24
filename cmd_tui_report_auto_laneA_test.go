package main

// P0 lane A: session pipeline validate->report tail must not
// abort on a hunt error when candidates exist (the 23 Dec 2026
// interim-bundle failure that skipped validate+report), and a
// validate error must not skip report.

import (
	"errors"
	"strings"
	"testing"
)

func TestRunValidateReportAfterHunt(t *testing.T) {
	// Hunt error + candidates: validate and report still run,
	// in order; the hunt error is returned named.
	var order []string
	err := runValidateReportAfterHunt(
		errors.New("report bundle failed: interim assert"), true,
		func() error { order = append(order, "validate"); return nil },
		func() error { order = append(order, "report"); return nil })
	if strings.Join(order, ",") != "validate,report" {
		t.Fatalf("order=%v, want validate,report", order)
	}
	if err == nil || !strings.Contains(err.Error(), "session hunt") ||
		!strings.Contains(err.Error(), "interim assert") {
		t.Fatalf("err=%v, want named session hunt error", err)
	}

	// Validate error: report still runs; both errors joined.
	order = nil
	err = runValidateReportAfterHunt(nil, true,
		func() error { order = append(order, "validate"); return errors.New("validate boom") },
		func() error { order = append(order, "report"); return errors.New("report boom") })
	if strings.Join(order, ",") != "validate,report" {
		t.Fatalf("order=%v, want validate,report", order)
	}
	if err == nil || !strings.Contains(err.Error(), "session validate") ||
		!strings.Contains(err.Error(), "session report") {
		t.Fatalf("err=%v, want joined validate+report errors", err)
	}

	// Hunt error + no candidates: nothing to validate, neither
	// phase runs, hunt error returns as-is.
	order = nil
	err = runValidateReportAfterHunt(errors.New("hunt boom"), false,
		func() error { order = append(order, "validate"); return nil },
		func() error { order = append(order, "report"); return nil })
	if len(order) != 0 {
		t.Fatalf("order=%v, want no phases without candidates", order)
	}
	if err == nil || !strings.Contains(err.Error(), "hunt boom") {
		t.Fatalf("err=%v, want hunt error", err)
	}

	// Clean pipeline: nil error.
	err = runValidateReportAfterHunt(nil, true,
		func() error { return nil },
		func() error { return nil })
	if err != nil {
		t.Fatalf("err=%v, want nil", err)
	}
}
