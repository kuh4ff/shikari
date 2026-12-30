package api

// NEXT141 (b3): mass-assign per-endpoint aggregate cell,
// bina approve mutation 0 counting se.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/intercept"
)

func TestNext141MassAssignCellVerdicts(t *testing.T) {
	run := func(mode string, approved bool) ([]core.CellRecord, *massAssignFixture) {
		fx := newMassAssignFixture(t, mode)
		dir := t.TempDir()
		var cells []core.CellRecord
		e := New(Options{
			RunDir: dir, OutDir: dir,
			Scope:    &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
			Client:   apiTestClient(),
			Approved: approved,
			OnCell:   func(c core.CellRecord) { cells = append(cells, c) },
		})
		if err := armMassAssign(e, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
			t.Fatalf("armMassAssign %s: %v", mode, err)
		}
		return cells, fx
	}
	// Bina approve: baseline GET chala, mutation 0, not-tested.
	cells, fx := run("bind", false)
	patches, gets := fx.counts()
	if patches != 0 || gets == 0 {
		t.Fatalf("bina approve patches=%d gets=%d want 0/>0", patches, gets)
	}
	if len(cells) != 1 || cells[0].Verdict != core.CellNotTested ||
		cells[0].Method != "mass-assign-extra-field" || cells[0].Param != "" ||
		!strings.Contains(cells[0].Reason, "--approve") {
		t.Fatalf("refused cell galat: %+v", cells)
	}
	// Bind: candidate, field naam signal me, revert named.
	cells, _ = run("bind", true)
	if len(cells) != 1 || cells[0].Verdict != core.CellCandidate ||
		!strings.Contains(cells[0].Signal, "persisted") || !strings.Contains(cells[0].Signal, "revert") {
		t.Fatalf("bind candidate cell galat: %+v", cells)
	}
	// Allowlist: proven-clean, probes = mutation gin-ti.
	cells, fx = run("allowlist", true)
	patches, _ = fx.counts()
	if len(cells) != 1 || cells[0].Verdict != core.CellProvenClean ||
		cells[0].Probes != patches || !cells[0].ControlOK {
		t.Fatalf("allowlist clean cell galat: %+v patches=%d", cells, patches)
	}
	// Echo-only: degraded needs-review, clean nahi.
	cells, _ = run("echo", true)
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded ||
		!strings.Contains(cells[0].Reason, "needs-review") {
		t.Fatalf("echo degraded cell galat: %+v", cells)
	}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			t.Fatalf("invalid cell %s %+v", why, c)
		}
		if c.Class != "api-surface" {
			t.Fatalf("class=%q want api-surface", c.Class)
		}
	}
}
