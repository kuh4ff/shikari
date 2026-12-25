package tui

// P1 finished-before-unwind regression (26 Dec 2026 human run,
// github-muse-human-20261226/REPORT.md issue 2): the TUI
// showed HUNT FINISHED + FINAL bundle at 42s, then q on the
// finished screen set detach unconditionally, runWithLive
// spawned a detached pipeline child that re-ran
// hunt+validate+report in the background (exchanges 82 -> 142,
// first bundle stale), and waitScanBounded timed out on the
// already-consumed doneCh ("scan did not unwind... detached
// still running").
//
// Invariant pinned here: detach/stop exist only while the scan
// is still running. Once finished (pipeline unwound), q,
// Ctrl+C, :quit and :stop are plain exits to the results
// dashboard — Detach()/Stopped() must read false so
// runWithLive can never spawn the re-run or write a stop
// record over a completed hunt.

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

// finishedLiveModel is a live model whose pipeline has unwound:
// onHuntFinished is the single finished transition every
// checkDone site routes through.
func finishedLiveModel(t *testing.T) LiveModel {
	t.Helper()
	m := NewLiveModel(t.TempDir(), nil)
	m.onHuntFinished(nil)
	if !m.Finished() {
		t.Fatal("onHuntFinished must set finished")
	}
	return m
}

func TestFinishedQuitDoesNotDetach(t *testing.T) {
	m := finishedLiveModel(t)
	updated, cmd := m.Update(tea.KeyPressMsg{Text: "q"})
	m = updated.(LiveModel)
	if cmd == nil {
		t.Fatal("q on the finished screen must still quit (to the results dashboard)")
	}
	if m.Detach() {
		t.Fatal("q after finish must NOT detach — detach re-runs the whole pipeline as a background child and stales the FINAL bundle")
	}
	if m.Stopped() {
		t.Fatal("q after finish must not read as stopped")
	}
}

func TestFinishedCtrlCDoesNotStop(t *testing.T) {
	m := finishedLiveModel(t)
	updated, cmd := m.Update(tea.KeyPressMsg{Text: "ctrl+c"})
	m = updated.(LiveModel)
	if cmd == nil {
		t.Fatal("ctrl+c on the finished screen must still quit")
	}
	if m.Stopped() {
		t.Fatal("ctrl+c after finish must NOT take the stop path (false 'did not unwind' + bogus stop.json over a completed run)")
	}
	if m.Detach() {
		t.Fatal("ctrl+c after finish must not detach")
	}
}

func TestFinishedColonQuitStopDoNotDetachOrStop(t *testing.T) {
	m := finishedLiveModel(t)
	m.runCommand("quit", nil)
	if m.Detach() {
		t.Fatal(":quit after finish must NOT detach")
	}
	m2 := finishedLiveModel(t)
	m2.runCommand("stop", nil)
	if m2.Stopped() {
		t.Fatal(":stop after finish must NOT read as stopped")
	}
}

// The mid-run behaviour is unchanged: q detaches (scan keeps
// running), Ctrl+C stops. The fix must not kill real detach.
func TestRunningQuitStillDetachesAndCtrlCStillStops(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "q"})
	if !updated.(LiveModel).Detach() {
		t.Fatal("q while the scan is running must still detach")
	}
	m2 := NewLiveModel(t.TempDir(), nil)
	updated2, _ := m2.Update(tea.KeyPressMsg{Text: "ctrl+c"})
	if !updated2.(LiveModel).Stopped() {
		t.Fatal("ctrl+c while the scan is running must still stop")
	}
}

// Boundary invariant: even if a detach/stop flag was set before
// the finished transition landed, the accessors runWithLive
// trusts must read false once finished.
func TestDetachStoppedAccessorsFalseOnceFinished(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.detach = true
	m.stopped = true
	m.onHuntFinished(nil)
	if m.Detach() || m.Stopped() {
		t.Fatal("Detach()/Stopped() must read false once finished, whatever order keys arrived in")
	}
}
