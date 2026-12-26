package main

// NEXT24 human lane root regressions: setup stale note.

import (
	"testing"
	"time"
)

func TestNext24SetupAnswerClearsStaleNote(t *testing.T) {
	reply := make(chan string, 1)
	m := setupTUIModel{
		note:   "key z: answer y / n / enter (default) / esc = n",
		prompt: &setupBridgeEvent{kind: "yesno", reply: reply},
		bridge: newSetupBridge(),
	}
	updated, _ := m.answer("y")
	m = updated.(setupTUIModel)
	if m.note != "" {
		t.Fatalf("valid answer must clear stale note, note=%q", m.note)
	}
	if got := <-reply; got != "y" {
		t.Fatalf("reply=%q, want y", got)
	}
}

func TestNext24WaitScanBoundedReportsUnwindTruth(t *testing.T) {
	done := make(chan error, 1)
	if waitScanBounded(done, 10*time.Millisecond) {
		t.Fatal("unfinished scan reported unwound (detach would return to shell with live goroutine)")
	}
	done <- nil
	if !waitScanBounded(done, time.Second) {
		t.Fatal("finished scan reported not unwound")
	}
}
