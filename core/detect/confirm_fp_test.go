package detect

import "testing"

// FP lane 2026-12-17: arbitrary signal strings must never confirm.
// Two distinct invented labels are not two independent signals.
func TestConfirmUnknownSignalsRefused(t *testing.T) {
	conf := Confirm(ConfirmConfig{}, []Signal{Signal("foo"), Signal("bar")}, []string{"a", "b"})
	if conf.Verdict == "confirmed" {
		t.Fatalf("unknown signals confirmed: %+v", conf)
	}
	// One real + one invented is still one real signal.
	conf = Confirm(ConfirmConfig{}, []Signal{SignalReflection, Signal("ai-says-yes")}, []string{"a", "b"})
	if conf.Verdict == "confirmed" {
		t.Fatalf("reflection + invented signal confirmed: %+v", conf)
	}
	// Typo'd kind does not count either.
	conf = Confirm(ConfirmConfig{}, []Signal{SignalReflection, Signal("render ")}, []string{"a", "b"})
	if conf.Verdict == "confirmed" {
		t.Fatalf("reflection + typo signal confirmed: %+v", conf)
	}
}
