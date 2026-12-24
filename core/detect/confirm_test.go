package detect

import (
	"strings"
	"testing"
)

func TestConfirmOneSignalRefused(t *testing.T) {
	conf := Confirm(ConfirmConfig{}, []Signal{SignalReflection}, []string{"diffs.jsonl"})
	if conf.Verdict == "confirmed" {
		t.Fatal("one signal must not confirm")
	}
	if conf.Verdict != "refused" {
		t.Fatalf("one signal: verdict %q, want refused", conf.Verdict)
	}
	// Zero signals: refused too.
	if conf := Confirm(ConfirmConfig{}, nil, nil); conf.Verdict != "refused" {
		t.Fatalf("zero signals: verdict %q, want refused", conf.Verdict)
	}
}

func TestConfirmTwoIndependentSignalsConfirmed(t *testing.T) {
	cases := [][]Signal{
		{SignalReflection, SignalTiming},
		{SignalBooleanPair, SignalErrorOracle},
		{SignalBooleanPair, SignalTiming},
		{SignalReflection, SignalRender},
		{SignalBOLA, SignalSecondAccountReRead},
	}
	for _, signals := range cases {
		conf := Confirm(ConfirmConfig{BOLAAvailable: true}, signals, []string{"diffs.jsonl"})
		if conf.Verdict != "confirmed" {
			t.Errorf("signals %v: verdict %q, want confirmed (%s)", signals, conf.Verdict, conf.Reason)
		}
		if len(conf.Signals) != 2 {
			t.Errorf("signals %v: recorded %d signals, want 2", signals, len(conf.Signals))
		}
		// The reason names both signals.
		for _, s := range signals {
			if !strings.Contains(conf.Reason, string(s)) {
				t.Errorf("signals %v: reason %q does not name %q", signals, conf.Reason, s)
			}
		}
	}
}

func TestConfirmReflectionPlusRenderConfirms(t *testing.T) {
	// Reflection and render are SEPARATE families: reflection
	// is "the server echoed input", render is "the browser
	// would parse it as code". A reflected XSS that renders
	// confirms on [reflection + render].
	conf := Confirm(ConfirmConfig{}, []Signal{SignalReflection, SignalRender}, []string{"diffs.jsonl", "stored-xss.jsonl"})
	if conf.Verdict != "confirmed" {
		t.Fatalf("reflection+render: verdict %q, want confirmed (%s)", conf.Verdict, conf.Reason)
	}
	// Reflection alone (no render) is one signal: refused.
	if conf := Confirm(ConfirmConfig{}, []Signal{SignalReflection}, []string{"diffs.jsonl"}); conf.Verdict == "confirmed" {
		t.Fatal("reflection alone must not confirm")
	}
}

func TestConfirmOASTWithoutConfigRefused(t *testing.T) {
	// An OAST callback with no collaborator configured is
	// refused outright — the tool never invents a callback.
	conf := Confirm(ConfirmConfig{OASTConfigured: false}, []Signal{SignalOASTCallback, SignalReflection}, []string{"diffs.jsonl"})
	if conf.Verdict == "confirmed" {
		t.Fatal("OAST without a configured collaborator must not confirm")
	}
	if !strings.Contains(conf.Reason, "configured collaborator") && !strings.Contains(conf.Note, "configured collaborator") {
		t.Fatalf("OAST refusal reason %q / note %q must say the collaborator is not configured", conf.Reason, conf.Note)
	}
	// With a configured collaborator, any signal + callback confirms.
	conf = Confirm(ConfirmConfig{OASTConfigured: true}, []Signal{SignalOASTCallback, SignalReflection}, []string{"diffs.jsonl"})
	if conf.Verdict != "confirmed" {
		t.Fatalf("OAST configured + reflection: verdict %q, want confirmed (%s)", conf.Verdict, conf.Reason)
	}
}

func TestConfirmBOLAStrippedWithoutR2(t *testing.T) {
	// BOLA is unavailable until R2 merges: the signal is
	// stripped with a note, and the remaining single signal
	// cannot confirm on its own.
	conf := Confirm(ConfirmConfig{BOLAAvailable: false}, []Signal{SignalBOLA, SignalSecondAccountReRead}, []string{"diffs.jsonl"})
	if conf.Verdict == "confirmed" {
		t.Fatal("BOLA without R2 must not confirm")
	}
	if !strings.Contains(conf.Note, "R2") && !strings.Contains(conf.Reason, "R2") {
		t.Fatalf("BOLA strip note %q / reason %q must name R2", conf.Note, conf.Reason)
	}
	// With BOLA available, the pair confirms.
	conf = Confirm(ConfirmConfig{BOLAAvailable: true}, []Signal{SignalBOLA, SignalSecondAccountReRead}, []string{"diffs.jsonl"})
	if conf.Verdict != "confirmed" {
		t.Fatalf("BOLA available: verdict %q, want confirmed (%s)", conf.Verdict, conf.Reason)
	}
}

func TestConfirmDedupsSignals(t *testing.T) {
	// The same signal twice is still one signal.
	conf := Confirm(ConfirmConfig{}, []Signal{SignalReflection, SignalReflection}, []string{"diffs.jsonl"})
	if conf.Verdict == "confirmed" {
		t.Fatal("a duplicated signal must not count as two")
	}
	if len(conf.Signals) != 1 {
		t.Fatalf("duplicated signal: recorded %d signals, want 1", len(conf.Signals))
	}
}

func TestConfirmEvidenceRefsKept(t *testing.T) {
	conf := Confirm(ConfirmConfig{}, []Signal{SignalReflection, SignalTiming}, []string{"diffs.jsonl", "diff-candidates.md#diff-x-1"})
	if len(conf.EvidenceRefs) != 2 {
		t.Fatalf("evidence refs %v, want both kept", conf.EvidenceRefs)
	}
}
