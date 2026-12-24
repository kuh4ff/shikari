package orchestrate

import "testing"

func TestRemainingCManualSinkNotInStepOverride(t *testing.T) {
	for _, name := range []string{"syft"} {
		if _, ok := toolStepOverride[name]; ok {
			t.Fatalf("%s is manual never-auto and must not carry a DAG step override", name)
		}
		if _, ok := manualNeverAutoSink[name]; !ok {
			t.Fatalf("%s must be in manualNeverAutoSink", name)
		}
	}
}
