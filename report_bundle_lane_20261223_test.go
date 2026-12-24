package main

// 23 Dec 160829 bundle audit regressions: HTML mode parity,
// JSON null partitions, redactor eating counts, scorecard
// reason-missing, cannot-run action mismatches.

import (
	"encoding/json"
	"strings"
	"testing"

	"shikari/core"
)

func TestModesTabParityOff(t *testing.T) {
	m := &bundleModel{Target: "example.test"}
	c := &advCtx{m: m}
	html := c.modesTab()
	for _, want := range []string{"Multiflow", "Auto-approve", "AI pipeline", "Manual", "Payable: 0 claimed", "OFF"} {
		if !strings.Contains(html, want) {
			t.Fatalf("modes tab missing %q", want)
		}
	}
}

func TestNonNilSliceJSON(t *testing.T) {
	var rows []bundleFinding
	b, err := json.Marshal(map[string]any{"findings": nonNilSlice(rows)})
	if err != nil || string(b) != `{"findings":[]}` {
		t.Fatalf("got %s err %v", b, err)
	}
}

func TestRedactorKeepsNumericCount(t *testing.T) {
	in := "param class secret: 2 distinct endpoints; api_key=abc123secret"
	out := redactBundleText(in)
	if !strings.Contains(out, "secret: 2 distinct") {
		t.Fatalf("count redacted: %s", out)
	}
	if strings.Contains(out, "abc123secret") {
		t.Fatalf("secret leaked: %s", out)
	}
}

func TestCannotRunReasonTrueActions(t *testing.T) {
	cases := map[string]string{
		"skipped — subjs already supplied the JS corpus (getJS is the fallback when subjs is missing)": "cannot-run:superseded",
		"smuggler: blocked:twin-proof-pending - twin proof file missing":                               "cannot-run:twin-proof-pending",
		"not-applicable: manual/never-auto (credential-channel): needing a Travis API key":             "cannot-run:manual-only",
		"config/race-targets.json missing":                                                             "cannot-run:config-missing",
	}
	for reason, want := range cases {
		state, action := core.CannotRunState(reason)
		if state != want {
			t.Fatalf("%q -> %s, want %s", reason, state, want)
		}
		if strings.Contains(action, "Install the missing tool") {
			t.Fatalf("%q got install action: %s", reason, action)
		}
	}
}
