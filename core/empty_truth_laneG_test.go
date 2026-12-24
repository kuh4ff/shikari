package core

import (
	"strings"
	"testing"
)

// Lane G: empty only with channel proof; degraded/error/timeout
// never empty; partial harvest untouched; cannot-run named.
func TestEmptyTruthGateLaneG(t *testing.T) {
	proven := EmptyProof{RawSaved: true, RawPath: "raw/x.out", ParserRan: true,
		ParsedKnown: true, Parsed: 0, ChannelBytes: 120}
	if out, _ := GateEmptyOutcome("empty", proven, ""); out != "empty" {
		t.Fatalf("proven empty downgraded: %s", out)
	}
	// Zero-channel clean claim with raw+parser+control n/a: the
	// saved raw file IS the channel answer record.
	zero := EmptyProof{RawSaved: true, RawPath: "raw/x.out", ParserRan: true, ParsedKnown: true}
	if out, _ := GateEmptyOutcome("empty", zero, ""); out != "empty" {
		t.Fatalf("raw-saved zero empty downgraded: %s", out)
	}
	cases := []struct {
		name  string
		proof EmptyProof
		miss  string
	}{
		{"no proof at all", EmptyProof{}, "raw-not-saved"},
		{"parser not run", EmptyProof{RawSaved: true, ParsedKnown: true}, "parser-not-run"},
		{"parsed unknown", EmptyProof{RawSaved: true, ParserRan: true}, "parsed-count-unknown"},
		{"control skipped", EmptyProof{RawSaved: true, ParserRan: true, ParsedKnown: true, ControlApplicable: true}, "benign-control-not-run"},
		{"timeout", EmptyProof{RawSaved: true, ParserRan: true, ParsedKnown: true, TimedOut: true}, "timed-out"},
		{"exit nonzero", EmptyProof{RawSaved: true, ParserRan: true, ParsedKnown: true, ExitCode: 1}, "exit-nonzero"},
		{"parsed positive is not empty", EmptyProof{RawSaved: true, ParserRan: true, ParsedKnown: true, Parsed: 3}, "parsed-positive"},
	}
	for _, tc := range cases {
		out, why := GateEmptyOutcome("empty", tc.proof, "runner note")
		if out != "degraded" {
			t.Fatalf("%s: outcome %s, want degraded", tc.name, out)
		}
		if !strings.Contains(why, "empty-unproven:") || !strings.Contains(why, tc.miss) {
			t.Fatalf("%s: reason %q missing %s", tc.name, why, tc.miss)
		}
		if !strings.Contains(why, "runner note") {
			t.Fatalf("%s: original reason lost: %q", tc.name, why)
		}
	}
	// Never upgrade, never launder: every non-empty outcome
	// passes through byte-identical, even with full proof.
	for _, out := range []string{"degraded", "error", "skipped", "productive", "confirmed", "rejected"} {
		got, why := GateEmptyOutcome(out, proven, "r")
		if got != out || why != "r" {
			t.Fatalf("gate touched %s -> %s %q", out, got, why)
		}
	}
	// Proof marker earns empty through reason text alone.
	out, _ := GateEmptyOutcome("empty", EmptyProof{},
		"clean scan empty-proof: raw=raw/nuclei.out parser=ran control=n/a")
	if out != "empty" {
		t.Fatalf("marker-proven empty downgraded: %s", out)
	}
	out, why := GateEmptyOutcome("empty", EmptyProof{},
		"empty-proof: parser=ran control=ran")
	if out != "degraded" || !strings.Contains(why, "raw-not-saved") {
		t.Fatalf("marker without raw must degrade: %s %q", out, why)
	}
}

func TestCannotRunStateLaneG(t *testing.T) {
	cases := []struct{ reason, state string }{
		{"no live test-a session", "cannot-run:session"},
		{"missing api key for shodan", "cannot-run:api-key"},
		{"Luna relay unreachable", "cannot-run:luna"},
		{"hardware: gpu absent", "cannot-run:hardware"},
		{"catalog-only: no runner wired", "cannot-run:catalog-only"},
		{"tool-missing-windows: not installed", "cannot-run:tool-missing"},
		{"approve-gated: needs --approve", "cannot-run:approve-gated"},
		{"out of scope host", "cannot-run:scope"},
		{"no javascript on target", "cannot-run:no-surface"},
		{"budget-exhausted:discover deferred", "cannot-run:budget"},
		{"linux-only, wsl kali-linux missing", "cannot-run:wsl"},
		{"", "cannot-run:unspecified"},
		{"skipped", "cannot-run:unspecified"},
		{"blocked:unspecified-reason", "cannot-run:unspecified"},
	}
	for _, tc := range cases {
		state, action := CannotRunState(tc.reason)
		if state != tc.state {
			t.Fatalf("reason %q: state %s want %s", tc.reason, state, tc.state)
		}
		if strings.TrimSpace(action) == "" {
			t.Fatalf("reason %q: empty action", tc.reason)
		}
	}
}
