package main

// cmd_race_test.go — R5 flag parsing tests (mirrors the
// R2/R3 parse-test pattern: the runtime is covered by the
// core/race engine tests, the CLI layer is covered here).
//
// The approve test is the load-bearing one: --approve race
// grants the burst, bare --approve does NOT (approveHas
// checks the value, not the flag's presence), and any other
// value does NOT.

import "testing"

func TestParseR5FlagsDefaults(t *testing.T) {
	f, err := parseR5Flags([]string{"--run-dir", "runs/test", "--request", "req-1",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"})
	if err != nil {
		t.Fatalf("parseR5Flags: %v", err)
	}
	if f.runDir != "runs/test" || f.request != "req-1" {
		t.Errorf("runDir %q request %q, want runs/test req-1", f.runDir, f.request)
	}
	if f.burst != 10 || f.rounds != 3 {
		t.Errorf("burst %d rounds %d, want 10/3 (defaults)", f.burst, f.rounds)
	}
	if f.stateMode != "count" {
		t.Errorf("stateMode %q, want count (default)", f.stateMode)
	}
	if f.approved {
		t.Errorf("approved is true without --approve race, want false")
	}
}

func TestParseR5FlagsApproveRace(t *testing.T) {
	with, err := parseR5Flags([]string{"--run-dir", "runs/test", "--request", "req-1",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed", "--approve", "race"})
	if err != nil {
		t.Fatalf("parseR5Flags --approve race: %v", err)
	}
	if !with.approved {
		t.Errorf("approved is false with --approve race, want true")
	}
	// Bare --approve does NOT grant race.
	bare, err := parseR5Flags([]string{"--run-dir", "runs/test", "--request", "req-1",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed", "--approve"})
	if err != nil {
		t.Fatalf("parseR5Flags bare --approve: %v", err)
	}
	if bare.approved {
		t.Errorf("approved is true with bare --approve, want false (the value must name race)")
	}
	// Another value does NOT grant race either.
	other, err := parseR5Flags([]string{"--run-dir", "runs/test", "--request", "req-1",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed", "--approve", "sqli-exploit"})
	if err != nil {
		t.Fatalf("parseR5Flags --approve sqli-exploit: %v", err)
	}
	if other.approved {
		t.Errorf("approved is true with --approve sqli-exploit, want false")
	}
	// A comma list containing race grants it (approveHas
	// splits on commas, like the strategy engine).
	list, err := parseR5Flags([]string{"--run-dir", "runs/test", "--request", "req-1",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed", "--approve", "graphql,race"})
	if err != nil {
		t.Fatalf("parseR5Flags --approve graphql,race: %v", err)
	}
	if !list.approved {
		t.Errorf("approved is false with --approve graphql,race, want true")
	}
}

func TestParseR5FlagsRequests(t *testing.T) {
	f, err := parseR5Flags([]string{"--run-dir", "runs/test", "--requests", "req-1,req-2",
		"--state-url", "http://127.0.0.1/state", "--state-field", "redeemed",
		"--burst", "5", "--rounds", "2", "--state-mode", "debit", "--approve", "race"})
	if err != nil {
		t.Fatalf("parseR5Flags --requests: %v", err)
	}
	if len(f.requests) != 2 || f.requests[0] != "req-1" || f.requests[1] != "req-2" {
		t.Errorf("requests = %v, want [req-1 req-2]", f.requests)
	}
	if f.burst != 5 || f.rounds != 2 || f.stateMode != "debit" {
		t.Errorf("burst %d rounds %d stateMode %q, want 5/2/debit", f.burst, f.rounds, f.stateMode)
	}
}

func TestParseR5FlagsErrors(t *testing.T) {
	cases := [][]string{
		{"--request", "req-1"}, // no --run-dir
		{"--run-dir", "runs/test", "--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"},                                                    // no --request/--requests
		{"--run-dir", "runs/test", "--request", "req-1", "--requests", "req-1,req-2", "--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"}, // both
		{"--run-dir", "runs/test", "--request", "req-1", "--burst", "abc", "--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"},            // bad burst
		{"--run-dir", "runs/test", "--request", "req-1", "--rounds", "-1", "--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"},            // negative rounds (parsed, refused by the engine caps)
		{"--run-dir", "runs/test", "--requests", "req-1,,req-2", "--state-url", "http://127.0.0.1/state", "--state-field", "redeemed"},                      // empty id in the list
	}
	for i, args := range cases {
		if i == 4 {
			// Negative rounds parses (strconv accepts it);
			// the engine's ValidateIdentical refuses it.
			// Assert the parse SUCCEEDS here and the engine
			// refuses it — the two layers are separate.
			f, err := parseR5Flags(args)
			if err != nil {
				t.Errorf("case %d: parse error %v, want nil (rounds -1 is an engine refusal, not a parse error)", i, err)
			}
			if f.rounds != -1 {
				t.Errorf("case %d: rounds %d, want -1", i, f.rounds)
			}
			continue
		}
		if _, err := parseR5Flags(args); err == nil {
			t.Errorf("case %d (%v): want error, got nil", i, args)
		}
	}
}

func TestCmdRaceHelp(t *testing.T) {
	if err := cmdRace([]string{"--help"}); err != nil {
		t.Fatalf("cmdRace --help: %v", err)
	}
}
