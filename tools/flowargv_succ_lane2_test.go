package tools

// Successor Lane-2 targeted tests: flags verified flips
// (gosec/grype/schemathesis), grype unknown-flag tokens
// removed, schemathesis rate-limit unit suffix preserved,
// nikto named unverified rehta hai. (jwt_tool was named
// unverified here; next-lease lane redesigned it --
// flowargv_nextlease_test.go.)

import (
	"strings"
	"testing"
)

func TestSuccLane2GosecGrypeVerified(t *testing.T) {
	reg := SeedFlowRegistry()
	for _, id := range []string{
		"gosec.f1-module-flow", "gosec.f2-rule-scoped-flow",
		"gosec.f3-taint-reachability-note-flow",
		"grype.f1-sbom-flow", "grype.f2-fix-available-flow",
		"grype.f3-epss-kev-priority-flow",
	} {
		tool, f := flowByID(t, reg, id)
		res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !res.FlagsVerified {
			t.Errorf("%s: FlagsVerified=false, want true (successor Lane-2 proof)", id)
		}
		argv := strings.Join(res.Argv, " ")
		for _, bad := range []string{"--db-auto-update", "--check-for-app-update"} {
			if strings.Contains(argv, bad) {
				t.Errorf("%s: argv carries non-CLI flag %s: %q", id, bad, argv)
			}
		}
	}
}

func TestSuccLane2SchemathesisRateUnit(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "schemathesis.f1-schema-fuzz")
	in := fullFlowArgvInput()
	in.Approvals = map[string]bool{"payloads": true}
	res, err := BuildFlowArgv(tool, f, in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.FlagsVerified {
		t.Error("schemathesis FlagsVerified=false, want true")
	}
	argv := strings.Join(res.Argv, " ")
	// Payloads cap rate 2: template 5/s clamps to 2/s, suffix
	// preserved; bare "--rate-limit 2" was the invalid bug.
	if !strings.Contains(argv, "--rate-limit 2/s") {
		t.Errorf("schemathesis argv %q: want --rate-limit 2/s", argv)
	}
	if strings.Contains(argv, "--rate-limit 2 ") || strings.HasSuffix(argv, "--rate-limit 2") {
		t.Errorf("schemathesis argv %q: bare rate-limit value is invalid argv", argv)
	}
	// Validate accepts /m within budget, rejects over-budget.
	b := DerivedFlowBudget{RatePerSec: 2, Parallelism: 1}
	okArgv := []string{"schemathesis", "run", "s.json", "--url", "https://lab.example.test", "--rate-limit", "120/m"}
	if err := ValidateFlowArgv(tool, f, okArgv, b, in.Approvals, []string{"example.test"}); err != nil {
		t.Errorf("validate 120/m at rate 2: %v", err)
	}
	badArgv := []string{"schemathesis", "run", "s.json", "--url", "https://lab.example.test", "--rate-limit", "121/m"}
	if err := ValidateFlowArgv(tool, f, badArgv, b, in.Approvals, []string{"example.test"}); err == nil {
		t.Error("validate 121/m at rate 2 must reject")
	}
}

func TestSuccLane2NamedUnverifiedStay(t *testing.T) {
	pipes, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"nikto"} {
		pipe, ok := pipes.PipelineFor(name)
		if !ok || len(pipe.Invocations) == 0 {
			t.Fatalf("%s pipeline missing", name)
		}
		inv := pipe.Invocations[0]
		if inv.FlagsVerified {
			t.Errorf("%s must stay flags_verified=false (named, successor Lane-2)", name)
		}
		if !strings.Contains(inv.Verification, "unverified") {
			t.Errorf("%s verification must name unverified: %q", name, inv.Verification)
		}
	}
	pipe, ok := pipes.PipelineFor("xsstrike")
	if !ok || len(pipe.Invocations) == 0 {
		t.Fatal("xsstrike pipeline missing")
	}
	argv := strings.Join(pipe.Invocations[0].Argv, " ")
	if !strings.Contains(argv, "-t 1") || !strings.Contains(argv, "-d 1") {
		t.Errorf("xsstrike template %q: want -t 1 -d 1 pacing pin", argv)
	}
}
