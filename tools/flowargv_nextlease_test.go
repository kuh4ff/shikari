package tools

// Next-lease lane argv-defect fixes (25 Dec 2026):
// xnlinkfinder f2 crawl gets the proven -rl rate bound,
// titus f2 actually validates, jwt_tool token never travels
// in argv, trufflehog verify stays named. Gates unchanged:
// approve classes still required before any argv builds.

import (
	"strings"
	"testing"
)

func nextLeaseInput() FlowArgvInput {
	in := fullFlowArgvInput()
	in.Approvals["secret-validation"] = true
	return in
}

func TestNextLeaseXnlinkfinderCrawlRate(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "xnlinkfinder.f2-auto-crawl-depth1")
	res, err := BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(res.Argv, " ")
	for _, want := range []string{"-i https://lab.example.test", "-d 1", "-rl ", "-p 1", "-sf lab.example.test"} {
		if !strings.Contains(argv, want) {
			t.Errorf("xnlinkfinder f2 argv %q: want %q", argv, want)
		}
	}
	if !res.FlagsVerified {
		t.Error("xnlinkfinder f2 FlagsVerified=false, want true (v8.2 README proof)")
	}
	// f1 offline local-dir shape untouched, no rate flag.
	tool, f = flowByID(t, reg, "xnlinkfinder.f1-auto-local-dir")
	res, err = BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	argv = strings.Join(res.Argv, " ")
	if !strings.Contains(argv, "-i staged/input.txt") || strings.Contains(argv, "-rl") {
		t.Errorf("xnlinkfinder f1 argv %q: want local input, no -rl", argv)
	}
}

func TestNextLeaseTitusValidate(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "titus.f2-approve-validate")
	if f.Gate != "approve:secret-validation" {
		t.Fatalf("titus f2 gate=%q, want approve:secret-validation (unchanged)", f.Gate)
	}
	// Without approval: named approve-required, no argv.
	in := nextLeaseInput()
	delete(in.Approvals, "secret-validation")
	if _, err := BuildFlowArgv(tool, f, in); err == nil {
		t.Fatal("titus f2 built argv without secret-validation approval")
	} else if g, ok := err.(*FlowArgvGap); !ok || g.Kind != "approve-required" {
		t.Fatalf("titus f2 no-approval gap=%v, want approve-required", err)
	}
	res, err := BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(res.Argv, " ")
	if !strings.Contains(argv, "--validate --validate-workers 1") {
		t.Errorf("titus f2 argv %q: want --validate --validate-workers 1", argv)
	}
	// f1 offline scan: validation hard-off.
	tool, f = flowByID(t, reg, "titus.f1-auto-scan-staged")
	res, err = BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(res.Argv, " "), "--validate") {
		t.Errorf("titus f1 argv %v: validation must stay off offline", res.Argv)
	}
}

func TestNextLeaseJwtToolRedesign(t *testing.T) {
	reg := SeedFlowRegistry()
	// f1: token value is a secret -> named secret-input gap,
	// never argv, never the old {input_file} path-as-token.
	tool, f := flowByID(t, reg, "jwt_tool.f1-offline-audit")
	_, err := BuildFlowArgv(tool, f, nextLeaseInput())
	g, ok := err.(*FlowArgvGap)
	if !ok || g.Kind != "secret-input" {
		t.Fatalf("jwt f1 err=%v, want secret-input gap", err)
	}
	// f2: request-file playbook, gate unchanged, verified.
	tool, f = flowByID(t, reg, "jwt_tool.f2-live-playbook")
	if f.Gate != "approve:exploit" {
		t.Fatalf("jwt f2 gate=%q, want approve:exploit (unchanged)", f.Gate)
	}
	res, err := BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(res.Argv, " ")
	if argv != "jwt_tool -r staged/input.txt -t https://lab.example.test -M pb -rt 60" {
		t.Errorf("jwt f2 argv %q, want jwt_tool -r staged/input.txt -t https://lab.example.test -M pb -rt 60", argv)
	}
	if !res.FlagsVerified {
		t.Error("jwt f2 FlagsVerified=false, want true (README -r/-M pb proof)")
	}
}

func TestNextLeaseTrufflehogVerifyNamed(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "trufflehog.verify-secret")
	if f.Gate != "approve:verify-secret" {
		t.Fatalf("trufflehog verify gate=%q, want approve:verify-secret (unchanged)", f.Gate)
	}
	res, err := BuildFlowArgv(tool, f, nextLeaseInput())
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(res.Argv, " ")
	if strings.Contains(argv, "--no-verification") {
		t.Errorf("trufflehog verify argv %q: verification must be on for this flow", argv)
	}
	if res.Budget.Offline {
		t.Error("trufflehog verify budget offline=true: third-party verification is network, lease stays named")
	}
}
