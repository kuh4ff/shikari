package tools

// Lane FLOW-ARGV regression tests (24-25 Dec 2026): the five
// argv bugs from the lab flow run — gobuster --delay unit
// rewrite, graphql-cop --format, unew -t, webanalyze missing
// -apps, gitleaks old-binary verbs. Each asserts the exact argv
// shape the real binary accepts (lab --help / twin proof).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func laneFlowArgv(t *testing.T, id string, hostCap int) string {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	in := fullFlowArgvInput()
	in.HostCapRate = hostCap
	in.AppsFile = "staged/technologies.json"
	in.Approvals = map[string]bool{"payloads": true, "bruteforce": true, "exploit": true}
	res, err := BuildFlowArgv(tool, f, in)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return strings.Join(res.Argv, " ")
}

func TestLaneFlowArgvGobusterDelayDuration(t *testing.T) {
	// Template 400ms at rate 5 (want >=200ms) is kept verbatim;
	// the old rewrite emitted bare "200" and gobuster exited 1
	// with a --delay parse error.
	if argv := laneFlowArgv(t, "gobuster.f1-dir-mode-wordlist-extensions", 5); !strings.Contains(argv, "--delay 400ms") {
		t.Fatalf("gobuster argv %q: want --delay 400ms preserved", argv)
	}
	// Bruteforce-gated flow derives rate 1: delay raised to a
	// duration-shaped 1000ms, never bare 1000.
	if argv := laneFlowArgv(t, "gobuster.f2-dns-mode-brute-approve", 5); !strings.Contains(argv, "--delay 1000ms") {
		t.Fatalf("gobuster gated argv %q: want --delay 1000ms", argv)
	}
	// dalfox keeps bare-ms shape.
	if argv := laneFlowArgv(t, "dalfox.reflected-ranked", 5); !strings.Contains(argv, "--delay 500") || strings.Contains(argv, "--delay 500ms") {
		t.Fatalf("dalfox argv %q: want bare --delay 500", argv)
	}
}

func TestLaneFlowArgvGraphqlCopOutputFlag(t *testing.T) {
	argv := laneFlowArgv(t, "graphql-cop.f1-light-checks", 5)
	if !strings.Contains(argv, "-o json") || strings.Contains(argv, "--format") {
		t.Fatalf("graphql-cop argv %q: want -o json, no --format", argv)
	}
}

func TestLaneFlowArgvUnewPositionalFile(t *testing.T) {
	argv := laneFlowArgv(t, "unew.f1-canonical-dedup", 5)
	if argv != "unew staged/input.txt" {
		t.Fatalf("unew argv %q: want positional existing-URLs file only (no -t flag exists)", argv)
	}
	pipes, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	pipe, ok := pipes.PipelineFor("unew")
	if !ok || len(pipe.Invocations) == 0 || pipe.Invocations[0].Stdin != "urls" {
		t.Fatalf("unew pipeline stdin must be urls (candidate URLs), got %+v", pipe)
	}
}

func TestLaneFlowArgvWebanalyzeAppsFile(t *testing.T) {
	for _, id := range []string{
		"webanalyze.f1-definitions-pinned-flow",
		"webanalyze.f2-multi-host-flow",
		"webanalyze.f3-js-library-flow",
	} {
		if argv := laneFlowArgv(t, id, 5); !strings.Contains(argv, "-apps staged/technologies.json") {
			t.Fatalf("%s argv %q: want -apps <technologies.json>", id, argv)
		}
	}
	// No apps file supplied = named missing-input gap, never an
	// argv that FTLs on the cwd default.
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "webanalyze.f1-definitions-pinned-flow")
	noApps := fullFlowArgvInput()
	noApps.AppsFile = ""
	if _, err := BuildFlowArgv(tool, f, noApps); err == nil ||
		!strings.Contains(err.Error(), "apps_file") {
		t.Fatalf("webanalyze without apps_file must gap naming it, got %v", err)
	}
}

func TestLaneFlowArgvGitleaksVerbs(t *testing.T) {
	oldHelp := "Available Commands:\n  completion  x\n  detect      detect secrets\n  help        x\n  protect     protect secrets\n  version     x\n"
	if gitleaksVerbsOK(oldHelp) {
		t.Fatal("old detect/protect-only gitleaks help must fail the verb probe")
	}
	newHelp := "Available Commands:\n  completion  x\n  dir         scan a directory\n  git         scan a repo\n  stdin       scan stdin\n  version     x\n"
	if !gitleaksVerbsOK(newHelp) {
		t.Fatal("pinned git/dir/stdin gitleaks help must pass the verb probe")
	}
	// Seeded argv itself stays on the pinned verbs.
	if argv := laneFlowArgv(t, "gitleaks.dir-scan", 5); !strings.HasPrefix(argv, "gitleaks dir ") {
		t.Fatalf("gitleaks argv %q: want dir verb", argv)
	}
	if argv := laneFlowArgv(t, "gitleaks.stdin-bundle", 5); !strings.HasPrefix(argv, "gitleaks stdin ") {
		t.Fatalf("gitleaks argv %q: want stdin verb", argv)
	}
}

func TestLaneFlowArgvTechnologiesFileValidation(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "technologies.json")
	if err := os.WriteFile(good, []byte(`{"technologies":{"WordPress":{}},"categories":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !validTechnologiesFile(good) {
		t.Fatal("valid technologies.json rejected")
	}
	for name, body := range map[string]string{
		"empty":   "",
		"array":   "[]",
		"no-tech": `{"technologies":{}}`,
		"garbage": "not json",
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if validTechnologiesFile(p) {
			t.Fatalf("%s technologies file must be invalid", name)
		}
	}
	if validTechnologiesFile(filepath.Join(dir, "missing.json")) {
		t.Fatal("missing technologies file must be invalid")
	}
}
