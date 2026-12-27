package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/targets"
)

// Lane C ALLRUN: default schedule == all modules, gated included;
// scheduling never grants a gate.
func TestAllRunDefaultSchedulesEveryModule(t *testing.T) {
	if strings.Join(targets.DefaultModules, ",") != strings.Join(allRunModules(), ",") {
		t.Fatalf("DefaultModules %v != allRunModules %v", targets.DefaultModules, allRunModules())
	}
	if bad := targets.ValidateModules(allRunModules()); bad != "" {
		t.Fatalf("allRunModules has unknown module %q (burp-otp must be known)", bad)
	}
	for _, gated := range []string{"h05", "burp-otp", "h06", "h08"} {
		found := false
		for _, m := range targets.DefaultModules {
			found = found || m == gated
		}
		if !found {
			t.Fatalf("gated module %s not scheduled by default", gated)
		}
	}
	if !strings.Contains(allHuntModules, "burp-otp") {
		t.Fatalf("TUI allHuntModules missing burp-otp: %s", allHuntModules)
	}
}

func TestAllRunResolveAndExplicitOverride(t *testing.T) {
	for _, args := range [][]string{{"--all-modules"}, {"--all-tools"}, {"--modules", "all"}, {"--modules", "*"}} {
		if got := resolveAllRunModules(args, []string{"a01"}); len(got) != len(allRunModules()) {
			t.Fatalf("%v: got %v, want all modules", args, got)
		}
	}
	// Explicit list wins untouched.
	if got := resolveAllRunModules([]string{"--modules", "a01"}, []string{"a01"}); len(got) != 1 {
		t.Fatalf("explicit --modules overridden: %v", got)
	}
}

func TestAllToolsModeGateAndScopeUnchanged(t *testing.T) {
	t.Setenv("SHIKARI_MULTIFLOW", "observe")
	if !applyAllToolsMode([]string{"--all-tools"}) || multiflowMode() != "on" {
		t.Fatalf("--all-tools must arm worklist, mode=%s", multiflowMode())
	}
	// Scheduling is not approval: no approve token appears.
	if approveHas([]string{"--all-tools"}, "payloads") || approveHas([]string{"--all-tools"}, "exploit") {
		t.Fatal("--all-tools must not grant any approve gate")
	}
	// Operator off is respected.
	t.Setenv("SHIKARI_MULTIFLOW", "off")
	if applyAllToolsMode([]string{"--all-tools"}) || multiflowMode() != "off" {
		t.Fatal("SHIKARI_MULTIFLOW=off must be respected")
	}
	// No flag: untouched.
	t.Setenv("SHIKARI_MULTIFLOW", "observe")
	if applyAllToolsMode(nil) || multiflowMode() != "observe" {
		t.Fatal("without --all-tools mode must stay observe")
	}
	// External tail scheduled by --all-tools, --no-external still wins.
	if ok, _ := externalTailWanted([]string{"--all-tools", "--modules", "a01"}, []string{"a01"}); !ok {
		t.Fatal("--all-tools must schedule external tail")
	}
	if ok, _ := externalTailWanted([]string{"--all-tools", "--no-external"}, []string{"a01"}); ok {
		t.Fatal("--no-external must win over --all-tools")
	}
}

func TestScheduleAuditNamesGateHolds(t *testing.T) {
	lines := strings.Join(scheduleAuditLines(allRunModules(), []string{"--safe"}), "\n")
	for _, want := range []string{"14/14", "share-link", "--approve graphql", "--approve race", "--har", "catalog tools 152", "multiflow worklist mode="} {
		if !strings.Contains(lines, want) {
			t.Fatalf("audit missing %q:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "NOT scheduled") {
		t.Fatalf("all-modules audit must have no not-scheduled:\n%s", lines)
	}
	lines = strings.Join(scheduleAuditLines([]string{"a01"}, nil), "\n")
	if !strings.Contains(lines, "NOT scheduled (explicit --modules)") {
		t.Fatalf("explicit subset must name not-scheduled modules:\n%s", lines)
	}
}

func TestVerifyReportToolExcerptsOnDisk(t *testing.T) {
	dir := t.TempDir()
	mk := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("raw/nmap/stdout.txt", "443/tcp open")
	mk("raw/nmap/status.txt", "ran")
	mk("chapters/tool-nmap.html", "<html>x</html>")
	mk("report.md", "- registry-row nmap | kind: tool | output excerpt: 443/tcp open | output: [raw stdout](raw/nmap/stdout.txt) [status](raw/nmap/status.txt) [chapter](chapters/tool-nmap.html) | next action: none\n")
	if err := verifyReportToolExcerpts(dir); err != nil {
		t.Fatalf("good bundle must verify: %v", err)
	}
	// Empty excerpt fails.
	mk("report.md", "- registry-row nmap | output excerpt:  | output: [raw stdout](raw/nmap/stdout.txt)\n")
	if err := verifyReportToolExcerpts(dir); err == nil {
		t.Fatal("empty excerpt must fail verify")
	}
	// Missing raw target fails.
	mk("report.md", "- registry-row nmap | output excerpt: x | output: [raw stdout](raw/ghost/stdout.txt)\n")
	if err := verifyReportToolExcerpts(dir); err == nil {
		t.Fatal("missing raw link target must fail verify")
	}
	// No registry rows fails.
	mk("report.md", "# report\n")
	if err := verifyReportToolExcerpts(dir); err == nil {
		t.Fatal("no registry rows must fail verify")
	}
}
