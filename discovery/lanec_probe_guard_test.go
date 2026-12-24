package discovery

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLaneCHelperProcess is the fake-amass fixture: prints
// the version to STDERR with empty stdout (amass v4 shape),
// only when re-execed with the env marker.
func TestLaneCHelperProcess(t *testing.T) {
	if os.Getenv("LANEC_FAKE_AMASS") == "1" {
		fmt.Fprintln(os.Stderr, "v4.2.0")
		os.Exit(0)
	}
}

// TestAmassVersionProbeReadsStderr is the P0-3 regression:
// the discovery version probe must capture stderr, parse
// major 4, and therefore dispatch enum. The old stdout-only
// probe read "" -> major 0 -> BLOCKED, enum never ran.
func TestAmassVersionProbeReadsStderr(t *testing.T) {
	t.Setenv("LANEC_FAKE_AMASS", "1")
	out, st := runVersionProbePath(t.TempDir(), "amass", os.Args[0], 30,
		"-test.run=TestLaneCHelperProcess")
	if !st.Found || st.Status != "probe" {
		t.Fatalf("probe status = %+v, want found probe", st)
	}
	if st.Ran {
		t.Fatalf("probe must not count as a scan run: %+v", st)
	}
	if major := AmassMajorVersion(string(out)); major != 4 {
		t.Fatalf("AmassMajorVersion(combined %q) = %d, want 4 (enum dispatch gate)", out, major)
	}
	// Second call is cache-served (same binary identity).
	out2, st2 := runVersionProbePath(t.TempDir(), "amass", os.Args[0], 30,
		"-test.run=TestLaneCHelperProcess")
	if string(out2) != string(out) || !strings.Contains(st2.Note, "cached") {
		t.Fatalf("cache miss: out=%q note=%q", out2, st2.Note)
	}
}

func TestClassifyToolFailure(t *testing.T) {
	cases := []struct {
		name string
		exit int
		tail string
		want string
	}{
		{"subEX", 2, "panic: runtime error: index out of range [0] with length 0", "BLOCKED:tool-panic"},
		{"shodan", 1, "PermissionError: [Errno 13] Permission denied: 'pylibs\\shodan\\__init__.py'", "BLOCKED:pylibs-permission"},
		{"uro", 1, "ModuleNotFoundError: No module named 'uro'", "BLOCKED:python-import"},
		{"arjun", 1, "Traceback (most recent call last):\n  File \"arjun.py\"", "BLOCKED:python-traceback"},
		{"SubOver", 1, "open providers.json: no such file", "BLOCKED:fingerprint-data"},
		{"katana", 1, "connection refused", ""},
		{"subEX", 1, "panic: not exit 2 class", ""},
	}
	for _, c := range cases {
		got := classifyToolFailure(c.name, c.exit, c.tail)
		if c.want == "" && got != "" {
			t.Fatalf("%s exit %d: got %q, want unclassified", c.name, c.exit, got)
		}
		if c.want != "" && !strings.HasPrefix(got, c.want) {
			t.Fatalf("%s exit %d: got %q, want prefix %q", c.name, c.exit, got, c.want)
		}
	}
}

func TestValidEnumTarget(t *testing.T) {
	for _, ok := range []string{"example.com", "sub.example.co.in", "localhost"} {
		if !validEnumTarget(ok) {
			t.Fatalf("validEnumTarget(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "https://example.com", "example.com/path",
		"example.com:8080", "*.example.com", "exa mple.com", "nodot", "-bad.com", "bad-.com", "a..b.com"} {
		if validEnumTarget(bad) {
			t.Fatalf("validEnumTarget(%q) = true, want false (subEX panic guard)", bad)
		}
	}
}

func TestValidSubOverProvidersShape(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if !validSubOverProviders(write("good.json",
		`[{"name":"github","cname":["github.io"],"response":["404"]}]`)) {
		t.Fatal("fingerprint-shaped providers rejected")
	}
	for name, content := range map[string]string{
		"empty.json":   `[]`,
		"strings.json": `["github","heroku"]`,
		"object.json":  `{"github":{}}`,
		"junk.json":    `[{"foo":1},{"bar":2}]`,
		"broken.json":  `not json`,
	} {
		if validSubOverProviders(write(name, content)) {
			t.Fatalf("%s accepted, want shape-blocked", name)
		}
	}
	if validSubOverProviders(filepath.Join(dir, "missing.json")) {
		t.Fatal("missing providers accepted")
	}
}

// TestCoverageCarriesBlockedNote: the amass BLOCKED reason
// must land in coverage Skipped, distinct rows only.
func TestCoverageCarriesBlockedNote(t *testing.T) {
	cov := ComputeCoverage(Inventory{}, []ToolStatus{
		{Tool: "amass", Found: true, Ran: false, Note: "BLOCKED:amass-version unparseable"},
		{Tool: "amass", Found: true, Ran: false, Note: "BLOCKED:amass-version unparseable"},
		{Tool: "subfinder", Found: true, Ran: true, Note: "ran OK"},
	})
	if !strings.Contains(cov.Skipped, "amass: BLOCKED:amass-version") {
		t.Fatalf("coverage Skipped %q missing BLOCKED note", cov.Skipped)
	}
	if strings.Count(cov.Skipped, "BLOCKED:amass-version") != 1 {
		t.Fatalf("coverage Skipped %q not deduped", cov.Skipped)
	}
	if cov.ToolsRun != 1 || cov.ToolsMissing != 2 {
		t.Fatalf("counts run=%d missing=%d, want 1/2", cov.ToolsRun, cov.ToolsMissing)
	}
}
