// Phase B tests: nuclei pilot + strategy flags + engine-off
// behaviour (DESIGN.md §5/§8 Phase B). The nuclei step gets an
// engine-selected strategy when the engine is set; without an
// engine it runs the fixed baseline argv (old behaviour).
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

func TestBuildStrategyEngineOff(t *testing.T) {
	dir := t.TempDir()
	eng, runID, err := buildStrategyEngine([]string{"--strategy-off"}, dir)
	if err != nil {
		t.Fatalf("strategy-off: %v", err)
	}
	if eng != nil || runID != "" {
		t.Errorf("strategy-off returned eng=%v runID=%q, want nil/empty", eng != nil, runID)
	}
	// buildStrategyEngine opens the store before it knows the
	// engine is off; with no engine returned the caller has no
	// handle to close, so the builder must release it (see
	// buildStrategyEngine). On Windows an open handle blocks
	// deletion — this is what failed this test's TempDir
	// cleanup on the laptop.
	assertStoreClosed(t, dir)
}

func TestBuildStrategyEngineBudget(t *testing.T) {
	dir := t.TempDir()
	eng, _, err := buildStrategyEngine(nil, dir)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	if eng == nil {
		t.Fatal("default build returned nil engine")
	}
	defer eng.Close()
	if eng.Budget != strategy.DefaultStrategyBudget {
		t.Errorf("default budget %d, want %d", eng.Budget, strategy.DefaultStrategyBudget)
	}
	if _, _, err := buildStrategyEngine([]string{"--strategy-budget", "abc"}, dir); err == nil {
		t.Error("--strategy-budget abc did not error")
	}
	if _, _, err := buildStrategyEngine([]string{"--strategy-budget", "11"}, dir); err == nil {
		t.Error("--strategy-budget 11 did not error (max 10)")
	}
	eng2, _, err := buildStrategyEngine([]string{"--strategy-budget", "5"}, dir)
	if err != nil || eng2 == nil || eng2.Budget != 5 {
		t.Errorf("--strategy-budget 5: eng=%v budget=%v err=%v", eng2 != nil, eng2.Budget, err)
	} else {
		defer eng2.Close()
	}
	// Both engines own the store in dir; close them before
	// proving no handle is left open. Close is idempotent, so
	// the deferred calls are no-ops after this.
	_ = eng.Close()
	if eng2 != nil {
		_ = eng2.Close()
	}
	assertStoreClosed(t, dir)
}

func TestBuildStrategyEngineSeed(t *testing.T) {
	dir := t.TempDir()
	eng, _, err := buildStrategyEngine([]string{"--strategy-seed", "fixed-seed"}, dir)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if eng == nil {
		t.Fatal("seed build returned nil engine")
	}
	defer eng.Close()
	if eng.Seed != "fixed-seed" {
		t.Errorf("seed not carried: eng=%v seed=%q", eng != nil, eng.Seed)
	}
	// See TestBuildStrategyEngineBudget: close explicitly
	// before proving no handle is left open.
	_ = eng.Close()
	assertStoreClosed(t, dir)
}

// nucleiFindingJSONL is the one finding the fake nuclei writes
// (both the .sh fake's printf and the .bat twin's canned file).
const nucleiFindingJSONL = "{\"template-id\":\"test-template\",\"matched-at\":\"https://example.test/\",\"info\":{\"name\":\"Test Finding\",\"severity\":\"info\",\"classification\":{\"cwe-id\":[\"CWE-200\"]}}}\n"

// fakeNuclei plants a fake nuclei binary + a templates dir.
// The fake records its argv and writes one JSONL finding to
// the -o file. It returns the argv capture path.
func fakeNuclei(t *testing.T) (toolsDir, templatesDir, capture string) {
	t.Helper()
	dir := t.TempDir()
	toolsDir = filepath.Join(dir, "tools")
	templatesDir = filepath.Join(dir, "templates")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(templatesDir, "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	capture = filepath.Join(dir, "nuclei-argv.txt")
	script := "#!/bin/sh\necho \"argv: $@\" >> \"$NUCLEI_CAPTURE\"\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nprintf '%s\\n' '{\"template-id\":\"test-template\",\"matched-at\":\"https://example.test/\",\"info\":{\"name\":\"Test Finding\",\"severity\":\"info\",\"classification\":{\"cwe-id\":[\"CWE-200\"]}}}' > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(toolsDir, "nuclei"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// Windows twin (Brain v2 Phase B fixround): the
	// extensionless shell script neither resolves nor executes
	// on Windows — tools.Resolve skips non-PE bare names, so
	// the real nuclei on PATH ran instead (proven on the
	// laptop 2026-11-30, where the real binary failed with
	// "no templates provided for scan"). A .bat in the same
	// dir resolves first and Go exec runs it directly.
	// Planted on every platform so the content assertion below
	// is platform-independent. The finding is a canned file
	// (written by Go, exact bytes) that the .bat copies to the
	// -o target — echoing JSON from batch would risk quoting
	// mangling.
	canned := filepath.Join(dir, "nuclei-canned.jsonl")
	if err := os.WriteFile(canned, []byte(nucleiFindingJSONL), 0o644); err != nil {
		t.Fatal(err)
	}
	plantFakeNucleiBat(t, toolsDir)
	if raw, err := os.ReadFile(filepath.Join(toolsDir, "nuclei.bat")); err != nil {
		t.Fatalf("nuclei.bat missing: %v", err)
	} else if s := string(raw); !strings.Contains(s, "\r\n") || !strings.Contains(s, "NUCLEI_CAPTURE") || !strings.Contains(s, "NUCLEI_CANNED") || !strings.Contains(s, "exit /b 0") {
		t.Errorf("nuclei.bat content is not the CRLF fake: %q", s)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	// Bundled-dir override (Brain v2 Phase B fixround-2): the
	// .bat twin above is not enough on its own. tools.Resolve
	// searches the bundled dir FIRST, and for `go test` that is
	// <repo>/bin via repoRoot() — on the laptop
	// D:\tools\shikari-src\bin, which holds a REAL nuclei.exe
	// (189 MB, confirmed live 2026-11-30). Without this override
	// Resolve returns the real binary before ever consulting
	// $SHIKARI_TOOLS_DIR, so the real nuclei ran and failed with
	// "no templates provided for scan" (fixround-1 laptop log).
	// Fixround-1 checked the wrong bin dir (D:\tools\shikari\bin,
	// the runtime dir, which has no nuclei) and missed this.
	// Pointing the bundled dir at the temp tools dir — the same
	// one-liner the ffuf test already has — makes the .bat twin
	// resolve first.
	t.Setenv(tools.BundledDirEnv, toolsDir)
	t.Setenv("SHIKARI_TEMPLATES_DIR", templatesDir)
	t.Setenv("NUCLEI_CAPTURE", capture)
	t.Setenv("NUCLEI_CANNED", canned)
	return toolsDir, templatesDir, capture
}

// plantFakeNucleiBat writes the Windows twin of the nuclei
// fake: nuclei.bat in dir. It records its argv to
// %NUCLEI_CAPTURE%, finds the -o target, and copies the canned
// finding (%NUCLEI_CANNED%) there. CRLF endings: cmd.exe reads
// the file, so the script is normalised to \r\n on write. The
// echo uses a space before >> (a bare %*>> with a single-digit
// last token parses as a handle redirect).
func plantFakeNucleiBat(t *testing.T, dir string) {
	t.Helper()
	bat := "@echo off\necho argv: %* >> \"%NUCLEI_CAPTURE%\"\nset \"out=\"\nset \"prev=\"\n:argloop\nif \"%~1\"==\"\" goto argdone\nif \"%prev%\"==\"-o\" set \"out=%~1\"\nset \"prev=%~1\"\nshift\ngoto argloop\n:argdone\nif defined out copy /y \"%NUCLEI_CANNED%\" \"%out%\" >nul\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(dir, "nuclei.bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake nuclei.bat: %v", err)
	}
}

// assertStoreClosed proves no store handle is left open in dir:
// the shikari.db file must be removable. On Windows removing an
// open file fails; on Linux it always succeeds, so this is the
// Windows proof (the laptop run is the live check) — the
// /proc/self/fd test in main_fixround_test.go is the VM proof.
func assertStoreClosed(t *testing.T, dir string) {
	t.Helper()
	p := store.DefaultPath(dir)
	if _, err := os.Stat(p); err != nil {
		return // No store was opened; nothing to leak.
	}
	if err := os.Remove(p); err != nil {
		t.Errorf("shikari.db still open in %s: %v", dir, err)
	}
}

func testInventory() discovery.Inventory {
	return discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.test/", Kind: "page"},
	}}
}

func TestRunNucleiWithStrategyNilEngine(t *testing.T) {
	_, _, capture := fakeNuclei(t)
	outDir := t.TempDir()
	nc, skip, err := runNucleiWithStrategy(testInventory(), "", core.RunOptions{}, outDir, nil, "run-1", &core.Scope{Target: "example.test"})
	if err != nil || (skip != "" && !strings.Contains(skip, "WARNING")) {
		t.Fatalf("nil engine: err=%v skip=%q", err, skip)
	}
	if len(nc) != 1 {
		t.Fatalf("nil engine: %d candidates, want 1", len(nc))
	}
	// Nil engine = baseline argv (no -severity, no -tags, whole
	// templates dir) and NO strategy.json.
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	argv := string(data)
	if strings.Contains(argv, "-severity") || strings.Contains(argv, "-tags") {
		t.Errorf("nil-engine argv has strategy flags: %q", argv)
	}
	if _, err := os.Stat(filepath.Join(outDir, "strategy.json")); !os.IsNotExist(err) {
		t.Error("nil engine wrote strategy.json")
	}
}

func TestRunNucleiWithStrategyEngine(t *testing.T) {
	_, _, capture := fakeNuclei(t)
	outDir := t.TempDir()
	eng, _, err := buildStrategyEngine(nil, outDir)
	if err != nil || eng == nil {
		t.Fatalf("build engine: %v", err)
	}
	defer eng.Close()
	nc, skip, err := runNucleiWithStrategy(testInventory(), "", core.RunOptions{}, outDir, eng, "run-1", &core.Scope{Target: "example.test"})
	if err != nil || (skip != "" && !strings.Contains(skip, "WARNING")) {
		t.Fatalf("engine: err=%v skip=%q", err, skip)
	}
	if len(nc) != 1 {
		t.Fatalf("engine: %d candidates, want 1", len(nc))
	}
	// The fake received the strategy argv: a -severity flag
	// (the strategy always picks one) and the strategy's -t.
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "-severity") {
		t.Errorf("engine argv has no -severity: %q", string(data))
	}
	// strategy.json records the selection + confirmed outcome.
	raw, err := os.ReadFile(filepath.Join(outDir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json missing: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("strategy.json is not a record array: %v", err)
	}
	if len(recs) != 1 || recs[0]["tool"] != "nuclei" || recs[0]["outcome"] != "confirmed" {
		t.Errorf("strategy.json records: %+v", recs)
	}
	// strategy_history records the outcome (feedback).
	st, err := store.Open(store.DefaultPath(outDir))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	var variants []string
	for _, v := range recs[0]["variants"].([]any) {
		variants = append(variants, v.(string))
	}
	rec, found, err := st.LookupStrategy("nuclei", "unknown", store.StrategyHash(variants))
	if err != nil {
		t.Fatalf("LookupStrategy: %v", err)
	}
	if !found {
		t.Error("strategy_history has no record for the nuclei selection")
	} else if rec.Outcome != "confirmed" {
		t.Errorf("history outcome %q, want confirmed", rec.Outcome)
	}
	// The engine, the test's own store handle, and the
	// per-call handle recordStrategyOutcome opens inside
	// runNucleiWithStrategy must all be closed before the temp
	// dir is removed — on Windows an open handle blocks
	// deletion, which is what failed this test's TempDir
	// cleanup on the laptop. Close is idempotent, so the
	// deferred calls are no-ops after this.
	_ = eng.Close()
	_ = st.Close()
	assertStoreClosed(t, outDir)
}
