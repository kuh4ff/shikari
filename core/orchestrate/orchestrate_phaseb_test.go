// Phase B tests: DAG hook + ffuf pilot + strategy.json
// (DESIGN.md §5/§8 Phase B). The ffuf fallback gets an
// engine-selected strategy when the DAG has one; without an
// engine it runs its fixed argv (old behaviour).
package orchestrate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/tools"
)

func mustPhaseBEngine(t *testing.T) *strategy.Engine {
	t.Helper()
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	e, err := strategy.NewEngine(profs, nil, map[string]bool{}, "", 0)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func TestFFUFStrategyArgsNoEngine(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	args, stdin, sel := r.ffufStrategyArgs(st)
	if sel != nil {
		t.Error("nil engine returned a selection")
	}
	want := []string{"-u", "https://example.test/FUZZ", "-w", "-", "-mc", "200,301,302,403", "-s", "-rate", "5", "-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300"} // batch09 pins + NEXT23 bound
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("nil-engine argv %q, want %q", args, want)
	}
	if stdin != strings.Join(commonPaths, "\n") {
		t.Error("nil-engine stdin is not the common-path list")
	}
}

func TestFFUFStrategyArgsWithEngine(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true, Strategy: mustPhaseBEngine(t), RunID: "run-1"}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	args, stdin, sel := r.ffufStrategyArgs(st)
	if sel == nil {
		t.Fatal("engine set but no selection returned")
	}
	if sel.Strategy.Tool != "ffuf" || sel.Context.Phase != "discover" {
		t.Errorf("selection %+v, want tool ffuf phase discover", sel)
	}
	if sel.Context.TargetType != "unknown" {
		t.Errorf("selection target type %q, want unknown (Endpoints runs before TargetType)", sel.Context.TargetType)
	}
	if sel.Context.RunID != "run-1" {
		t.Errorf("selection runID %q, want run-1", sel.Context.RunID)
	}
	// The argv is the strategy mapping, not the fixed base argv
	// (unless the strategy happens to pick the base values —
	// the mapping test below pins the translation; here we
	// assert the argv is what ffufArgvFromStrategy produces
	// for the selected strategy).
	wantArgs, wantStdin := ffufArgvFromStrategy(st, &sel.Strategy)
	if strings.Join(args, " ") != strings.Join(wantArgs, " ") || stdin != wantStdin {
		t.Errorf("argv %q stdin %q, want %q %q", args, stdin, wantArgs, wantStdin)
	}
}

func TestFFUFArgvFromStrategy(t *testing.T) {
	st := NewState("example.test", "https://example.test")
	// Full strategy: raft wordlist (unresolvable here, so
	// stdin fallback), PHP extensions, 200/301/302, recursion,
	// filter, POST.
	s := &strategy.Strategy{Tool: "ffuf", Picks: map[string]string{
		"wordlist": "S93", "extensions": "S145", "status-match": "status-200-301-302",
		"recursion": "S143", "filter": "S148", "method": "S54",
	}}
	args, stdin := ffufArgvFromStrategy(st, s)
	got := strings.Join(args, " ")
	if !strings.Contains(got, "-e .php") || !strings.Contains(got, "-mc 200,301,302") ||
		!strings.Contains(got, "-recursion") || !strings.Contains(got, "-fs 0") ||
		!strings.Contains(got, "-X POST") {
		t.Errorf("full-strategy argv %q, want -e .php -mc 200,301,302 -recursion -fs 0 -X POST", got)
	}
	if stdin != strings.Join(commonPaths, "\n") {
		t.Error("unresolvable raft wordlist did not fall back to stdin common-paths")
	}
	// Minimal strategy: stdin wordlist, no extensions, status 200.
	s2 := &strategy.Strategy{Tool: "ffuf", Picks: map[string]string{
		"wordlist": "S92", "extensions": "S144", "status-match": "status-200",
		"recursion": "S142", "filter": "S147", "method": "S53",
	}}
	args2, stdin2 := ffufArgvFromStrategy(st, s2)
	if got := strings.Join(args2, " "); got != "-u https://example.test/FUZZ -w - -mc 200 -s -rate 5 -t 2 -ac -timeout 5 -noninteractive -maxtime 300" { // batch09 rate pins
		t.Errorf("minimal-strategy argv %q, want the base argv with -mc 200", got)
	}
	if stdin2 != strings.Join(commonPaths, "\n") {
		t.Error("minimal-strategy stdin is not the common-path list")
	}
}

func TestFFUFallbackWithEngineFakeBinary(t *testing.T) {
	// Fake ffuf: records its argv, consumes stdin, prints two
	// found paths (one per line).
	dir := t.TempDir()
	capture := filepath.Join(dir, "ffuf-argv.txt")
	fake := filepath.Join(dir, "ffuf")
	script := "#!/bin/sh\ncat > /dev/null\necho \"argv: $@\" >> \"$FFUF_CAPTURE\"\necho \"robots.txt\"\necho \"admin\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// Windows twin (Brain v2 Phase B fixround): the
	// extensionless shell script neither resolves nor executes
	// on Windows — tools.Resolve skips non-PE bare names, so
	// the real ffuf on PATH ran instead (proven on the laptop
	// 2026-11-30: outcome "empty", no robots.txt, no argv
	// capture). A .bat in the same dir resolves first and Go
	// exec runs it directly. Planted on every platform so the
	// content assertion below is platform-independent.
	plantFakeFFUFBat(t, dir)
	if raw, err := os.ReadFile(filepath.Join(dir, "ffuf.bat")); err != nil {
		t.Fatalf("ffuf.bat missing: %v", err)
	} else if s := string(raw); !strings.Contains(s, "\r\n") || !strings.Contains(s, "FFUF_CAPTURE") || !strings.Contains(s, "exit /b 0") {
		t.Errorf("ffuf.bat content is not the CRLF fake: %q", s)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("FFUF_CAPTURE", capture)
	// The bundled bin/ can hold a REAL ffuf (work-tree bin/ gained
	// one after this test was written); BundledDir is searched
	// FIRST, so point it at the temp dir too — otherwise the real
	// binary shadows the fake and the test talks to the network.
	t.Setenv(tools.BundledDirEnv, dir)
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true, Strategy: mustPhaseBEngine(t), RunID: "run-1", RunDir: dir}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	out, err := r.ffufFallback(context.Background(), st)
	if err != nil {
		t.Fatalf("ffufFallback: %v", err)
	}
	if len(out.StrategySelections) != 1 {
		t.Fatalf("ffufFallback returned %d selections, want 1", len(out.StrategySelections))
	}
	sel := out.StrategySelections[0]
	if sel.Strategy.Tool != "ffuf" {
		t.Errorf("selection tool %q, want ffuf", sel.Strategy.Tool)
	}
	// The fake found 2 paths (+ the base URL) -> confirmed.
	if sel.Outcome != store.StrategyProductive {
		t.Errorf("selection outcome %q, want productive (2 paths found)", sel.Outcome)
	}
	found := false
	for _, e := range out.Endpoints {
		if strings.HasSuffix(e, "/robots.txt") {
			found = true
		}
	}
	if !found {
		t.Errorf("endpoints %v, want robots.txt", out.Endpoints)
	}
	// The fake received the strategy argv (not the fixed base
	// argv): the recorded argv matches ffufArgvFromStrategy.
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("fake ffuf did not record argv: %v", err)
	}
	wantArgs, _ := ffufArgvFromStrategy(st, &sel.Strategy)
	want := "argv: " + strings.Join(wantArgs, " ") + "\n"
	// On Windows cmd.exe echoes the space before >> as part of
	// the text (the .bat writes `echo argv: %* >> ...`), so the
	// recorded line ends with " \n" — proven live on the laptop
	// 2026-11-30 (fixround-1: `... -s \n` vs want `... -s\n`).
	// The space is real echo noise, not argv content: assert it
	// is there on Windows (so the trim below stays load-bearing
	// instead of silently passing), then trim it before comparing.
	// The comparison still pins the argv content — a genuinely
	// wrong argv fails (see TestNormalizeFakeArgvTrimsEchoSpace
	// and the fixround-2 negative controls in REPORT.md).
	if runtime.GOOS == "windows" {
		if raw := strings.ReplaceAll(string(data), "\r\n", "\n"); !strings.HasSuffix(raw, " \n") {
			t.Errorf("recorded ffuf argv has no trailing echo space on Windows: %q", raw)
		}
	}
	if got := normalizeFakeArgv(string(data)); got != normalizeFakeArgv(want) {
		t.Errorf("fake ffuf argv %q, want %q", got, want)
	}
	// The selection merges into State and WriteArtifacts writes
	// strategy.json.
	st.merge(out)
	if len(st.StrategySelections) != 1 {
		t.Fatalf("State has %d selections after merge, want 1", len(st.StrategySelections))
	}
	if err := WriteArtifacts(dir, st, &RunResult{Target: "example.test", OK: true}); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ArtStrategy))
	if err != nil {
		t.Fatalf("strategy.json missing: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("strategy.json is not a record array: %v", err)
	}
	if len(recs) != 1 || recs[0]["tool"] != "ffuf" || recs[0]["outcome"] != "productive" {
		t.Errorf("strategy.json records: %+v", recs)
	}
	// The DAG's recordStrategyOutcome opens the store in RunDir
	// (= this temp dir) and must close it: on Windows an open
	// handle blocks deletion, which is what failed this test's
	// TempDir cleanup on the laptop. (On Linux removing an open
	// file succeeds, so this is the Windows proof; the
	// /proc/self/fd test in orchestrate_fixround_test.go is the
	// VM proof.)
	if _, err := os.Stat(filepath.Join(dir, "shikari.db")); err == nil {
		if err := os.Remove(filepath.Join(dir, "shikari.db")); err != nil {
			t.Errorf("shikari.db still open after ffufFallback: %v", err)
		}
	}
}

// plantFakeFFUFBat writes the Windows twin of the ffuf fake:
// ffuf.bat in dir. It records its argv to %FFUF_CAPTURE% and
// prints the same two found paths. CRLF endings: cmd.exe reads
// the file, so the script is normalised to \r\n on write. The
// echo uses a space before >> (a bare %*>> with a single-digit
// last token parses as a handle redirect) and the capture path
// is quoted and never immediately followed by >> (the %VAR%>>>
// empty-expansion quirk cannot trigger).
func plantFakeFFUFBat(t *testing.T, dir string) {
	t.Helper()
	bat := "@echo off\necho argv: %* >> \"%FFUF_CAPTURE%\"\necho robots.txt\necho admin\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(dir, "ffuf.bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake ffuf.bat: %v", err)
	}
}

// normalizeFakeArgv normalises a fake binary's argv capture for
// comparison: CRLF -> LF (the .bat writes CRLF), then trailing
// spaces/tabs trimmed per line. The trailing space is cmd.exe
// echo noise — `echo argv: %* >> file` (space before >>, the
// Batch 7 fix for the <digit>>> handle-redirect quirk) echoes
// the space as part of the text, so a Windows capture ends with
// " \n" while the .sh fake's does not. Trimming it is
// normalisation, not weakening: the content (every flag, every
// value, in order) is still compared exactly — a wrong argv
// still fails (TestNormalizeFakeArgvTrimsEchoSpace covers the
// wrong-argv case, and the fixround-2 negative controls corrupt
// the want argv to prove it on the live test).
func normalizeFakeArgv(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.Join(lines, "\n")
}

// TestNormalizeFakeArgvTrimsEchoSpace proves the trim on
// Windows-shaped input (a capture line as cmd.exe writes it:
// CRLF ending + the trailing echo space) and that a genuinely
// wrong argv is NOT normalised into the want. This test passes
// on any platform and fails if the trim is removed — it is the
// VM-side proof for a Windows-only behaviour.
func TestNormalizeFakeArgvTrimsEchoSpace(t *testing.T) {
	win := "argv: -u https://example.test/FUZZ -w - -e .php -mc 200,204,301,302,307,401,403,405,500 -fs 0 -s \r\n"
	want := "argv: -u https://example.test/FUZZ -w - -e .php -mc 200,204,301,302,307,401,403,405,500 -fs 0 -s\n"
	if got := normalizeFakeArgv(win); got != want {
		t.Errorf("Windows-shaped capture %q normalised to %q, want %q", win, got, want)
	}
	lin := "argv: -u https://example.test/FUZZ -w - -e .php -mc 200 -s\n"
	if got := normalizeFakeArgv(lin); got != lin {
		t.Errorf("Linux-shaped capture %q changed by normalise: %q", lin, got)
	}
	// A wrong argv must NOT normalise into the want: dropping
	// -e .php changes the content, and no amount of trimming
	// can hide it.
	wrong := "argv: -u https://example.test/FUZZ -w - -mc 200,204,301,302,307,401,403,405,500 -fs 0 -s \r\n"
	if got := normalizeFakeArgv(wrong); got == want {
		t.Errorf("wrong argv normalised into the want: %q", got)
	}
}

func TestDAGStrategySelectionsMerge(t *testing.T) {
	st := NewState("example.test", "https://example.test")
	st.merge(&StepOutput{StrategySelections: []strategy.Selection{
		{Strategy: strategy.Strategy{Tool: "ffuf"}, Outcome: "empty"},
	}})
	st.merge(&StepOutput{StrategySelections: []strategy.Selection{
		{Strategy: strategy.Strategy{Tool: "nuclei"}, Outcome: "confirmed"},
	}})
	if len(st.StrategySelections) != 2 {
		t.Fatalf("State has %d selections, want 2", len(st.StrategySelections))
	}
	if st.StrategySelections[0].Strategy.Tool != "ffuf" || st.StrategySelections[1].Strategy.Tool != "nuclei" {
		t.Errorf("selections out of order: %+v", st.StrategySelections)
	}
}

func TestWriteArtifactsStrategyJSONEmpty(t *testing.T) {
	dir := t.TempDir()
	st := NewState("example.test", "https://example.test")
	if err := WriteArtifacts(dir, st, &RunResult{Target: "example.test", OK: true}); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ArtStrategy))
	if err != nil {
		t.Fatalf("strategy.json missing: %v", err)
	}
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Errorf("strategy.json with no selections = %q, want []", string(raw))
	}
}

func TestDAGRunIDDefault(t *testing.T) {
	d, err := DefaultDAG(Config{Target: "example.test", Safe: true})
	if err != nil {
		t.Fatalf("DefaultDAG: %v", err)
	}
	if d.RunID == "" {
		t.Error("DefaultDAG did not generate a RunID")
	}
	d2, err := DefaultDAG(Config{Target: "example.test", Safe: true, RunID: "fixed-1"})
	if err != nil {
		t.Fatalf("DefaultDAG: %v", err)
	}
	if d2.RunID != "fixed-1" {
		t.Errorf("DefaultDAG RunID %q, want fixed-1", d2.RunID)
	}
	if d.Strategy != nil {
		t.Error("DefaultDAG without a Strategy set one")
	}
}
