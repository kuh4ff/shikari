package orchestrate

// Brain v2 Phase C C2 — H2/H2b tests (DESIGN.md §8 C2).
//
// TestWireAllRunnersUseStrategy runs every DAG step runner against
// fake binaries under several engine seeds and proves the strategy
// changes the invocation: for fragment-bearing tools the recorded
// argv differs across seeds; for every tool the selected Variants
// differ (selection-delta). TestStrategyFallbackBaseline proves the
// §4.5 fallback: a nil engine (or a budget-exhausted Select) leaves
// the runner's argv byte-identical to the pre-Phase-C argv.
// TestDAGFallbackOrderVariesByRunID proves H2b: the fallback order
// rotates deterministically with the run ID while the in-process
// fallbacks stay terminal.

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/core/strategy"
	"shikari/tools"
)

func phasecEngine(t *testing.T, seed string) *strategy.Engine {
	t.Helper()
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	e, err := strategy.NewEngine(profs, nil, map[string]bool{}, seed, 0)
	if err != nil {
		t.Fatalf("NewEngine(%q): %v", seed, err)
	}
	return e
}

// plantPhasecFake plants a fake binary `name` in dir: an
// extensionless shell script (the Linux execution path) that
// records its argv to $CAPTURE and prints nothing (every H2 parser
// tolerates empty output), plus its .bat twin (CRLF, space before
// >> — §1.3 rule 1) for the Windows path. captureEnv names the env
// var holding the capture file path.
func plantPhasecFake(t *testing.T, dir, name, captureEnv string) {
	t.Helper()
	script := "#!/bin/sh\necho \"argv: $@\" >> \"$" + captureEnv + "\"\nif [ \"$1\" = \"-version\" ]; then echo v4.2.0; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
	bat := "@echo off\necho argv: %* >> \"%" + captureEnv + "%\"\nif \"%1\"==\"-version\" echo v4.2.0\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake %s.bat: %v", name, err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, name+".bat")); err != nil {
		t.Fatalf("%s.bat missing: %v", name, err)
	} else if s := string(raw); !strings.Contains(s, "\r\n") || !strings.Contains(s, captureEnv) || !strings.Contains(s, "exit /b 0") {
		t.Errorf("%s.bat is not the CRLF fake: %q", name, s)
	}
}

func phasecRunner(t *testing.T, dir, seed string) (*runnerEnv, *State) {
	t.Helper()
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true, Strategy: phasecEngine(t, seed), RunID: "phasec-test", RunDir: dir}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	st.Subdomains = []string{"a.example.test", "b.example.test"}
	st.LiveHosts = []string{"https://a.example.test", "https://b.example.test"}
	return r, st
}

// phasecStep is one H2 step runner under test.
type phasecStep struct {
	name string // subtest name (unique)
	tool string // profile/tool name for the selection
	// run invokes the step runner on a fresh runnerEnv/State.
	run  func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error)
	frag bool // the profile carries argv fragments that apply on this path
}

var phasecSteps = []phasecStep{
	{"subfinder", "subfinder", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.subfinder(ctx, st) }, true},
	{"amass", "amass", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.amass(ctx, st) }, true},
	{"assetfinder", "assetfinder", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.assetfinder(ctx, st) }, false},
	{"httpx", "httpx", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.httpx(ctx, st) }, true},
	{"naabu", "naabu", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.naabu(ctx, st) }, true},
	{"nmap", "nmap", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.nmap(ctx, st) }, true},
	{"katana", "katana", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.katana(ctx, st) }, true},
	{"gau", "gau", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.gau(ctx, st) }, true},
	{"waybackurls", "waybackurls", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.waybackurls(ctx, st) }, false},
	{"webanalyze", "webanalyze", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) { return r.webanalyze(ctx, st) }, false},
	{"httpx-tech-detect", "httpx", func(ctx context.Context, r *runnerEnv, st *State) (*StepOutput, error) {
		return r.httpxTechDetect(ctx, st)
	}, true},
}

func TestWireAllRunnersUseStrategy(t *testing.T) {
	toolsDir := t.TempDir()
	// One capture file per binary; the fake appends one "argv: ..."
	// line per invocation.
	captures := map[string]string{}
	for _, name := range []string{"subfinder", "amass", "assetfinder", "httpx", "httprobe", "naabu", "nmap", "katana", "gau", "waybackurls", "webanalyze", "gobuster"} {
		env := "PHASEC_" + strings.ToUpper(name) + "_CAPTURE"
		captures[name] = filepath.Join(t.TempDir(), name+".argv")
		t.Setenv(env, captures[name])
		plantPhasecFake(t, toolsDir, name, env)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv(tools.BundledDirEnv, toolsDir)

	seeds := []string{"phasec-a", "phasec-b", "phasec-c", "phasec-d"}
	for _, step := range phasecSteps {
		t.Run(step.name, func(t *testing.T) {
			var variantSigs, argvSigs []string
			for _, seed := range seeds {
				// The fake appends to the capture file: truncate
				// before each seed so the argv read is that
				// seed's invocation only.
				if err := os.WriteFile(captures[step.tool], []byte{}, 0o644); err != nil {
					t.Fatal(err)
				}
				outDir := t.TempDir()
				r, st := phasecRunner(t, outDir, seed)
				out, err := step.run(context.Background(), r, st)
				if err != nil {
					t.Fatalf("seed %s: %v", seed, err)
				}
				if len(out.StrategySelections) != 1 {
					t.Fatalf("seed %s: %d selections, want 1", seed, len(out.StrategySelections))
				}
				sel := out.StrategySelections[0]
				if sel.Strategy.Tool != step.tool {
					t.Errorf("seed %s: selection tool %q, want %q", seed, sel.Strategy.Tool, step.tool)
				}
				vs := append([]string{}, sel.Strategy.Variants...)
				sort.Strings(vs)
				variantSigs = append(variantSigs, strings.Join(vs, "|"))
				data, err := os.ReadFile(captures[step.tool])
				if err != nil {
					t.Fatalf("seed %s: no argv capture: %v", seed, err)
				}
				argvSigs = append(argvSigs, normalizeFakeArgv(string(data)))
			}
			if distinct(variantSigs) < 2 {
				t.Errorf("variants never differ across seeds %v: %v", seeds, variantSigs)
			}
			if step.frag && distinct(phasecNormalized(argvSigs)) < 2 {
				t.Errorf("argv never differs across seeds %v (fragment-bearing tool): %v", seeds, argvSigs)
			}
			if !step.frag && distinct(phasecNormalized(argvSigs)) != 1 {
				t.Errorf("no-fragment tool argv must be identical across seeds, got %d distinct: %v", distinct(phasecNormalized(argvSigs)), argvSigs)
			}
		})
	}

	// gobusterFallback is not a step method but a fallback runner:
	// same seed-delta proof, with the built-in wordlist intact.
	t.Run("gobuster", func(t *testing.T) {
		var variantSigs, argvSigs []string
		for _, seed := range seeds {
			if err := os.WriteFile(captures["gobuster"], []byte{}, 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := t.TempDir()
			r, st := phasecRunner(t, outDir, seed)
			out, err := r.gobusterFallback(context.Background(), st)
			if err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			if len(out.StrategySelections) != 1 {
				t.Fatalf("seed %s: %d selections, want 1", seed, len(out.StrategySelections))
			}
			sel := out.StrategySelections[0]
			if sel.Strategy.Tool != "gobuster" {
				t.Errorf("seed %s: selection tool %q, want gobuster", seed, sel.Strategy.Tool)
			}
			vs := append([]string{}, sel.Strategy.Variants...)
			sort.Strings(vs)
			variantSigs = append(variantSigs, strings.Join(vs, "|"))
			data, err := os.ReadFile(captures["gobuster"])
			if err != nil {
				t.Fatalf("seed %s: no argv capture: %v", seed, err)
			}
			argvSigs = append(argvSigs, normalizeFakeArgv(string(data)))
		}
		if distinct(variantSigs) < 2 {
			t.Errorf("gobuster variants never differ across seeds: %v", variantSigs)
		}
		if distinct(phasecNormalized(argvSigs)) < 2 {
			t.Errorf("gobuster argv never differs across seeds: %v", argvSigs)
		}
		// The fallback wordlist is the built-in common-path list
		// by design: every recorded argv must carry a -w pointing
		// at a shikari-gobuster-*.txt temp file, never a SecLists
		// path the strategy might have supplied.
		for _, argv := range argvSigs {
			if !strings.Contains(argv, "shikari-gobuster-") || !strings.Contains(argv, "-w") {
				t.Errorf("gobuster argv lost the built-in wordlist: %q", argv)
			}
		}
	})
}

func distinct(in []string) int {
	seen := map[string]bool{}
	for _, s := range in {
		seen[s] = true
	}
	return len(seen)
}

// phasecNormalizeArgv replaces per-run temp paths (/tmp/... — the
// gobuster fallback stages its wordlist in a fresh temp file per
// invocation) with a placeholder, so an argv difference across
// seeds proves the STRATEGY fragments differ, not the temp file
// name. The raw argv is kept separately where a test asserts on
// the temp path itself (the gobuster wordlist check).
var phasecTmpPath = regexp.MustCompile(`/tmp/[^\s]+`)

// phasecTmpPathWin / phasecTmpPathWinSlash cover Windows drive
// paths (D:\tools\temp on the laptop, either slash form): the
// /tmp/-only regex let those through, so the no-fragments subtests
// saw 4 distinct argv (C2 fixround F2). A drive-letter pattern (not
// os.TempDir()) so the normalizer works wherever %TEMP% points and
// stays unit-testable on Linux. In these tests the only drive
// paths in argv are staged temp files — flags and URLs never carry
// one — so nothing real is masked. phasecTrailingWS trims trailing
// whitespace per line: the .bat capture lines end with a trailing
// space (space before >>, §1.3 rule 1) plus \r (CRLF) — without
// the trim the argv comparison sees the echo, not the argv (C2
// fixround F1).
var phasecTmpPathWin = regexp.MustCompile(`[A-Za-z]:\\[^\s]+`)

// The slash form needs a guard: without it the pattern would also
// match the "s:/" inside "https://…" (a URL scheme ends in a
// letter + ":/"). The (^|[^A-Za-z]) prefix keeps the char before
// the drive letter (re-inserted as $1); a scheme letter before
// the colon never matches.
var phasecTmpPathWinSlash = regexp.MustCompile(`(^|[^A-Za-z])[A-Za-z]:/[^\s]+`)
var phasecTrailingWS = regexp.MustCompile(`(?m)[ \t\r]+$`)

func phasecNormalizeArgv(s string) string {
	s = phasecTmpPath.ReplaceAllString(s, "<tmp>")
	s = phasecTmpPathWin.ReplaceAllString(s, "<tmp>")
	s = phasecTmpPathWinSlash.ReplaceAllString(s, "${1}<tmp>")
	return phasecTrailingWS.ReplaceAllString(s, "")
}

// TestPhasecNormalizeArgvWindowsPaths proves the F2 normalizer: a
// Windows temp path in either slash form collapses to <tmp>, while
// URLs and flags pass through untouched. Negative control: revert
// the Win patterns and this test fails on the un-normalized
// D:\tools\temp paths.
func TestPhasecNormalizeArgvWindowsPaths(t *testing.T) {
	cases := map[string]string{
		`argv: -i D:\tools\temp\shikari-hosts-123.txt`:                                       `argv: -i <tmp>`,
		`argv: -o D:/tools/temp/shikari-pagefetch-456 --x`:                                   `argv: -o <tmp> --x`,
		`argv: -i /tmp/shikari-hosts-789.txt`:                                                `argv: -i <tmp>`,
		`argv: -url https://example.com/app.js -output D:\tools\temp\shikari-sourcemapper-1`: `argv: -url https://example.com/app.js -output <tmp>`,
		`argv: -h https://example.com -Format json -o <tmp>`:                                 `argv: -h https://example.com -Format json -o <tmp>`,
		// A .bat capture line ends " <space>\r" (space before >>,
		// CRLF): both the Win path and the trailing junk collapse.
		"argv: -o D:\\tools\\temp\\shikari-nikto-1\\nikto.json \r": `argv: -o <tmp>`,
	}
	for in, want := range cases {
		if got := phasecNormalizeArgv(in); got != want {
			t.Errorf("phasecNormalizeArgv(%q) = %q, want %q", in, got, want)
		}
	}
}

func phasecNormalized(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, phasecNormalizeArgv(s))
	}
	return out
}

func TestStrategyFallbackBaseline(t *testing.T) {
	// Nil engine: strategyArgs returns the base argv unchanged.
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	base := []string{"-d", "example.test", "-silent", "-json"}
	args, sel := r.strategyArgs(st, "subfinder", base...)
	if sel != nil {
		t.Error("nil engine returned a selection")
	}
	if strings.Join(args, " ") != strings.Join(base, " ") {
		t.Errorf("nil engine changed argv: %v, want %v", args, base)
	}
	// Budget exhausted: SelectWithinBudget with Index >= budget
	// returns nil, so the runner's argv is the base argv too.
	eng := phasecEngine(t, "phasec-a")
	s, err := eng.SelectWithinBudget("subfinder", strategy.InvocationContext{Tool: "subfinder", Phase: "discover", Target: "example.test", TargetType: "unknown", RunID: "phasec-test", Index: strategy.DefaultStrategyBudget})
	if err != nil {
		t.Fatalf("SelectWithinBudget: %v", err)
	}
	if s != nil {
		t.Errorf("budget-exhausted Select returned a strategy: %+v", s)
	}
	// Within budget (Index 0) the same engine selects.
	s, err = eng.SelectWithinBudget("subfinder", strategy.InvocationContext{Tool: "subfinder", Phase: "discover", Target: "example.test", TargetType: "unknown", RunID: "phasec-test", Index: 0})
	if err != nil || s == nil {
		t.Fatalf("in-budget Select returned nil, err %v", err)
	}
}

func TestDAGFallbackOrderVariesByRunID(t *testing.T) {
	step := &Step{
		ID: StepSubdomains,
		Fallbacks: []NamedRunner{
			{Name: "amass"},
			{Name: "assetfinder"},
			{Name: "builtin-http-probe"},
		},
	}
	// Nil engine: declared order, in-process fallback last as
	// declared.
	d := &DAG{Strategy: nil, RunID: "run-1"}
	if got := namesOf(d.orderedFallbacks(step)); strings.Join(got, ",") != "amass,assetfinder,builtin-http-probe" {
		t.Errorf("nil engine order %v, want declared order", got)
	}
	// Seeded engine: the binary fallbacks rotate with the run ID
	// while the in-process fallback stays terminal. The run-ID
	// set is chosen so the sha256 rotation covers both offsets
	// (run-1/2 hash to offset 0, run-9/10/12/15 to offset 1 —
	// verified against the hash; the rotation is deterministic,
	// so the same IDs always rotate).
	orders := map[string]bool{}
	for _, runID := range []string{"run-1", "run-2", "run-9", "run-10", "run-12", "run-15"} {
		d := &DAG{Strategy: phasecEngine(t, "phasec-a"), RunID: runID}
		got := namesOf(d.orderedFallbacks(step))
		if got[len(got)-1] != "builtin-http-probe" {
			t.Errorf("run %s: in-process fallback not terminal: %v", runID, got)
		}
		orders[strings.Join(got, ",")] = true
	}
	if len(orders) < 2 {
		t.Errorf("fallback order never rotates across run IDs: %v", orders)
	}
}

func namesOf(fbs []NamedRunner) []string {
	out := make([]string, 0, len(fbs))
	for _, fb := range fbs {
		out = append(out, fb.Name)
	}
	return out
}
