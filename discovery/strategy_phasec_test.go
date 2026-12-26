package discovery_test

// Brain v2 Phase C C2 — H3 tests (DESIGN.md §8 C2).
//
// TestWireAllRunnersUseStrategy runs every discovery-loop tool
// against fake binaries under several engine seeds and proves the
// strategy changes the invocation: for fragment-bearing tools the
// recorded argv differs across seeds; for every tool the selected
// Variants differ (selection-delta). The discovery functions take
// rendered fragments (not a strategy — the package cannot import
// core/strategy without closing an import cycle), so the test
// selects with the engine and passes strat.Fragments, exactly as
// main.go does. TestStrategyFallbackBaseline proves the §4.5
// fallback: nil fragments leave the runner's argv byte-identical
// to the pre-Phase-C argv.
//
// This file is package discovery_test (external): the discovery
// package itself cannot import core/strategy (strategy -> store ->
// discovery would cycle), but the external test package can.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

func phasecEngine(t *testing.T, seed string) *strategy.Engine {
	t.Helper()
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	approvals := map[string]bool{}
	for v := range tools.KnownApproveValues {
		approvals[v] = true
	}
	e, err := strategy.NewEngine(profs, nil, approvals, seed, 0)
	if err != nil {
		t.Fatalf("NewEngine(%q): %v", seed, err)
	}
	return e
}

func phasecSelect(t *testing.T, eng *strategy.Engine, tool string, index int) strategy.Strategy {
	t.Helper()
	s, err := eng.Select(tool, strategy.InvocationContext{Tool: tool, Phase: "discover", Target: "example.com", TargetType: "unknown", RunID: "phasec-test", Index: index})
	if err != nil {
		t.Fatalf("Select(%s): %v", tool, err)
	}
	return s
}

func phasecVariantSig(s strategy.Strategy) string {
	vs := append([]string{}, s.Variants...)
	sort.Strings(vs)
	return strings.Join(vs, "|")
}

// plantPhasecFake plants a fake binary `name` in dir: an
// extensionless shell script that records its argv to $CAPTURE and
// prints nothing (every crawl parser tolerates empty output), plus
// its .bat twin (CRLF, space before >> — §1.3 rule 1).
func plantPhasecFake(t *testing.T, dir, name, captureEnv string) {
	t.Helper()
	script := "#!/bin/sh\necho \"argv: $@\" >> \"$" + captureEnv + "\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
	bat := "@echo off\necho argv: %* >> \"%" + captureEnv + "%\"\nexit /b 0\n"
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

func phasecScope() *core.Scope {
	return &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
}

func phasecInv() *discovery.Inventory {
	return &discovery.Inventory{
		Target: "example.com",
		Endpoints: []discovery.Endpoint{
			{URL: "https://example.com/", Method: "GET"},
			{URL: "https://example.com/app.js", Method: "GET"},
		},
	}
}

var phasecSeeds = []string{"phasec-a", "phasec-b", "phasec-c", "phasec-d"}

func phasecDistinct(in []string) int {
	seen := map[string]bool{}
	for _, s := range in {
		seen[s] = true
	}
	return len(seen)
}

// phasecNormalizeArgv replaces per-run temp paths (/tmp/... — the
// runners stage hosts files, reports and output dirs in fresh temp
// dirs per invocation) with a placeholder, so an argv difference
// across seeds proves the STRATEGY fragments differ, not the temp
// dir name.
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

// phasecTmpPathStaged covers staged temp files under a non-/tmp
// TMPDIR (workspace gotmp on the VM, where /tmp is a 512M tmpfs):
// runners stage "shikari-<tool>-<rand>" files/dirs there, and the
// /tmp/-only pattern let the random suffix through, so identical
// argv across seeds read as 4 distinct (NEXT18 suite). Anchored to
// a whitespace/start + absolute path whose basename starts
// "shikari-", so URLs/flags/target paths are never masked.
var phasecTmpPathStaged = regexp.MustCompile(`(^|\s)/[^\s]*?/shikari-[^\s]+`)

func phasecNormalizeArgv(s string) string {
	s = phasecTmpPath.ReplaceAllString(s, "<tmp>")
	s = phasecTmpPathWin.ReplaceAllString(s, "<tmp>")
	s = phasecTmpPathWinSlash.ReplaceAllString(s, "${1}<tmp>")
	s = phasecTmpPathStaged.ReplaceAllString(s, "${1}<tmp>")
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
		`argv: -i /home/u/workspace/gotmp/shikari-hosts-321.txt -c 2`:                        `argv: -i <tmp> -c 2`,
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

func phasecCapture(t *testing.T, capture string) string {
	t.Helper()
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("no argv capture at %s: %v", capture, err)
	}
	return strings.TrimRight(string(data), "\n")
}

// phasecCrawl is one direct discovery-loop tool under test.
type phasecCrawl struct {
	name string // subtest name (= tool name)
	tool string // profile/tool name for the selection
	idx  int    // position in DiscoveryTools (the selection Index)
	frag bool   // the profile carries argv fragments that apply here
	run  func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus
}

var phasecCrawls = []phasecCrawl{
	// phase374: katana runner safety-pins -d/-jc/-rl/-fs; fragments collide, runner wins, argv identical across seeds is correct.
	{"katana", "katana", 0, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunKatana(nil, s, bus, inv, outDir, frags)
	}},
	{"gospider", "gospider", 1, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunGospider(s, bus, inv, outDir, []string{"https://example.com"}, frags)
	}},
	{"hakrawler", "hakrawler", 2, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunHakrawler(s, bus, inv, outDir, []string{"https://example.com"}, frags)
	}},
	{"cariddi", "cariddi", 3, true, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunCariddi(s, bus, inv, outDir, []string{"https://example.com"}, frags)
	}},
	{"subjs", "subjs", 4, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunSubjs(s, bus, inv, outDir, []string{"https://example.com"}, frags)
	}},
	{"getJS", "getJS", 5, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunGetJS(s, bus, inv, outDir, []string{"https://example.com"}, false, frags)
	}},
	{"page-fetch", "page-fetch", 6, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunPageFetch(s, bus, inv, outDir, frags)
	}},
	{"sourcemapper", "sourcemapper", 7, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunSourceMapper(s, bus, inv, outDir, frags)
	}},
	{"urlfinder", "urlfinder", 8, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunURLFinder(s, bus, inv, outDir, []string{"https://example.com"}, frags)
	}},
	{"uro", "uro", 9, false, func(s *core.Scope, bus *core.Bus, inv *discovery.Inventory, outDir string, frags []string) discovery.ToolStatus {
		return discovery.RunUro(s, bus, inv, outDir, frags)
	}},
}

func TestWireAllRunnersUseStrategy(t *testing.T) {
	toolsDir := t.TempDir()
	captures := map[string]string{}
	for _, c := range phasecCrawls {
		env := "PHASEC_" + strings.ToUpper(strings.ReplaceAll(c.name, "-", "_")) + "_CAPTURE"
		captures[c.name] = filepath.Join(t.TempDir(), c.name+".argv")
		t.Setenv(env, captures[c.name])
		plantPhasecFake(t, toolsDir, c.name, env)
	}
	// amass + assetfinder are the subfinder chain's fallbacks
	// (pipelines.json: subfinder -> amass -> assetfinder): the
	// subfinder fake yields 0 names, so the chain falls through to
	// them. Without fakes the REAL binaries resolve from PATH
	// (D:\tools\go\bin on the laptop) and each burns its 300s
	// runTool timeout on live enumeration — the subdomains subtest
	// took ~900s and the package hit the 10m panic (C2 fixround
	// F5). They take no strategy here (DAG tools, not H3).
	for _, name := range []string{"naabu", "nmap", "subfinder", "amass", "assetfinder", "dnsx", "httpx"} {
		env := "PHASEC_" + strings.ToUpper(name) + "_CAPTURE"
		captures[name] = filepath.Join(t.TempDir(), name+".argv")
		t.Setenv(env, captures[name])
		plantPhasecFake(t, toolsDir, name, env)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv(tools.BundledDirEnv, toolsDir)

	for _, c := range phasecCrawls {
		t.Run(c.name, func(t *testing.T) {
			var variantSigs, argvSigs []string
			for _, seed := range phasecSeeds {
				if err := os.WriteFile(captures[c.name], []byte{}, 0o644); err != nil {
					t.Fatal(err)
				}
				strat := phasecSelect(t, phasecEngine(t, seed), c.tool, c.idx)
				st := c.run(phasecScope(), core.NewBus(), phasecInv(), t.TempDir(), strat.Fragments)
				if !st.Ran {
					t.Fatalf("seed %s: %s did not run: %q", seed, c.name, st.Note)
				}
				variantSigs = append(variantSigs, phasecVariantSig(strat))
				argvSigs = append(argvSigs, phasecNormalizeArgv(phasecCapture(t, captures[c.name])))
			}
			if phasecDistinct(variantSigs) < 2 {
				t.Errorf("%s variants never differ across seeds: %v", c.name, variantSigs)
			}
			if c.frag && phasecDistinct(argvSigs) < 2 {
				t.Errorf("%s argv never differs across seeds (fragment-bearing tool): %v", c.name, argvSigs)
			}
			if !c.frag && phasecDistinct(argvSigs) != 1 {
				t.Errorf("%s (no fragments) argv must be identical across seeds, got %d distinct: %v", c.name, phasecDistinct(argvSigs), argvSigs)
			}
		})
	}

	// RunPorts: naabu (16) + nmap (17) via the PortStrats.
	t.Run("ports", func(t *testing.T) {
		var variantSigs, naabuArgv, nmapArgv []string
		for _, seed := range phasecSeeds {
			for _, name := range []string{"naabu", "nmap"} {
				if err := os.WriteFile(captures[name], []byte{}, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			eng := phasecEngine(t, seed)
			naabuStrat := phasecSelect(t, eng, "naabu", 16)
			nmapStrat := phasecSelect(t, eng, "nmap", 17)
			_, statuses := discovery.RunPorts(phasecScope(), core.NewBus(), t.TempDir(), discovery.PortStrats{Naabu: naabuStrat.Fragments, Nmap: nmapStrat.Fragments})
			for _, want := range []string{"naabu", "nmap"} {
				found := false
				for _, st := range statuses {
					if st.Tool == want {
						found = true
						if !st.Ran {
							t.Fatalf("seed %s: %s did not run: %q", seed, want, st.Note)
						}
					}
				}
				if !found {
					t.Fatalf("seed %s: no %s status in %v", seed, want, statuses)
				}
			}
			variantSigs = append(variantSigs, phasecVariantSig(naabuStrat)+" / "+phasecVariantSig(nmapStrat))
			naabuArgv = append(naabuArgv, phasecNormalizeArgv(phasecCapture(t, captures["naabu"])))
			nmapArgv = append(nmapArgv, phasecNormalizeArgv(phasecCapture(t, captures["nmap"])))
		}
		if phasecDistinct(variantSigs) < 2 {
			t.Errorf("ports variants never differ across seeds: %v", variantSigs)
		}
		// phase374: naabu runner safety-pins -top-ports/-rate/-Pn;
		// strategy fragments collide and runner wins. Variant
		// selection still differs (asserted above).
		if phasecDistinct(naabuArgv) != 1 {
			t.Errorf("naabu argv must be safety-pinned identical across seeds, got %d distinct: %v", phasecDistinct(naabuArgv), naabuArgv)
		}
		if phasecDistinct(nmapArgv) < 2 {
			t.Errorf("nmap argv never differs across seeds: %v", nmapArgv)
		}
	})

	// RunSubdomains: subfinder (13) + dnsx (14) + httpx (15) via
	// the SubdomainStrats.
	t.Run("subdomains", func(t *testing.T) {
		var variantSigs, subfinderArgv, dnsxArgv, httpxArgv []string
		for _, seed := range phasecSeeds {
			for _, name := range []string{"subfinder", "dnsx", "httpx"} {
				if err := os.WriteFile(captures[name], []byte{}, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			eng := phasecEngine(t, seed)
			subStrat := phasecSelect(t, eng, "subfinder", 13)
			dnsxStrat := phasecSelect(t, eng, "dnsx", 14)
			httpxStrat := phasecSelect(t, eng, "httpx", 15)
			_, statuses := discovery.RunSubdomains(phasecScope(), core.NewBus(), t.TempDir(), discovery.SubdomainStrats{Subfinder: subStrat.Fragments, Dnsx: dnsxStrat.Fragments, Httpx: httpxStrat.Fragments})
			for _, want := range []string{"subfinder", "dnsx", "httpx"} {
				found := false
				for _, st := range statuses {
					if st.Tool == want {
						found = true
						if !st.Ran {
							t.Fatalf("seed %s: %s did not run: %q", seed, want, st.Note)
						}
					}
				}
				if !found {
					t.Fatalf("seed %s: no %s status in %v", seed, want, statuses)
				}
			}
			variantSigs = append(variantSigs, phasecVariantSig(subStrat)+" / "+phasecVariantSig(dnsxStrat)+" / "+phasecVariantSig(httpxStrat))
			subfinderArgv = append(subfinderArgv, phasecNormalizeArgv(phasecCapture(t, captures["subfinder"])))
			dnsxArgv = append(dnsxArgv, phasecNormalizeArgv(phasecCapture(t, captures["dnsx"])))
			httpxArgv = append(httpxArgv, phasecNormalizeArgv(phasecCapture(t, captures["httpx"])))
		}
		if phasecDistinct(variantSigs) < 2 {
			t.Errorf("subdomains variants never differ across seeds: %v", variantSigs)
		}
		if phasecDistinct(subfinderArgv) < 2 {
			t.Errorf("subfinder argv never differs across seeds: %v", subfinderArgv)
		}
		if phasecDistinct(dnsxArgv) < 2 {
			t.Errorf("dnsx argv never differs across seeds: %v", dnsxArgv)
		}
		// phase374: httpx runner pins probe set/rate; only -x HEAD
		// fragment applies and selection is stable across seeds.
		if phasecDistinct(httpxArgv) != 1 {
			t.Errorf("httpx argv must be safety-pinned identical across seeds, got %d distinct: %v", phasecDistinct(httpxArgv), httpxArgv)
		}
	})
}

func TestStrategyFallbackBaseline(t *testing.T) {
	// Nil fragments: the katana argv is the fixed baseline (no
	// fragment tokens), byte-identical to the pre-Phase-C argv.
	toolsDir := t.TempDir()
	env := "PHASEC_KATANA_CAPTURE"
	capture := filepath.Join(t.TempDir(), "katana.argv")
	t.Setenv(env, capture)
	plantPhasecFake(t, toolsDir, "katana", env)
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv(tools.BundledDirEnv, toolsDir)
	st := discovery.RunKatana(nil, phasecScope(), core.NewBus(), phasecInv(), t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("nil frags: katana did not run: %q", st.Note)
	}
	got := phasecCapture(t, capture)
	for _, frag := range []string{"-cs"} {
		if strings.Contains(got, frag) {
			t.Errorf("nil frags argv carries a fragment %q: %q", frag, got)
		}
	}
	for _, base := range []string{"-u https://example.com", "-jsonl", "-silent", "-d 3", "-jc", "-rl 5"} {
		if !strings.Contains(got, base) {
			t.Errorf("nil frags argv lost base token %q: %q", base, got)
		}
	}
	// Budget exhausted: SelectWithinBudget with Index >= budget
	// returns nil, so the same call produces the same argv.
	eng := phasecEngine(t, "phasec-a")
	s, err := eng.SelectWithinBudget("katana", strategy.InvocationContext{Tool: "katana", Phase: "discover", Target: "example.com", TargetType: "unknown", RunID: "phasec-test", Index: strategy.DefaultStrategyBudget})
	if err != nil {
		t.Fatalf("SelectWithinBudget: %v", err)
	}
	if s != nil {
		t.Fatalf("budget-exhausted Select returned a strategy: %+v", s)
	}
	if err := os.WriteFile(capture, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	st = discovery.RunKatana(nil, phasecScope(), core.NewBus(), phasecInv(), t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("budget-exhausted run: katana did not run: %q", st.Note)
	}
	got2 := phasecCapture(t, capture)
	if got2 != got {
		t.Errorf("budget-exhausted argv %q, want byte-identical to nil-frags argv %q", got2, got)
	}
}
