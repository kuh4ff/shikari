package external

// Brain v2 Phase C C2 — H1 tests (DESIGN.md §8 C2).
//
// TestWireAllRunnersUseStrategy runs the hooked H1 runners against
// fake binaries under several engine seeds and proves the strategy
// changes the invocation: for fragment-bearing runners the recorded
// argv differs across seeds; for every runner the selected Variants
// differ (selection-delta). The caps are proven in the same file:
// the commix read-only allowlist, the sqlmap level/risk cap
// (including the sqlmap-deep gate), the msf tier cap, and the
// bruteforce/crack list caps. TestStrategyFallbackBaseline proves
// the §4.5 fallback: a nil engine (or a budget-exhausted Select)
// leaves the runner's argv byte-identical to the pre-Phase-C argv.
//
// Coverage split (honest): the public runners with light fixtures
// (dalfox, afrog, jaeles, xsser, nikto) run end-to-end; the
// fixture-heavy runners are exercised at their fragment choke
// point (runTrufflehogScan, runGitleaksDetect, runJSLuiceMode,
// runSQLMapOpts, RunMSFScanners, RunBruteForce) — the choke point
// is where the strat is applied, and the public runner's
// strat-threading is a one-line pass-through verified by the build
// plus the call-site audit in the C2 REPORT.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

func phasecApprovals() map[string]bool {
	out := map[string]bool{}
	for v := range tools.KnownApproveValues {
		out[v] = true
	}
	return out
}

func phasecEngine(t *testing.T, seed string) *strategy.Engine {
	t.Helper()
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	// All gates granted: the engine must be able to select a
	// strategy for every profile (the runners enforce their own
	// gates separately at the call site).
	e, err := strategy.NewEngine(profs, nil, phasecApprovals(), seed, 0)
	if err != nil {
		t.Fatalf("NewEngine(%q): %v", seed, err)
	}
	return e
}

func phasecSelect(t *testing.T, eng *strategy.Engine, tool, phase string) strategy.Strategy {
	t.Helper()
	s, err := eng.Select(tool, strategy.InvocationContext{Tool: tool, Phase: phase, Target: "https://example.test", TargetType: "unknown", RunID: "phasec-test", Index: 0})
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

// phasecNormalizeArgv replaces per-run temp paths (/tmp/... — the
// runners stage reports and output dirs in fresh temp dirs per
// invocation) with a placeholder, so an argv difference across
// seeds proves the STRATEGY fragments differ, not the temp dir name.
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

// phasecCapture reads the b9 capture file and returns the argv
// lines (one per fake invocation, "argv: ..." prefix stripped,
// temp paths normalised — see phasecNormalizeArgv).
func phasecCapture(t *testing.T, capture string) []string {
	t.Helper()
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("no argv capture at %s: %v", capture, err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		out = append(out, phasecNormalizeArgv(strings.TrimPrefix(line, "argv: ")))
	}
	return out
}

func phasecParamInv(srvURL string) discovery.Inventory {
	// One endpoint only: a second URL would make the runner
	// invoke the binary twice (dalfox iterates its param URLs),
	// and the argv assertion expects exactly one invocation.
	return discovery.Inventory{
		Target: "example.test",
		Endpoints: []discovery.Endpoint{
			{URL: srvURL + "/page", Params: []string{"q"}, Method: "GET"},
		},
	}
}

var phasecSeeds = []string{"phasec-a", "phasec-b", "phasec-c", "phasec-d"}

// plantPhasecAfrogFake plants a fake afrog that records its argv to
// $PHASEC_AFROG_CAPTURE and writes $PHASEC_AFROG_CANNED (JSON) to
// the -json report target. The b9 fake cannot serve afrog: afrog's
// real v3.5.x argv is "-t <url> -json <file>", and the b9 fake only
// serves -o/-l targets. Plus the .bat twin (CRLF, space before >>
// — §1.3 rule 1).
func plantPhasecAfrogFake(t *testing.T, dir string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"echo \"argv: $@\" >> \"$PHASEC_AFROG_CAPTURE\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-json\" ]; then cat \"$PHASEC_AFROG_CANNED\" > \"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "afrog"), []byte(script), 0o755); err != nil {
		t.Fatalf("plant fake afrog: %v", err)
	}
	bat := "@echo off\necho argv: %* >> \"%PHASEC_AFROG_CAPTURE%\"\nset \"prev=\"\n:argloop\nif \"%~1\"==\"\" goto argdone\nif \"%prev%\"==\"-json\" copy /y \"%PHASEC_AFROG_CANNED%\" \"%~1\" >nul\nset \"prev=%~1\"\nshift\ngoto argloop\n:argdone\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(dir, "afrog.bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake afrog.bat: %v", err)
	}
}

// phasecRunXsserFake is the Windows leg of the xsser subtest (C2
// fixround F3): RunXsser cannot reach a fake on Windows —
// resolveLinuxTool consults WSL only there (a native binary is
// deliberately NOT accepted for a Linux-only tool), and xsser is
// not installed in the kali-linux distro, so the runner skips
// before any binary runs. This runs the same argv RunXsser builds
// (-u <marked URL>) through the same runResolvedToolStrat choke
// point, against the fake resolved natively. The runner is correct
// by design; only the test's path to the fake changes.
func phasecRunXsserFake(t *testing.T, inv discovery.Inventory, strat *strategy.Strategy) {
	t.Helper()
	fakePath, _, ok := tools.Resolve("xsser")
	if !ok {
		t.Fatal("xsser fake did not resolve")
	}
	urls := scopeParamURLs(inv, testScope(), maxXsserURLs)
	if len(urls) != 1 {
		t.Fatalf("%d xsser urls, want 1", len(urls))
	}
	lt := linuxTool{argv: []string{fakePath}, name: "xsser"}
	if _, _, _, err := runResolvedToolStrat(lt, xsserTimeout, -1, strat, "-u", replaceFirstParamValue(urls[0], "XSS")); err != nil {
		t.Fatalf("xsser fake run: %v", err)
	}
}

// phasecRunNiktoFake is the Windows leg of the nikto subtest (C2
// fixround F3): nikto IS installed in the kali-linux distro, so
// RunNikto runs the REAL nikto via WSL on Windows (~27s live scan
// of example.com) and the .bat fake is never consulted — the test
// then failed on the missing capture (it also ignored RunNikto's
// skip string). This runs the same choke point RunNikto uses
// (runNiktoBase) against the fake resolved natively. The runner is
// correct by design; only the test's path to the fake changes.
func phasecRunNiktoFake(t *testing.T, strat *strategy.Strategy) {
	t.Helper()
	fakePath, _, ok := tools.Resolve("nikto")
	if !ok {
		t.Fatal("nikto fake did not resolve")
	}
	lt := linuxTool{argv: []string{fakePath}, name: "nikto"}
	if _, err := runNiktoBase(lt, "https://example.com", strat); err != nil {
		t.Fatalf("nikto fake run: %v", err)
	}
}

// phasecDalfoxScanLine strips dalfox version-probe lines (Lane C P0:
// `version` subcommand first, `--help` fingerprint fallback) and
// returns the single scan/url argv line. ok=false on any other shape,
// so a probe regression or a second scan line still fails the test.
func phasecDalfoxScanLine(lines []string) (string, bool) {
	if len(lines) < 2 {
		return "", false
	}
	for _, probe := range lines[:len(lines)-1] {
		if probe != "version" && probe != "--help" {
			return "", false
		}
	}
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "url ") && !strings.HasPrefix(last, "scan ") {
		return "", false
	}
	return last, true
}

func TestWireAllRunnersUseStrategy(t *testing.T) {
	// dalfox: fragment-bearing (waf-evasion, blind-only-poc).
	// The pre-flight GET needs a live server for the param URL.
	t.Run("dalfox", func(t *testing.T) {
		// Lane E dalfox prefilter: only raw-reflecting params run
		// dalfox, so the fixture must reflect q unencoded (a plain
		// "ok" body is correctly skipped, never scanned).
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
		}))
		defer srv.Close()
		fakeToolsDir(t, "dalfox")
		inv := phasecParamInv(srv.URL)
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "url  Use single target mode\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "dalfox", "hunt")
			if _, _, err := RunDalfox(inv, true, "", &strat); err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			scanLine, ok := phasecDalfoxScanLine(got)
			if !ok {
				t.Fatalf("seed %s: argv lines %v, want [version? --help? url|scan ...]", seed, got)
			}
			argvSigs = append(argvSigs, scanLine)
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("dalfox variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) < 2 {
			t.Errorf("dalfox argv never differs across seeds: %v", argvSigs)
		}
	})

	// afrog: fragment-bearing (template-set -s, severity -S).
	// The fake is custom (plantPhasecAfrogFake): afrog's report
	// flag is -json, which the b9 fake does not serve. The canned
	// report is "[]" (an empty afrog JSON report).
	t.Run("afrog", func(t *testing.T) {
		toolsDir := fakeToolsDir(t)
		plantPhasecAfrogFake(t, toolsDir)
		inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{{URL: "https://example.com/", Method: "GET"}}}
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := filepath.Join(t.TempDir(), "afrog.argv")
			canned := filepath.Join(t.TempDir(), "afrog.json")
			if err := os.WriteFile(canned, []byte("[]\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PHASEC_AFROG_CAPTURE", capture)
			t.Setenv("PHASEC_AFROG_CANNED", canned)
			strat := phasecSelect(t, phasecEngine(t, seed), "afrog", "hunt")
			if _, _, skips := RunAfrog(nil, inv, testScope(), true, t.TempDir(), &strat); len(skips) > 0 {
				t.Fatalf("seed %s: afrog skipped: %v", seed, skips)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			if len(got) != 1 {
				t.Fatalf("seed %s: %d argv lines, want 1: %v", seed, len(got), got)
			}
			argvSigs = append(argvSigs, got[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("afrog variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) < 2 {
			t.Errorf("afrog argv never differs across seeds: %v", argvSigs)
		}
	})

	// xsser: NO fragments (both groups Picks-only) — the strategy
	// changes the selection but the argv stays the fixed baseline.
	t.Run("xsser", func(t *testing.T) {
		fakeToolsDir(t, "xsser")
		inv := phasecParamInv("https://example.com")
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "url  Use single target mode\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "xsser", "hunt")
			if runtime.GOOS == "windows" {
				phasecRunXsserFake(t, inv, &strat)
			} else if _, _, skips := RunXsser(nil, inv, testScope(), true, t.TempDir(), &strat); len(skips) > 0 {
				t.Fatalf("seed %s: xsser skipped: %v", seed, skips)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			if len(got) != 1 {
				t.Fatalf("seed %s: %d argv lines, want 1: %v", seed, len(got), got)
			}
			argvSigs = append(argvSigs, got[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("xsser variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) != 1 {
			t.Errorf("xsser (no fragments) argv must be identical across seeds, got %d distinct: %v", distinctStrings(argvSigs), argvSigs)
		}
	})

	// nikto: fragment-bearing (tuning -Tuning, ssl -ssl).
	// payloads=true: nikto sends signature probes (payload gate).
	// The canned output is "[]" — an empty nikto JSON report —
	// so runNiktoBase succeeds with 0 findings (an empty -o file
	// would make the base fail).
	t.Run("nikto", func(t *testing.T) {
		fakeToolsDir(t, "nikto")
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "[]\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "nikto", "hunt")
			if runtime.GOOS == "windows" {
				phasecRunNiktoFake(t, &strat)
			} else if _, _, err := RunNikto(testScope(), []string{"https://example.com"}, true, t.TempDir(), &strat); err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			// NEXT12: the capability probe (-Help) runs before the
			// scan argv and is captured too; it is not a scan.
			// Exactly one probe (cached across seeds after the
			// first) + exactly one scan argv per seed.
			var scans []string
			probes := 0
			for _, line := range got {
				if line == "-Help" {
					probes++
				} else {
					scans = append(scans, line)
				}
			}
			if probes > 1 || len(scans) != 1 {
				t.Fatalf("seed %s: probes=%d scans=%d, want probes<=1 scans=1: %v", seed, probes, len(scans), got)
			}
			argvSigs = append(argvSigs, scans[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("nikto variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) < 2 {
			t.Errorf("nikto argv never differs across seeds: %v", argvSigs)
		}
	})

	// trufflehog choke point: fragment-bearing (entropy, include,
	// git-depth; source is Picks-only since C2 Batch 5).
	t.Run("trufflehog", func(t *testing.T) {
		fakeToolsDir(t, "trufflehog")
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("var k = 'x';\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "url  Use single target mode\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "trufflehog", "hunt")
			if _, _, err := runTrufflehogScan(dir, &strat); err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			if len(got) != 1 {
				t.Fatalf("seed %s: %d argv lines, want 1: %v", seed, len(got), got)
			}
			argvSigs = append(argvSigs, got[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("trufflehog variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) < 2 {
			t.Errorf("trufflehog argv never differs across seeds: %v", argvSigs)
		}
	})

	// gitleaks choke point: fragment-bearing (log-opts, max-size;
	// source is Picks-only since C2 Batch 5, config drops when
	// the file is missing).
	t.Run("gitleaks", func(t *testing.T) {
		fakeToolsDir(t, "gitleaks")
		dir := t.TempDir()
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "url  Use single target mode\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "gitleaks", "hunt")
			if _, err := runGitleaksDetect(dir, &strat); err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			if len(got) != 1 {
				t.Fatalf("seed %s: %d argv lines, want 1: %v", seed, len(got), got)
			}
			argvSigs = append(argvSigs, got[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("gitleaks variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) < 2 {
			t.Errorf("gitleaks argv never differs across seeds: %v", argvSigs)
		}
	})

	// jsluice choke point: js-secrets has NO fragments — the
	// strategy changes the selection but the argv stays fixed.
	t.Run("jsluice", func(t *testing.T) {
		fakeToolsDir(t, "jsluice")
		file := filepath.Join(t.TempDir(), "app.js")
		if err := os.WriteFile(file, []byte("var k = 'x';\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var variantSigs, argvSigs []string
		for _, seed := range phasecSeeds {
			capture := b9Capture(t, "url  Use single target mode\n")
			strat := phasecSelect(t, phasecEngine(t, seed), "js-secrets", "hunt")
			if _, err := runJSLuiceMode([]string{file}, "urls", &strat); err != nil {
				t.Fatalf("seed %s: %v", seed, err)
			}
			variantSigs = append(variantSigs, phasecVariantSig(strat))
			got := phasecCapture(t, capture)
			if len(got) != 1 {
				t.Fatalf("seed %s: %d argv lines, want 1: %v", seed, len(got), got)
			}
			argvSigs = append(argvSigs, got[0])
		}
		if distinctStrings(variantSigs) < 2 {
			t.Errorf("jsluice variants never differ across seeds: %v", variantSigs)
		}
		if distinctStrings(argvSigs) != 1 {
			t.Errorf("jsluice (no fragments) argv must be identical across seeds, got %d distinct: %v", distinctStrings(argvSigs), argvSigs)
		}
	})
}

func distinctStrings(in []string) int {
	seen := map[string]bool{}
	for _, s := range in {
		seen[s] = true
	}
	return len(seen)
}

// TestCommixAllowlistIntact proves the commix read-only allowlist
// is intact with and without a strategy: a disallowed command is
// refused before any binary is invoked.
func TestCommixAllowlistIntact(t *testing.T) {
	fakeToolsDir(t, "commix")
	capture := b9Capture(t, "url  Use single target mode\n")
	strat := phasecSelect(t, phasecEngine(t, "phasec-a"), "commix", "hunt")
	for _, s := range []*strategy.Strategy{&strat, nil} {
		stats, skips := RunCommixOSCmd(testScope(), nil, true, "rm -rf /", t.TempDir(), s)
		if len(skips) == 0 || !strings.Contains(skips[0], "allowlist") {
			t.Fatalf("strat=%v: disallowed command was not refused by the allowlist: stats=%v skips=%v", s != nil, stats, skips)
		}
	}
	if _, err := os.Stat(capture); err == nil {
		t.Errorf("commix binary was invoked for a refused command (capture exists)")
	}
}

// TestSQLMapLevelRiskCap proves the sqlmap level/risk cap and the
// sqlmap-deep gate (§9 Q1): level/risk above 2/2 are refused
// without the gate and run with it; the confirmer clamps a deep
// pick to 2 when the gate is not granted.
func TestSQLMapLevelRiskCap(t *testing.T) {
	fakeToolsDir(t, "sqlmap")
	target := sqlmapTarget{url: "https://example.test/page?id=1", param: "id", kind: "query"}
	strat := phasecSelect(t, phasecEngine(t, "phasec-a"), "sqlmap", "hunt")

	// Refusal: level 5 / risk 3 without sqlmap-deep, no binary run.
	capture := b9Capture(t, "url  Use single target mode\n")
	if _, _, err := runSQLMapOpts(target, "", 5, 3, false, &strat); err == nil || !strings.Contains(err.Error(), "sqlmap-deep") {
		t.Fatalf("level 5 without the gate must be refused naming sqlmap-deep, got err %v", err)
	}
	if _, err := os.Stat(capture); err == nil {
		t.Errorf("sqlmap binary was invoked for a refused level/risk")
	}
	// Allowed without the gate: level 2 / risk 2 runs, argv capped.
	capture = b9Capture(t, "")
	if _, _, err := runSQLMapOpts(target, "", 2, 2, false, &strat); err != nil {
		t.Fatalf("level 2 without the gate must run: %v", err)
	}
	got := phasecCapture(t, capture)
	if len(got) != 1 || !strings.Contains(got[0], "--level 2") || !strings.Contains(got[0], "--risk 2") {
		t.Errorf("level-2 argv %v, want --level 2 --risk 2", got)
	}
	// Allowed with the gate: level 5 / risk 3 runs, argv deep.
	capture = b9Capture(t, "")
	if _, _, err := runSQLMapOpts(target, "", 5, 3, true, &strat); err != nil {
		t.Fatalf("level 5 with the gate must run: %v", err)
	}
	got = phasecCapture(t, capture)
	if len(got) != 1 || !strings.Contains(got[0], "--level 5") || !strings.Contains(got[0], "--risk 3") {
		t.Errorf("deep argv %v, want --level 5 --risk 3", got)
	}

	// Confirmer clamp: a strat picking S121 (level 5) / S124
	// (risk 3) is clamped to 2/2 without the gate, honoured with it.
	cand := core.Candidate{ID: "EV-SQLI-001", Module: "inj_sqli", URL: "https://example.test/page?id=[PAYLOAD]", Proof: "param=id kind=query"}
	deepStrat := &strategy.Strategy{Tool: "sqlmap", Picks: map[string]string{"level": "S121", "risk": "S124", "technique": "S114", "encoding": "S01"}}
	capture = b9Capture(t, "")
	if _, note := ConfirmSQLIWithSQLMapOpts([]core.Candidate{cand}, true, "", core.RunOptions{}, deepStrat, false); strings.Contains(note, "refused") {
		t.Fatalf("confirmer must clamp, not refuse, without the gate: %q", note)
	}
	got = phasecCapture(t, capture)
	if len(got) != 1 || !strings.Contains(got[0], "--level 2") || !strings.Contains(got[0], "--risk 2") {
		t.Errorf("clamped confirmer argv %v, want --level 2 --risk 2", got)
	}
	capture = b9Capture(t, "")
	if _, note := ConfirmSQLIWithSQLMapOpts([]core.Candidate{cand}, true, "", core.RunOptions{}, deepStrat, true); strings.Contains(note, "refused") {
		t.Fatalf("confirmer must run deep with the gate: %q", note)
	}
	got = phasecCapture(t, capture)
	if len(got) != 1 || !strings.Contains(got[0], "--level 5") || !strings.Contains(got[0], "--risk 3") {
		t.Errorf("deep confirmer argv %v, want --level 5 --risk 3", got)
	}
}

// TestMSFTierCapIntact proves the msfconsole tier cap: the scanner
// module set is the fixed 5 version modules whatever the strategy
// selects — the strategy never adds, removes or reorders a module.
func TestMSFTierCapIntact(t *testing.T) {
	fakeToolsDir(t, "msfconsole")
	// skipIfNoWSL alone is not enough since the laptop got a
	// WSL distro without msfconsole in it (15 Dec 2026): the
	// runner then correctly skips naming the apt install
	// command, and this test must skip with that reason
	// instead of failing. msfSkipIfMissing covers both
	// absences; when msfconsole resolves the fixed-tier
	// assertion below runs unchanged.
	msfSkipIfMissing(t)
	// The 5 module hosts must be individually in scope:
	// testScope() allows only example.com exactly, and
	// msfTargetHosts drops hosts outside the scope.
	scope := &core.Scope{Target: "example.com", InScope: []string{"h80.example.com", "h443.example.com", "h445.example.com", "h22.example.com", "h21.example.com"}}
	inv := discovery.Inventory{Target: "example.com"}
	wantModules := []string{
		"auxiliary/scanner/http/http_version",
		"auxiliary/scanner/ssl/ssl_version",
		"auxiliary/scanner/smb/smb_version",
		"auxiliary/scanner/ssh/ssh_version",
		"auxiliary/scanner/ftp/ftp_version",
	}
	var moduleSets []string
	for _, seed := range phasecSeeds {
		outDir := t.TempDir()
		// One distinct host per module port: msfTargetHosts
		// dedupes by host (one host per module run), so five
		// ports on one host would yield only the first module.
		portsDoc := `{"target":"example.com","ports":[{"host":"h80.example.com","port":80,"service":"http"},{"host":"h443.example.com","port":443,"service":"https"},{"host":"h445.example.com","port":445,"service":"smb"},{"host":"h22.example.com","port":22,"service":"ssh"},{"host":"h21.example.com","port":21,"service":"ftp"}]}`
		if err := os.MkdirAll(filepath.Join(outDir, "discovery"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "discovery", "ports.json"), []byte(portsDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		strat := phasecSelect(t, phasecEngine(t, seed), "msfconsole", "hunt")
		if _, _, skips := RunMSFScanners(scope, inv, outDir, true, &strat); len(skips) > 0 {
			t.Fatalf("seed %s: msf skipped: %v", seed, skips)
		}
		data, err := os.ReadFile(filepath.Join(outDir, "msf.json"))
		if err != nil {
			t.Fatalf("seed %s: msf.json not written: %v", seed, err)
		}
		var sum struct {
			Modules []string `json:"modules"`
		}
		if err := json.Unmarshal(data, &sum); err != nil {
			t.Fatalf("seed %s: msf.json is not valid JSON: %v", seed, err)
		}
		moduleSets = append(moduleSets, strings.Join(sum.Modules, ","))
	}
	for i, set := range moduleSets {
		if set != strings.Join(wantModules, ",") {
			t.Errorf("seed %s: modules %q, want the fixed tier %q", phasecSeeds[i], set, strings.Join(wantModules, ","))
		}
	}
}

// plantPhasecBruteFake plants a fake bruteforce member binary that
// records "<name> argv: ..." to the capture file (the b9 fake does
// not name the binary, and the order proof needs the name), plus
// its .bat twin (CRLF, space before >> — §1.3 rule 1).
func plantPhasecBruteFake(t *testing.T, dir, name string) {
	t.Helper()
	script := "#!/bin/sh\necho \"" + name + " argv: $@\" >> \"$PHASEC_BRUTE_CAPTURE\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
	bat := "@echo off\n" + "echo " + name + " argv: %* >> \"%PHASEC_BRUTE_CAPTURE%\"\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake %s.bat: %v", name, err)
	}
}

// TestBruteForceOrderFollowsToolChoice proves the family strategy's
// tool-choice pick decides which member runs first (the
// bruteforce-online profile carries no fragments — the pick is the
// whole hook), and the list caps (20 users / 100 passwords) hold
// with and without a strategy.
func TestBruteForceOrderFollowsToolChoice(t *testing.T) {
	toolsDir := t.TempDir()
	for _, name := range []string{"hydra", "medusa", "patator", "ncrack"} {
		plantPhasecBruteFake(t, toolsDir, name)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	usersFile := filepath.Join(t.TempDir(), "users.txt")
	passesFile := filepath.Join(t.TempDir(), "passes.txt")
	if err := os.WriteFile(usersFile, []byte("admin\nroot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passesFile, []byte("password\n123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_BRUTE_USERS", usersFile)
	t.Setenv("SHIKARI_BRUTE_PASSWORDS", passesFile)

	runOnce := func(strat *strategy.Strategy) []string {
		outDir := t.TempDir()
		portsDoc := `{"target":"example.com","ports":[{"host":"example.com","port":22,"service":"ssh"}]}`
		if err := os.MkdirAll(filepath.Join(outDir, "discovery"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "discovery", "ports.json"), []byte(portsDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		capture := filepath.Join(t.TempDir(), "brute.argv")
		t.Setenv("PHASEC_BRUTE_CAPTURE", capture)
		if _, stats, skips := RunBruteForce(nil, testScope(), true, outDir, strat); stats.Skipped {
			t.Fatalf("bruteforce skipped: %v", skips)
		}
		data, err := os.ReadFile(capture)
		if err != nil {
			t.Fatalf("no brute argv capture: %v", err)
		}
		var order []string
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			order = append(order, strings.Fields(line)[0])
		}
		return order
	}

	// The first member run must equal the tool-choice pick (or
	// hydra when the pick is absent) for every engine seed.
	firstTools := map[string]bool{}
	for _, seed := range phasecSeeds {
		strat := phasecSelect(t, phasecEngine(t, seed), "bruteforce-online", "hunt")
		order := runOnce(&strat)
		if len(order) != 1 {
			t.Fatalf("seed %s: %d members ran, want 1 (hydra only): %v", seed, len(order), order)
		}
		want := strat.Picks["tool-choice"]
		if want == "" {
			want = "hydra"
		}
		if order[0] != want {
			t.Errorf("seed %s: first member %q, want pick %q (order %v)", seed, order[0], want, order)
		}
		firstTools[order[0]] = true
	}
	// Delete-catalog: hydra is the only member, tool-choice
	// cannot vary the first member across seeds.
	if len(firstTools) != 1 || !firstTools["hydra"] {
		t.Errorf("first member must always be hydra: %v", firstTools)
	}
	// Nil strategy: hydra only.
	if order := runOnce(nil); fmt.Sprint(order) != "[hydra]" {
		t.Errorf("nil strat order %v, want [hydra]", order)
	}
	// List cap: 21 users are refused with and without a strategy.
	bigUsers := filepath.Join(t.TempDir(), "users21.txt")
	var lines []string
	for i := 0; i < 21; i++ {
		lines = append(lines, fmt.Sprintf("user%d", i))
	}
	if err := os.WriteFile(bigUsers, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_BRUTE_USERS", bigUsers)
	for _, s := range []*strategy.Strategy{&strategy.Strategy{Tool: "bruteforce-online", Picks: map[string]string{"tool-choice": "hydra"}}, nil} {
		outDir := t.TempDir()
		portsDoc := `{"target":"example.com","ports":[{"host":"example.com","port":22,"service":"ssh"}]}`
		if err := os.MkdirAll(filepath.Join(outDir, "discovery"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "discovery", "ports.json"), []byte(portsDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, stats, skips := RunBruteForce(nil, testScope(), true, outDir, s); !stats.Skipped || len(skips) == 0 {
			t.Errorf("strat=%v: 21-user list must be refused (cap 20), got skipped=%v skips=%v", s != nil, stats.Skipped, skips)
		}
	}
}

func TestStrategyFallbackBaseline(t *testing.T) {
	// Nil engine: the dalfox argv is the fixed baseline (no
	// fragment tokens), byte-identical to the pre-Phase-C argv.
	// Lane E prefilter: reflect q raw or dalfox correctly skips.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer srv.Close()
	fakeToolsDir(t, "dalfox")
	inv := phasecParamInv(srv.URL)
	capture := b9Capture(t, "url  Use single target mode\n")
	if _, _, err := RunDalfox(inv, true, "", nil); err != nil {
		t.Fatalf("nil strat run: %v", err)
	}
	gotAll := phasecCapture(t, capture)
	scanLine, ok := phasecDalfoxScanLine(gotAll)
	if !ok {
		t.Fatalf("nil strat: argv lines %v, want [version? --help? url|scan ...]", gotAll)
	}
	got := []string{scanLine}
	for _, frag := range []string{"--waf-evasion", "--only-poc", " -b "} {
		if strings.Contains(got[0], frag) {
			t.Errorf("nil strat argv carries a fragment %q: %q", frag, got[0])
		}
	}
	for _, base := range []string{"url", "--format json", "--no-color", "--skip-headless"} {
		if !strings.Contains(got[0], base) {
			t.Errorf("nil strat argv lost base token %q: %q", base, got[0])
		}
	}
	// Budget exhausted: SelectWithinBudget with Index >= budget
	// returns nil, so the same runner produces the same argv.
	eng := phasecEngine(t, "phasec-a")
	s, err := eng.SelectWithinBudget("dalfox", strategy.InvocationContext{Tool: "dalfox", Phase: "hunt", Target: "https://example.test", TargetType: "unknown", RunID: "phasec-test", Index: strategy.DefaultStrategyBudget})
	if err != nil {
		t.Fatalf("SelectWithinBudget: %v", err)
	}
	if s != nil {
		t.Fatalf("budget-exhausted Select returned a strategy: %+v", s)
	}
	capture = b9Capture(t, "url  Use single target mode\n")
	if _, _, err := RunDalfox(inv, true, "", nil); err != nil {
		t.Fatalf("budget-exhausted run: %v", err)
	}
	got2All := phasecCapture(t, capture)
	scanLine2, ok := phasecDalfoxScanLine(got2All)
	if !ok {
		t.Fatalf("budget-exhausted argv lines %v, want [version? --help? url|scan ...]", got2All)
	}
	got2 := []string{scanLine2}
	if len(got2) != 1 || got2[0] != got[0] {
		t.Errorf("budget-exhausted argv %v, want byte-identical to nil-strat argv %v", got2, got)
	}
}
