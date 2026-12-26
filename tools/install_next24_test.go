package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT24 gap 1: the 500 MB blanket floor refused a ~45 MB subset
// on a 171 MB-free filesystem (NEXT23 live). Estimate-aware bar:
// estimate + safety margin; unknown estimate keeps the floor.
func TestRequiredFreeBytesNext24(t *testing.T) {
	if got := RequiredFreeBytes(0); got != MinFreeBytes {
		t.Fatalf("unknown estimate need = %d, want floor %d", got, MinFreeBytes)
	}
	if got := RequiredFreeBytes(-5); got != MinFreeBytes {
		t.Fatalf("negative estimate need = %d, want floor", got)
	}
	// Small tool: estimate + 64 MB margin floor.
	if got, want := RequiredFreeBytes(15<<20), uint64(15<<20+InstallSafetyMarginBytes); got != want {
		t.Fatalf("15MB tool need = %d, want %d", got, want)
	}
	// Big tool: proportional margin (extraction ~doubles).
	if got, want := RequiredFreeBytes(700<<20), uint64(1400<<20); got != want {
		t.Fatalf("700MB tool need = %d, want %d", got, want)
	}
	// The NEXT23 live case: 45 MB plan, 171 MB free must pass.
	if err := checkFreeBytesFor(171<<20, 45<<20); err != nil {
		t.Fatalf("45MB plan on 171MB free refused: %v", err)
	}
	// Below estimate+margin refuses by name, disk-full class
	// (named abort, no grind), exact numbers in the message.
	err := checkFreeBytesFor(60<<20, 45<<20)
	if err == nil {
		t.Fatal("45MB plan on 60MB free passed, want refusal")
	}
	if !IsDiskFullError(err) || !IsSpaceErr(err) {
		t.Fatalf("refusal not disk-full class: %v", err)
	}
	for _, want := range []string{"60 MB free", "109 MB", "45 MB estimate", "SHIKARI_TOOLS_BUNDLED_DIR"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q missing %q", err, want)
		}
	}
	// Exactly at the bar passes.
	if err := checkFreeBytesFor(uint64(45<<20+InstallSafetyMarginBytes), 45<<20); err != nil {
		t.Fatalf("exactly estimate+margin refused: %v", err)
	}
}

// NEXT24 gap 1 preflight: want is estimate+margin, never the
// 500 MB floor, and the suggestion never claims no subset can
// install. Verdict itself depends on the test filesystem, so
// pin the bar + wording invariants, not ok/short.
func TestPreflightWantEstimateAwareNext24(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	rows := []ConsentTool{
		{Name: "qsreplace", EstBytes: 15 << 20},
		{Name: "unfurl", EstBytes: 15 << 20},
		{Name: "ffuf", EstBytes: 15 << 20},
	}
	pf := PreflightInstall(rows, 45<<20)
	if want := int64(45<<20 + InstallSafetyMarginBytes); pf.Probe.Want != want {
		t.Fatalf("preflight want = %d, want estimate+margin %d (not 500MB floor)", pf.Probe.Want, want)
	}
	if strings.Contains(pf.Suggestion, "subset bhi") || strings.Contains(pf.Suggestion, "install floor") {
		t.Fatalf("stale floor suggestion: %q", pf.Suggestion)
	}
	for _, n := range pf.Fitting {
		if n != "qsreplace" && n != "unfurl" && n != "ffuf" {
			t.Fatalf("fitting names a non-plan tool: %v", pf.Fitting)
		}
	}
}

// NEXT24 gap 3: bundled dir is the user data dir from any cwd,
// never exe-layout/repo/cwd dependent; manifest inside it.
func TestBundledDirUserDataNext24(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(BundledDirEnv, "")
	// os.UserHomeDir on Windows reads USERPROFILE, not HOME.
	t.Setenv("USERPROFILE", home)
	want := filepath.Join(home, ".local", "share", "shikari", "tools")
	if got := BundledDir(); got != want {
		t.Fatalf("BundledDir = %q, want user data dir %q", got, want)
	}
	// Different cwd, same answer.
	other := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(other); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	if got := BundledDir(); got != want {
		t.Fatalf("BundledDir from other cwd = %q, want %q", got, want)
	}
	if !filepath.IsAbs(BundledDir()) {
		t.Fatalf("BundledDir not absolute: %q", BundledDir())
	}
	// Manifest inside the bundled dir (default + override).
	t.Setenv(ManifestEnv, "")
	if got := ManifestPath(); got != filepath.Join(want, "installed.json") {
		t.Fatalf("ManifestPath = %q, want %q", got, filepath.Join(want, "installed.json"))
	}
	override := filepath.Join(t.TempDir(), "lab-tools")
	t.Setenv(BundledDirEnv, override)
	if got := ManifestPath(); got != filepath.Join(override, "installed.json") {
		t.Fatalf("override ManifestPath = %q, want inside override", got)
	}
}

// NEXT24 gap 2 helper: exact next step, space vs other failure.
func TestInstallFailNextStepNext24(t *testing.T) {
	space := InstallFailNextStep([]string{"unfurl"},
		"refusing install: only 60 MB free in the bundled dir's filesystem (need >= 79 MB)")
	for _, want := range []string{"free disk/quota space", "SHIKARI_TOOLS_BUNDLED_DIR",
		"shikari tools install unfurl --yes", "resume"} {
		if !strings.Contains(space, want) {
			t.Fatalf("space next step %q missing %q", space, want)
		}
	}
	other := InstallFailNextStep([]string{"ffuf", "unfurl"}, "connection reset")
	if !strings.Contains(other, "shikari tools install ffuf,unfurl --yes") {
		t.Fatalf("retry next step = %q", other)
	}
	if strings.Contains(other, "free disk") {
		t.Fatalf("non-space failure told to free disk: %q", other)
	}
}
