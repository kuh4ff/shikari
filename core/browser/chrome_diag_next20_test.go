package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNext20ChromeInstallGuidanceExactPerOS(t *testing.T) {
	for goos, want := range map[string]string{
		"windows": "winget install --id Google.Chrome",
		"darwin":  "brew install --cask google-chrome",
		"linux":   "snap stub is not Chrome",
	} {
		if got := ChromeInstallGuidance(goos); !strings.Contains(got, want) {
			t.Errorf("%s guidance missing %q: %s", goos, want, got)
		}
	}
}

func TestNext20ClassifyChromeLaunchErrorModes(t *testing.T) {
	cases := map[string]string{
		"Running as root without --no-sandbox is not supported":     "root",
		"requires the chromium snap to be installed":                "snap stub",
		"Failed to create SingletonLock: profile is already in use": "locked",
		"cannot open display: :0":                                   "display",
		"DevToolsActivePort file doesn't exist":                     "CDP debug port",
		"no space left on device":                                   "disk",
		"something entirely new":                                    "shikari setup --only chrome --probe",
	}
	for raw, want := range cases {
		if got := ClassifyChromeLaunchError(raw); !strings.Contains(got, want) {
			t.Errorf("classify %q: got %q want substring %q", raw, got, want)
		}
	}
}

func TestNext20ChromeVersionFloor(t *testing.T) {
	if ChromeMajor("153.0.8010.12") != 153 || ChromeMajor("") != 0 {
		t.Fatal("major parse")
	}
	if ChromeVersionWarning("153.0.8010.12") != "" {
		t.Fatal("current chrome must not warn")
	}
	if w := ChromeVersionWarning("90.0.4430.72"); !strings.Contains(w, "older than the supported floor") {
		t.Fatalf("old chrome warning: %s", w)
	}
	if w := ChromeVersionWarning(""); !strings.Contains(w, "unreadable") {
		t.Fatalf("empty version warning: %s", w)
	}
}

func TestNext20HeadedDisplayAndProfileLock(t *testing.T) {
	empty := func(string) string { return "" }
	if HeadedDisplayProblem("linux", empty) == "" {
		t.Fatal("linux no display must be named")
	}
	if HeadedDisplayProblem("windows", empty) != "" {
		t.Fatal("windows must not demand DISPLAY")
	}
	withDisp := func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	if HeadedDisplayProblem("linux", withDisp) != "" {
		t.Fatal("DISPLAY set must pass")
	}
	dir := t.TempDir()
	if ProfileLockProblem(dir) != "" {
		t.Fatal("fresh profile must not report lock")
	}
	if err := os.WriteFile(filepath.Join(dir, "SingletonLock"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ProfileLockProblem(dir), "locked") {
		t.Fatal("SingletonLock must be reported")
	}
}

func TestNext20ChromeLaunchFlagsShmAlways(t *testing.T) {
	joined := strings.Join(ChromeLaunchFlags(), " ")
	if !strings.Contains(joined, "--disable-dev-shm-usage") {
		t.Fatalf("flags missing shm: %s", joined)
	}
	if os.Geteuid() == 0 && !strings.Contains(joined, "--no-sandbox") {
		t.Fatalf("root flags missing no-sandbox: %s", joined)
	}
	if os.Geteuid() != 0 && strings.Contains(joined, "--no-sandbox") {
		t.Fatalf("non-root must keep sandbox: %s", joined)
	}
}
