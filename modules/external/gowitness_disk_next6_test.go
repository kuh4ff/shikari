package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// Fixture (next6): simulated low disk named-defers the
// gowitness optional tail before any binary/screenshot work;
// the core hunt is untouched by construction (this runner
// only ever returns a ToolStatus). Above threshold the disk
// guard does not defer.
func TestRunGowitnessDiskPreflightFixture(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: "https://example.com/", Method: "GET"}}}
	old := gowitnessDiskPreflight
	defer func() { gowitnessDiskPreflight = old }()

	gowitnessDiskPreflight = func(string) tools.HuntDiskDecision {
		return tools.HuntDiskPreflight(776 * 1024 * 1024)
	}
	outDir := t.TempDir()
	st := RunGowitness(s, inv, outDir, nil)
	if st.Ran || st.Status != "skipped" {
		t.Fatalf("low disk: want skipped/not-ran, got %+v", st)
	}
	for _, want := range []string{"disk preflight", "named-deferred", "core hunt continues", "candidate evidence uncapped"} {
		if !strings.Contains(st.Note, want) {
			t.Errorf("low-disk note missing %q: %q", want, st.Note)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "screenshots")); !os.IsNotExist(err) {
		t.Errorf("low disk must not create screenshots dir (stat err=%v)", err)
	}

	gowitnessDiskPreflight = func(string) tools.HuntDiskDecision {
		return tools.HuntDiskPreflight(43 << 30)
	}
	st = RunGowitness(s, inv, t.TempDir(), nil)
	if strings.Contains(st.Note, "disk preflight") {
		t.Errorf("ample disk must not disk-defer: %+v", st)
	}
}
