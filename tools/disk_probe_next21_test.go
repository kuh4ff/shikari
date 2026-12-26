package tools

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifySpaceErrNext21(t *testing.T) {
	if got := classifySpaceErr(errors.New("write x: disk quota exceeded")); got != "quota" {
		t.Fatalf("quota classify = %q", got)
	}
	if got := classifySpaceErr(errors.New("no space left on device")); got != "disk-full" {
		t.Fatalf("disk-full classify = %q", got)
	}
	if got := classifySpaceErr(errors.New("connection reset")); got != "" {
		t.Fatalf("other classify = %q", got)
	}
}

// Probe in a roomy temp dir: small want reserves fine, probe
// file never survives.
func TestProbeWritableRoomyNext21(t *testing.T) {
	dir := t.TempDir()
	p := ProbeWritable(dir, 4<<20)
	if p.Kind != "ok" || p.Writable < 4<<20 || p.Short() {
		t.Fatalf("roomy probe = %+v", p)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "shikari-space-probe") {
			t.Fatalf("probe file survived: %s", e.Name())
		}
	}
	// Absurd want: probe caps its reservation (never fills
	// the disk proving space); NEXT22: fs_free below want is
	// proven short (disk-full), never ok-capped-not-short --
	// that verdict let CheckDisk refuse installs preflight
	// had waved through (423 MB tmpfs vs 500 MB floor).
	p2 := ProbeWritable(dir, 1<<42)
	if p2.Kind != "disk-full" || p2.Writable > probeCap || !p2.Short() {
		t.Fatalf("absurd want probe = %+v, want Short disk-full capped", p2)
	}
	_ = filepath.Clean(dir)
}

func TestPreflightFittingSubsetNext21(t *testing.T) {
	rows := []ConsentTool{
		{Name: "bigtool", EstBytes: 100 << 20},
		{Name: "smalltool", EstBytes: 5 << 20},
		{Name: "midtool", EstBytes: 20 << 20},
	}
	// Force a short probe verdict without touching disk quota:
	// OrderForSpace + fitting logic exercised via a hand-built
	// preflight (probe itself is covered above + live quota).
	pf := InstallPreflight{
		Probe:    WritableProbe{Writable: 30 << 20, Want: 125 << 20, Kind: "quota"},
		EstBytes: 125 << 20,
	}
	order := OrderForSpace(rows, pf)
	if strings.Join(order, ",") != "smalltool,midtool,bigtool" {
		t.Fatalf("short-space order = %v, want smallest-first", order)
	}
	pfOK := InstallPreflight{Probe: WritableProbe{Writable: 200 << 20, Want: 125 << 20, Kind: "ok"}}
	if got := OrderForSpace(rows, pfOK); strings.Join(got, ",") != "bigtool,smalltool,midtool" {
		t.Fatalf("roomy order changed: %v", got)
	}
	if coreSubsetSuggestion(rows, 1<<30) != "" {
		t.Fatal("core suggestion for non-core rows")
	}
	coreRows := []ConsentTool{{Name: "ffuf", EstBytes: 15 << 20}, {Name: "nuclei", EstBytes: 15 << 20}}
	if coreSubsetSuggestion(coreRows, 40<<20) != "--install-tools core" {
		t.Fatal("core subset not suggested when it fits")
	}
	if coreSubsetSuggestion(coreRows, 10<<20) != "" {
		t.Fatal("core subset suggested when it does not fit")
	}
}
