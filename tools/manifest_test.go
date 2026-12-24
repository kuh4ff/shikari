package tools

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManifestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	m := &Manifest{Version: ManifestVersion, Tools: []ManifestEntry{
		{Name: "dig", Method: "apt", Binary: "dig", Package: "dnsutils",
			Version: "DiG 9.18", Path: "/tmp/x/bin/dig", Persistent: true,
			InstalledAt: time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC),
			Debs:        []DebInfo{{Name: "dnsutils", Version: "1:9.18", SHA256: "ab", Size: 123, File: "dnsutils_1%3a9.18_all.deb"}}},
	}}
	if err := SaveManifest(m); err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadManifest()
	if err != nil || !ok {
		t.Fatalf("LoadManifest = ok=%v err=%v", ok, err)
	}
	if len(got.Tools) != 1 || got.Tools[0].Name != "dig" || len(got.Tools[0].Debs) != 1 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if got.Tools[0].Debs[0].SHA256 != "ab" {
		t.Fatalf("deb sha mismatch: %+v", got.Tools[0].Debs[0])
	}
}

func TestLoadManifestMissing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(ManifestEnv, filepath.Join(dir, "nope.json"))
	if _, ok, err := LoadManifest(); err != nil || ok {
		t.Fatalf("LoadManifest missing = ok=%v err=%v; want ok=false err=nil", ok, err)
	}
}

func TestLoadManifestCorrupt(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "installed.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ManifestEnv, p)
	if _, _, err := LoadManifest(); err == nil {
		t.Fatal("corrupt manifest loaded without error — must fail loudly")
	}
}

func TestScanDisk(t *testing.T) {
	base := t.TempDir()
	bundled := filepath.Join(base, "bin")
	if err := os.MkdirAll(bundled, 0o755); err != nil {
		t.Fatal(err)
	}
	// Two fake binaries matching real catalog entries, one
	// real binary that is not in the catalog (must be ignored).
	// The fakes are PE files: on Windows a bare shell script is
	// not a runnable binary (audit P0), so ScanDisk must not
	// record it.
	for _, name := range []string{"nmap", "dig", "not-a-catalog-tool"} {
		writeFakePE(t, bundled, name)
	}
	t.Setenv(BundledDirEnv, bundled)
	m, err := ScanDisk()
	if err != nil {
		t.Fatal(err)
	}
	if m.ByName("nmap") == nil || m.ByName("dig") == nil {
		t.Fatalf("ScanDisk missed catalog tools present in bin/: %+v", m.Tools)
	}
	if m.ByName("not-a-catalog-tool") != nil {
		t.Fatal("ScanDisk recorded a non-catalog binary")
	}
	if !m.ByName("nmap").Persistent {
		t.Fatal("bin/ tool must be recorded persistent")
	}
	if m.ByName("nmap").Method != "apt" {
		t.Fatalf("nmap method = %q; want apt", m.ByName("nmap").Method)
	}
}

func TestMergeManifest(t *testing.T) {
	installed := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	recorded := &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "dig", Method: "apt", Binary: "dig", Package: "dnsutils", Path: "/usr/bin/dig",
			Persistent: false, InstalledAt: installed,
			Debs: []DebInfo{{Name: "dnsutils", File: "dnsutils_x.deb"}}},
		{Name: "gone-tool", Method: "go", Binary: "gone-tool", Package: "example.com/gone", Path: "/tmp/gone", Persistent: true, InstalledAt: installed},
	}}
	scanned := &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "dig", Method: "apt", Binary: "dig", Package: "dnsutils", Path: "/tmp/x/bin/dig", Persistent: true},
		{Name: "nmap", Method: "apt", Binary: "nmap", Package: "nmap", Path: "/tmp/x/bin/nmap", Persistent: true},
	}}
	out := MergeManifest(recorded, scanned)
	// dig: path updated, InstalledAt + Debs kept.
	dig := out.ByName("dig")
	if dig == nil || dig.Path != "/tmp/x/bin/dig" || !dig.Persistent {
		t.Fatalf("dig after merge = %+v", dig)
	}
	if !dig.InstalledAt.Equal(installed) || len(dig.Debs) != 1 {
		t.Fatalf("merge lost dig's InstalledAt/Debs: %+v", dig)
	}
	// gone-tool: kept (repair needs it to know what to reinstall).
	if out.ByName("gone-tool") == nil {
		t.Fatal("merge dropped a recorded tool that no longer resolves — repair would go blind")
	}
	// nmap: added from the scan.
	if out.ByName("nmap") == nil {
		t.Fatal("merge did not add a disk-present tool missing from the record")
	}
}

// Plan/82 §10b: persistence is judged by the symlink TARGET,
// not the link. The audit case is bin/maskprocessor ->
// /usr/bin/mp64 (and bin/statsprocessor -> /usr/bin/sp64):
// the link lives in the bundled dir, the target lives in
// /usr/bin and vanishes on VM replacement, so the entry must
// NOT be persistent. A link whose target really is inside the
// bundled dir stays persistent.
func TestIsPersistentPathResolvesSymlink(t *testing.T) {
	base := t.TempDir()
	bundled := filepath.Join(base, "home", "bin")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(bundled, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv(AptRootEnv, filepath.Join(base, "home", ".apt-root"))
	target := filepath.Join(outside, "mp64")
	if err := os.WriteFile(target, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bundled, "maskprocessor")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink (needs privilege on Windows): %v", err)
	}
	if isPersistentPath(link) {
		t.Fatal("symlink inside bundled dir pointing outside it must NOT be persistent (maskprocessor -> /usr/bin/mp64 case)")
	}
	inner := filepath.Join(bundled, "realbin")
	if err := os.WriteFile(inner, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	link2 := filepath.Join(bundled, "innerlink")
	if err := os.Symlink(inner, link2); err != nil {
		t.Fatalf("cannot create inner symlink: %v", err)
	}
	if !isPersistentPath(link2) {
		t.Fatal("symlink to a target inside the bundled dir must be persistent")
	}
}

// Plan/82 §10c: a manifest entry whose binary resolves but
// fails verification (present-but-broken) is stale and must be
// removed. A good entry stays, and a recorded entry whose
// binary is nowhere stays too — repair needs that record to
// know what to reinstall.
func TestPruneManifestRemovesBroken(t *testing.T) {
	dir := t.TempDir()
	bundled := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bundled, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	goodPath := writeProbeBinary(t, bundled, "goodtool", "goodtool 1.0", 0)
	silentPath := writeProbeBinary(t, bundled, "silenttool", "", 0)
	m := &Manifest{Version: ManifestVersion, Tools: []ManifestEntry{
		{Name: "goodtool", Method: "go", Binary: "goodtool", Package: "example.com/goodtool", Path: goodPath, Persistent: true, InstalledAt: time.Now().UTC()},
		{Name: "silenttool", Method: "go", Binary: "silenttool", Package: "example.com/silenttool", Path: silentPath, Persistent: true, InstalledAt: time.Now().UTC()},
		{Name: "gone-tool", Method: "go", Binary: "gone-tool", Package: "example.com/gone", Path: filepath.Join(dir, "gone-tool"), Persistent: true, InstalledAt: time.Now().UTC()},
	}}
	if err := SaveManifest(m); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneManifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != "silenttool" {
		t.Fatalf("want pruned [silenttool], got %v", removed)
	}
	after, ok, err := LoadManifest()
	if err != nil || !ok {
		t.Fatalf("LoadManifest after prune = ok=%v err=%v", ok, err)
	}
	if after.ByName("silenttool") != nil {
		t.Fatal("prune left the broken entry in the manifest")
	}
	if after.ByName("goodtool") == nil || after.ByName("gone-tool") == nil {
		t.Fatal("prune removed a good entry or a gone entry it must keep")
	}
}

// RemoveManifestEntries drops only the named entries, leaves
// the rest untouched, and is a no-op (no save, no error) when
// nothing matches or no manifest exists.
func TestRemoveManifestEntries(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	m := &Manifest{Version: ManifestVersion, Tools: []ManifestEntry{
		{Name: "a", Method: "go", Binary: "a", Package: "example.com/a", InstalledAt: time.Now().UTC()},
		{Name: "b", Method: "go", Binary: "b", Package: "example.com/b", InstalledAt: time.Now().UTC()},
	}}
	if err := SaveManifest(m); err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveManifestEntries([]string{"a", "not-there"})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != "a" {
		t.Fatalf("want removed [a], got %v", removed)
	}
	after, _, err := LoadManifest()
	if err != nil {
		t.Fatal(err)
	}
	if after.ByName("a") != nil || after.ByName("b") == nil {
		t.Fatalf("removal removed the wrong entries: %+v", after.Tools)
	}
	if removed, err := RemoveManifestEntries([]string{"not-there"}); err != nil || len(removed) != 0 {
		t.Fatalf("no-match removal = %v, %v; want empty, nil", removed, err)
	}
	// No manifest at all: no-op, not an error.
	t.Setenv(ManifestEnv, filepath.Join(dir, "nope.json"))
	if removed, err := RemoveManifestEntries([]string{"a"}); err != nil || len(removed) != 0 {
		t.Fatalf("missing-manifest removal = %v, %v; want empty, nil", removed, err)
	}
	if removed, err := PruneManifest(); err != nil || len(removed) != 0 {
		t.Fatalf("missing-manifest prune = %v, %v; want empty, nil", removed, err)
	}
}
