package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// repairEnv points the manifest + dirs at temp dirs AND
// neutralises resolution: PATH is emptied and SHIKARI_TOOLS_DIR
// cleared, so Resolve only sees the temp bundled dir. Without
// this, base-image tools (dig in /usr/bin, nmap, ...) resolve
// from the real system and a test's "missing" binary is not
// missing at all.
func repairEnv(t *testing.T) (base, bundled, manifest string) {
	t.Helper()
	base = t.TempDir()
	bundled = filepath.Join(base, "bin")
	if err := os.MkdirAll(bundled, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest = filepath.Join(base, "installed.json")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv(ManifestEnv, manifest)
	t.Setenv(AptRootEnv, filepath.Join(base, ".apt-root"))
	t.Setenv(AptCacheEnv, filepath.Join(base, ".apt-cache"))
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	emptyPath := filepath.Join(base, "empty-path")
	if err := os.MkdirAll(emptyPath, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyPath)
	return base, bundled, manifest
}

func writeManifest(t *testing.T, m *Manifest) {
	t.Helper()
	if err := SaveManifest(m); err != nil {
		t.Fatal(err)
	}
}

func TestRepairBootstrapsManifest(t *testing.T) {
	base, bundled, _ := repairEnv(t)
	// One catalog binary on disk before any manifest exists.
	// A PE fake: on Windows a bare shell script is not a
	// runnable binary (audit P0), so Repair must not record it.
	writeFakePE(t, bundled, "dig")
	rep, err := Repair(DefaultRepairOptions())
	if err != nil {
		t.Fatal(err)
	}
	// Checked counts every catalog tool resolving anywhere
	// (bundled dir, ~/workspace/bin, PATH) — the fake dig plus
	// the base-image tools. The bootstrap must record dig.
	if !rep.Bootstrapped || rep.Checked < 1 {
		t.Fatalf("repair bootstrap = %+v; want Bootstrapped with Checked>=1", rep)
	}
	m, _, err := LoadManifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.ByName("dig") == nil {
		t.Fatalf("bootstrapped manifest missed dig: %+v", m.Tools)
	}
	if _, err := os.Stat(filepath.Join(base, "installed.json")); err != nil {
		t.Fatal("bootstrap did not write the manifest")
	}
}

func TestRepairRecordsDiskTools(t *testing.T) {
	_, bundled, _ := repairEnv(t)
	// dig on disk but NOT in the manifest; nmap in the
	// manifest and present.
	for _, name := range []string{"dig", "nmap"} {
		writeFakePE(t, bundled, name)
	}
	writeManifest(t, &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "nmap", Method: "apt", Binary: "nmap", Package: "nmap", Path: filepath.Join(bundled, "nmap"), Persistent: true, InstalledAt: time.Now().UTC()},
	}})
	rep, err := Repair(RepairOptions{MaxRepairs: 5, Timeout: time.Minute, InstallFunc: func(string) (*InstallResult, error) {
		t.Fatal("no reinstall should be needed")
		return nil, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Missing != 0 {
		t.Fatalf("repair = %+v; want nothing missing", rep)
	}
	m, _, err := LoadManifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.ByName("dig") == nil {
		t.Fatal("repair did not record dig, present on disk but missing from the manifest")
	}
	if m.ByName("nmap") == nil {
		t.Fatal("repair dropped the recorded nmap entry")
	}
}

func TestRepairReinstallsViaStub(t *testing.T) {
	_, bundled, _ := repairEnv(t)
	missing := filepath.Join(bundled, "nmap")
	writeManifest(t, &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "nmap", Method: "go", Binary: "nmap", Package: "example.com/nmap", Path: missing, Persistent: true, InstalledAt: time.Now().UTC()},
	}})
	called := 0
	stub := func(name string) (*InstallResult, error) {
		called++
		if name != "nmap" {
			return nil, fmt.Errorf("stub called for %q", name)
		}
		if err := os.WriteFile(missing, []byte("#!/bin/sh\necho nmap-stub\n"), 0o755); err != nil {
			return nil, err
		}
		return &InstallResult{Name: name, Method: "go", Path: missing, Status: "installed"}, nil
	}
	rep, err := Repair(RepairOptions{MaxRepairs: 5, Timeout: time.Minute, InstallFunc: stub})
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 || rep.Repaired != 1 || rep.Missing != 1 {
		t.Fatalf("repair = called=%d rep=%+v; want 1 stub call, 1 repaired, 1 missing", called, rep)
	}
	if !isExecutableBinary(missing) {
		t.Fatal("stub did not recreate the binary")
	}
	// Manifest updated to the repaired path.
	m, _, err := LoadManifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.ByName("nmap") == nil || m.ByName("nmap").Path != missing {
		t.Fatalf("manifest after repair = %+v", m)
	}
}

func TestRepairFastDefersNetwork(t *testing.T) {
	_, bundled, _ := repairEnv(t)
	missing := filepath.Join(bundled, "nmap")
	writeManifest(t, &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "nmap", Method: "go", Binary: "nmap", Package: "example.com/nmap", Path: missing, Persistent: true, InstalledAt: time.Now().UTC()},
	}})
	stub := func(name string) (*InstallResult, error) {
		t.Fatal("fast repair must not call the installer for a network method")
		return nil, nil
	}
	rep, err := Repair(RepairOptions{FastOnly: true, MaxRepairs: 5, Timeout: time.Minute, InstallFunc: stub})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Deferred != 1 || rep.Repaired != 0 {
		t.Fatalf("fast repair = %+v; want 1 deferred, 0 repaired", rep)
	}
	if !strings.Contains(rep.Outcomes[0].Detail, "network") {
		t.Fatalf("deferral reason must name the network: %q", rep.Outcomes[0].Detail)
	}
}

func TestRepairBudget(t *testing.T) {
	_, bundled, _ := repairEnv(t)
	entries := []ManifestEntry{
		{Name: "nmap", Method: "go", Binary: "nmap", Package: "example.com/nmap", Path: filepath.Join(bundled, "nmap"), Persistent: true, InstalledAt: time.Now().UTC()},
		{Name: "dig", Method: "go", Binary: "dig", Package: "example.com/dig", Path: filepath.Join(bundled, "dig"), Persistent: true, InstalledAt: time.Now().UTC()},
	}
	writeManifest(t, &Manifest{Version: 1, Tools: entries})
	stub := func(name string) (*InstallResult, error) {
		p := filepath.Join(bundled, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho stub\n"), 0o755); err != nil {
			return nil, err
		}
		return &InstallResult{Name: name, Method: "go", Path: p, Status: "installed"}, nil
	}
	rep, err := Repair(RepairOptions{MaxRepairs: 1, Timeout: time.Minute, InstallFunc: stub})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Repaired != 1 || rep.Deferred != 1 || rep.Missing != 2 {
		t.Fatalf("budget repair = %+v; want 1 repaired, 1 deferred, 2 missing", rep)
	}
}

// buildFakeDeb builds a minimal .deb containing usr/bin/<binary>
// (a script printing its name) using dpkg-deb. Skips when
// dpkg-deb is unavailable. Uses the absolute path: repair
// tests run with an emptied PATH.
func buildFakeDeb(t *testing.T, binary string) string {
	t.Helper()
	dpkgDeb := "/usr/bin/dpkg-deb"
	if _, err := os.Stat(dpkgDeb); err != nil {
		if p, lerr := exec.LookPath("dpkg-deb"); lerr == nil {
			dpkgDeb = p
		} else {
			t.Skip("dpkg-deb not available")
		}
	}
	pkgDir := filepath.Join(t.TempDir(), "pkg")
	binDir := filepath.Join(pkgDir, "usr", "bin")
	if err := os.MkdirAll(filepath.Join(pkgDir, "DEBIAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// dpkg-deb requires the control dir at 0755..0775; the
	// test temp root is 0700 and the umask may narrow MkdirAll.
	if err := os.Chmod(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(pkgDir, "DEBIAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	control := "Package: dnsutils\nVersion: 1:9.18-fake\nArchitecture: amd64\nMaintainer: shikari-test\nDescription: fake dnsutils for repair test\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "DEBIAN", "control"), []byte(control), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho fake-" + binary + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, binary), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "dnsutils_1%3a9.18-fake_amd64.deb")
	cmd := exec.Command(dpkgDeb, "--build", pkgDir, out)
	// dpkg-deb shells out to tar/gzip: the test PATH is
	// emptied (repairEnv), so give the subprocess a real one.
	cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin:/usr/sbin")
	if ob, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb --build failed: %v\n%s", err, ob)
	}
	return out
}

func TestRepairAptFromCache(t *testing.T) {
	base, bundled, _ := repairEnv(t)
	deb := buildFakeDeb(t, "dig")
	cache := filepath.Join(base, ".apt-cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	cached := filepath.Join(cache, filepath.Base(deb))
	data, err := os.ReadFile(deb)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cached, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := sha256File(cached)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(cached)
	if err != nil {
		t.Fatal(err)
	}
	// Manifest says dig was installed (persistent apt), but the
	// launcher and the extracted binary are gone — the wipe.
	writeManifest(t, &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "dig", Method: "apt", Binary: "dig", Package: "dnsutils",
			Path: filepath.Join(bundled, "dig"), Persistent: true, InstalledAt: time.Now().UTC(),
			Debs: []DebInfo{{Name: "dnsutils", Version: "1:9.18-fake", SHA256: sum, Size: st.Size(), File: filepath.Base(deb)}}},
	}})
	// The stub must never run: cached .debs repair offline.
	stub := func(name string) (*InstallResult, error) {
		t.Fatalf("apt-from-cache repair called the network installer for %s", name)
		return nil, nil
	}
	rep, err := Repair(RepairOptions{FastOnly: true, MaxRepairs: 5, Timeout: time.Minute, InstallFunc: stub})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Repaired != 1 || rep.Missing != 1 {
		t.Fatalf("apt cache repair = %+v; want 1 repaired, 1 missing", rep)
	}
	if !strings.Contains(rep.Outcomes[0].Detail, "re-extracted") {
		t.Fatalf("repair detail must say re-extracted: %q", rep.Outcomes[0].Detail)
	}
	// The launcher works and resolves via the bundled dir.
	if p, src, ok := Resolve("dig"); !ok || src != SourceBundled {
		t.Fatalf("dig after repair resolves to %q via %q ok=%v; want bundled", p, src, ok)
	}
	out, err := exec.Command(filepath.Join(bundled, "dig"), "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "fake-dig") {
		t.Fatalf("repaired dig launcher run: err=%v out=%q", err, out)
	}
}

// plan/82: a repair pass whose budget is already spent defers
// everything and returns fast — it must never start an install
// it cannot finish.
func TestRepairExpiredBudgetDefersAll(t *testing.T) {
	_, bundled, _ := repairEnv(t)
	writeManifest(t, &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "nmap", Method: "go", Binary: "nmap", Package: "example.com/nmap", Path: filepath.Join(bundled, "nmap"), Persistent: true, InstalledAt: time.Now().UTC()},
	}})
	stub := func(name string) (*InstallResult, error) {
		t.Fatal("expired budget must not call the installer")
		return nil, nil
	}
	start := time.Now()
	rep, err := Repair(RepairOptions{MaxRepairs: 5, Timeout: time.Nanosecond, InstallFunc: stub})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Repaired != 0 || rep.Deferred != 1 || rep.Missing != 1 {
		t.Fatalf("expired-budget repair = %+v; want 0 repaired, 1 deferred, 1 missing", rep)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("expired-budget repair took %v, want < 5s", time.Since(start))
	}
}
