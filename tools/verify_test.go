package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The Verify fixture tests below run POSIX shell scripts as fake
// binaries. There is no /bin/sh on Windows, so they are skipped
// there; the Verify exit-code logic itself is platform-independent
// and is covered on Linux.
func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell-script fixture: no /bin/sh on Windows")
	}
}

func TestVerifyFakeBinary(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"faketool 1.2.3\"; exit 0; fi\necho \"usage: faketool\"; exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "faketool"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ok, ver := Verify("faketool")
	if !ok {
		t.Fatal("want fake binary to verify")
	}
	if ver != "faketool 1.2.3" {
		t.Fatalf("want version line %q, got %q", "faketool 1.2.3", ver)
	}
	res := VerifyTool("faketool")
	if res.Source != SourceBundled || res.Path != filepath.Join(dir, "faketool") {
		t.Fatalf("want bundled source/path, got %+v", res)
	}
}

func TestVerifyExitOneWithOutput(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	script := "#!/bin/sh\necho \"faketool 0.1\"; exit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "exitone"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, ver := Verify("exitone"); !ok || ver != "faketool 0.1" {
		t.Fatalf("want exit-1-with-output to verify, got ok=%v ver=%q", ok, ver)
	}
}

// Exit 255 with output is the usage-error convention of Perl
// scripts (die) and dirb: they print a real version/usage
// banner and then exit 255. The probe must accept them —
// dnswalk and dirb both failed Verify as "not installed"
// before this (plan/71 migration), even though they run fine
// extracted. Other codes (2, 127) with output still fail:
// enum4linux exits 2 on a hardcoded /usr/share path, and a
// loader failure exits 127.
func TestVerifyExit255WithOutput(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	script := "#!/bin/sh\necho \"DIRB v2.22\"; exit 255\n"
	if err := os.WriteFile(filepath.Join(dir, "exit255"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, ver := Verify("exit255"); !ok || ver != "DIRB v2.22" {
		t.Fatalf("want exit-255-with-output to verify, got ok=%v ver=%q", ok, ver)
	}
	script2 := "#!/bin/sh\necho \"some error\"; exit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "exittwo"), []byte(script2), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Verify("exittwo"); ok {
		t.Fatal("want exit-2-with-output NOT to verify")
	}
	// Exit 2 WITH a real usage screen counts (searchsploit:
	// no --version flag, exits 2 on both flags while printing
	// its full help). Exit 2 with a one-line error does not
	// (enum4linux: `cd: can't cd to /usr/share/enum4linux/`).
	script4 := "#!/bin/sh\nprintf 'Usage: faketool [options] term\\n\\n  -h, --help  Show help\\n  -v            Verbose\\n'; exit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "exit2usage"), []byte(script4), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, ver := Verify("exit2usage"); !ok || ver != "Usage: faketool [options] term" {
		t.Fatalf("want exit-2-with-usage-screen to verify, got ok=%v ver=%q", ok, ver)
	}
	script5 := "#!/bin/sh\necho \"cd: can't cd to /usr/share/enum4linux/\"; exit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "exit2err"), []byte(script5), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Verify("exit2err"); ok {
		t.Fatal("want exit-2-with-one-line-error NOT to verify")
	}
	script3 := "#!/bin/sh\necho \"error while loading shared libraries: libfoo.so: cannot open shared object file\"; exit 127\n"
	if err := os.WriteFile(filepath.Join(dir, "exit127"), []byte(script3), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Verify("exit127"); ok {
		t.Fatal("want exit-127 (loader failure) NOT to verify")
	}
}

func TestVerifySilentBinaryFails(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	script := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "silent"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Verify("silent"); ok {
		t.Fatal("want a silent exit-1 binary to fail verification")
	}
}

func TestFirstLineStripsANSI(t *testing.T) {
	got := firstLine("[\x1b[34mINF\x1b[0m] Current Version: v1.2.1\nsecond line\n")
	if got != "[INF] Current Version: v1.2.1" {
		t.Fatalf("want ANSI-stripped first line, got %q", got)
	}
}

func TestVerifyMissing(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if ok, _ := Verify("definitely-not-a-tool"); ok {
		t.Fatal("want missing tool to fail verification")
	}
}

func TestStatusCounts(t *testing.T) {
	// Isolated, read-only status: Status() runs the full
	// auto-repair pass (20-minute budget, network installs for
	// manifest entries whose binaries vanished), which exceeds
	// the go test package timeout whenever the real home
	// manifest has a missing apt tool — the 0.162.14 suite
	// timed out at 600s inside a Kali apt download this way.
	// Counting must never repair or touch the real home.
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	t.Setenv(BundledDirEnv, filepath.Join(dir, "bin"))
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	st, err := StatusOpts(true)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total == 0 {
		t.Fatal("want a non-empty catalog in status")
	}
	if st.Installed+st.Broken+st.Missing+st.Unsupported != st.Total {
		t.Fatalf("want installed+broken+missing+unsupported == total, got %d+%d+%d+%d != %d", st.Installed, st.Broken, st.Missing, st.Unsupported, st.Total)
	}
	if st.BundledDir == "" {
		t.Fatal("want a bundled dir in status")
	}
}

// writeFakeBinary writes a runnable fake binary named name into
// dir: it prints out ("" = silent, like kxss) and exits with
// code. On Windows it writes name.bat (Resolve finds .bat
// launchers; Go's exec runs them via cmd.exe); elsewhere a
// #!/bin/sh script. It returns the written path.
func writeProbeBinary(t *testing.T, dir, name, out string, code int) string {
	t.Helper()
	var file, content string
	if runtime.GOOS == "windows" {
		file = filepath.Join(dir, name+".bat")
		content = "@echo off\r\n"
		if out != "" {
			content += "echo " + out + "\r\n"
		}
		content += fmt.Sprintf("exit /b %d\r\n", code)
	} else {
		file = filepath.Join(dir, name)
		content = "#!/bin/sh\n"
		if out != "" {
			content += "echo \"" + out + "\"\n"
		}
		content += fmt.Sprintf("exit %d\n", code)
	}
	if err := os.WriteFile(file, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return file
}

// writeHangingBinary builds a tiny Go binary that sleeps 30s
// before exiting — a kxss stand-in: it never answers --version
// in time. It needs the go toolchain (present wherever `go
// test` runs); the build is skipped, never failed, when the
// toolchain cannot build the fixture.
func writeHangingBinary(t *testing.T, dir, name string) string {
	t.Helper()
	src := filepath.Join(dir, name+".go")
	prog := "package main\n\nimport \"time\"\n\nfunc main() { time.Sleep(30 * time.Second) }\n"
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Env = append(os.Environ(), "GO111MODULE=off", "CGO_ENABLED=0")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build hanging-binary fixture: %v: %s", err, raw)
	}
	return out
}

// A hanging --version gets exactly one longer retry (load
// tolerance, 15 Dec 2026) and then ends the probe: it must NOT
// also spend timeouts on --help for a binary that could not
// answer the first flag in either window (kxss hangs on both).
// The probe of a 30s sleeper with a 1s timeout therefore costs
// 1s + 3s retry and returns as timedOut in well under 6s
// (trying --help too would cost another 1s + 3s).
func TestRunVersionProbeTimeoutSkipsSecondFlag(t *testing.T) {
	dir := t.TempDir()
	path := writeHangingBinary(t, dir, "hangs")
	start := time.Now()
	if _, ok, timedOut := runVersionProbeTimeout(path, time.Second); ok || !timedOut {
		t.Fatalf("hanging binary must fail as timedOut, got ok=%v timedOut=%v", ok, timedOut)
	}
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("probe of a hanging binary took %v; want < 6s (one retry, must not try --help after a --version double timeout)", elapsed)
	}
}

// Plan/82 §10a: a binary that resolves but does not run is
// BROKEN, not installed. The silent fake is the kxss case
// (--help/--version produce zero output); the one-line-error
// exit-2 fake is the enum4linux case (`can't cd to
// /usr/share/enum4linux/`). Status must count both as broken
// with a reason, and drop their stale manifest entries.
func TestStatusCountsBroken(t *testing.T) {
	dir := t.TempDir()
	bundled := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bundled, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProbeBinary(t, bundled, "goodtool", "goodtool 1.0", 0)
	writeProbeBinary(t, bundled, "silenttool", "", 0)
	writeProbeBinary(t, bundled, "errtool", "cd: can't cd to /usr/share/enum4linux/", 2)
	plats := `"linux/amd64", "windows/amd64", "darwin/arm64"`
	// NEXT111: generated "test" stale fixture tha; catalog loader
	// ab YYYY-MM-DD maangta hai (NEXT60 se FAIL), asal date do.
	cat := `{"version":1,"generated":"2026-11-22","sources":[],"tools":[
		{"name":"goodtool","category":"recon","binary":"goodtool","method":"go","package":"example.com/goodtool","platforms":[` + plats + `]},
		{"name":"silenttool","category":"recon","binary":"silenttool","method":"go","package":"example.com/silenttool","platforms":[` + plats + `]},
		{"name":"errtool","category":"recon","binary":"errtool","method":"go","package":"example.com/errtool","platforms":[` + plats + `]},
		{"name":"missingtool","category":"recon","binary":"missingtool","method":"go","package":"example.com/missingtool","platforms":[` + plats + `]}
	]}`
	t.Setenv("SHIKARI_TOOLS_CATALOG", writeCatalog(t, cat))
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	// Direct Verify assertions: zero-output / failing binaries
	// are reported broken, with a reason.
	if ok, _ := Verify("silenttool"); ok {
		t.Fatal("silent binary must fail verification (kxss case)")
	}
	if res := VerifyTool("silenttool"); res.OK || res.Error == "" {
		t.Fatalf("silent binary must fail with a reason, got %+v", res)
	}
	if ok, _ := Verify("errtool"); ok {
		t.Fatal("one-line-error exit-2 binary must fail verification (enum4linux case)")
	}
	st, err := Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 4 || st.Installed != 1 || st.Broken != 2 || st.Missing != 1 || st.Unsupported != 0 {
		t.Fatalf("want total=4 installed=1 broken=2 missing=1 unsupported=0, got %+v", st)
	}
	if len(st.BrokenTools) != 2 {
		t.Fatalf("want 2 broken tools with reasons, got %+v", st.BrokenTools)
	}
	for _, b := range st.BrokenTools {
		if b.Reason == "" {
			t.Fatalf("broken tool %q has no reason", b.Name)
		}
	}
	// Status bootstraps the manifest from disk (good/silent/err
	// recorded as installed) and then prunes the broken ones.
	if len(st.Pruned) != 2 {
		t.Fatalf("want 2 pruned manifest entries, got %v (err %q)", st.Pruned, st.PruneErr)
	}
	m, ok, err := LoadManifest()
	if err != nil || !ok {
		t.Fatalf("LoadManifest after status = ok=%v err=%v", ok, err)
	}
	if m.ByName("goodtool") == nil {
		t.Fatal("good tool must stay in the manifest")
	}
	if m.ByName("silenttool") != nil || m.ByName("errtool") != nil {
		t.Fatal("broken tools must be pruned from the manifest")
	}
}
