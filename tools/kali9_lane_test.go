package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Lane kali9 (25 Dec 2026): the 9 remaining Kali tools proof
// exposed quota/closure/launcher defects. These tests pin the
// fixes without any network or real apt run.

func TestKali9OptsDisablePkgcache(t *testing.T) {
	opts := strings.Join(kaliHomeAptOpts("/tmp/state"), " ")
	for _, want := range []string{
		"Dir::Cache::pkgcache=/dev/null",
		"Dir::Cache::srcpkgcache=/dev/null",
	} {
		if !strings.Contains(opts, want) {
			t.Errorf("opts missing %q: %s", want, opts)
		}
	}
}

func TestKali9DownloadPartialCacheSkipsZeroByte(t *testing.T) {
	cache := t.TempDir()
	// commix cached for real, tzdata truncated to zero bytes by
	// a quota-interrupted download: tzdata must be treated as
	// missing, commix must not be re-downloaded. With no
	// apt-get download stub the call would hit the network, so
	// instead assert the all-cached path: both present and
	// non-empty returns without apt.
	// Real minimal .debs: cache-hit now validates archive
	// integrity (tools152: proxy-truncated JRE .deb poisoned
	// jadx/zaproxy/burpsuite closures), so fake bytes no
	// longer count as cached.
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb not available")
	}
	for _, f := range []string{"commix_4.1_all.deb", "tzdata_2026f_all.deb"} {
		pkg := f[:len(f)-len("_4.1_all.deb")]
		if f[0] == 't' {
			pkg = "tzdata"
		}
		root := filepath.Join(t.TempDir(), pkg)
		if err := os.MkdirAll(filepath.Join(root, "DEBIAN"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(root, 0o755)
		_ = os.Chmod(filepath.Join(root, "DEBIAN"), 0o755)
		control := "Package: " + pkg + "\nVersion: 1.0\nArchitecture: all\nMaintainer: t <t@t>\nDescription: t\n"
		if err := os.WriteFile(filepath.Join(root, "DEBIAN", "control"), []byte(control), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("dpkg-deb", "--build", root, filepath.Join(cache, f)).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb --build %s: %v %s", f, err, out)
		}
	}
	got, err := kaliDownloadPkgs("/tmp/state", []string{"commix", "tzdata"}, cache)
	if err != nil {
		t.Fatalf("all-cached download must not need apt: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("cached = %v, want both debs", got)
	}
	// Zero-byte tzdata is not a cache hit: the call must now
	// try apt-get download for the missing package (which
	// fails against the fake state) instead of returning the
	// truncated deb as fetched.
	if err := os.WriteFile(filepath.Join(cache, "tzdata_2026f_all.deb"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = kaliDownloadPkgs("/tmp/state", []string{"commix", "tzdata"}, cache)
	if err == nil {
		t.Fatalf("zero-byte deb counted as cache hit: %v", got)
	}
}

func TestKali9GhidraHeadlessProbeAcceptance(t *testing.T) {
	usage := "Usage: analyzeHeadless <project_location> <project_name> [options]\n" +
		"  -import <file>  import a file\n"
	if !ghidraHeadlessUsageOK(usage) {
		t.Fatal("real analyzeHeadless usage screen must pass")
	}
	for _, broken := range []string{
		"ERROR: The JDK could not be found",
		"exec: java: not found",
		"Unsupported Java version: 17",
		"",
		"some unrelated output",
	} {
		if ghidraHeadlessUsageOK(broken) {
			t.Fatalf("broken ghidra output accepted: %q", broken)
		}
	}
	// Fake analyzeHeadless script printing the usage screen.
	dir := t.TempDir()
	p := filepath.Join(dir, "analyzeHeadless")
	script := "#!/bin/sh\necho 'Usage: analyzeHeadless <project_location> <project_name>'\nexit 1\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := runGhidraHeadlessProbe(p, 5*time.Second); !ok {
		t.Fatal("fake analyzeHeadless usage probe must pass")
	}
}

func TestKali9JavaEnvFromPrefix(t *testing.T) {
	root := t.TempDir()
	jvm := filepath.Join(root, "usr", "lib", "jvm", "java-21-openjdk-amd64", "bin")
	if err := os.MkdirAll(jvm, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jvm, "java"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := strings.Join(existingAptJavaEnv(root), "\n")
	if !strings.Contains(env, `JAVA_HOME="$ROOT/usr/lib/jvm/java-21-openjdk-amd64"`) {
		t.Fatalf("java env = %q, want JAVA_HOME in prefix", env)
	}
	if got := existingAptJavaEnv(t.TempDir()); got != nil {
		t.Fatalf("no JVM in prefix must mean no java env, got %v", got)
	}
}

func TestKali9CommixPythonPath(t *testing.T) {
	env := aptDataEnv["commix"]
	if len(env) != 1 || !strings.Contains(env[0], "$ROOT/usr/share/commix") {
		t.Fatalf("commix aptDataEnv = %v, want PYTHONPATH share/commix", env)
	}
}

func TestKali9PythonPinAndShebang(t *testing.T) {
	t.Setenv(KaliAptStateEnv, filepath.Join(t.TempDir(), ".apt-state-kali"))
	state, err := setupKaliHomeAptState()
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := os.ReadFile(filepath.Join(state, "preferences"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prefs), "Package: python3* libpython3* libssl3* ruby* libruby*") ||
		!strings.Contains(string(prefs), "Pin-Priority: 600") {
		t.Fatalf("preferences missing python-stack pin:\n%s", prefs)
	}
	root := t.TempDir()
	bin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"sslyze":   "#! /usr/bin/python3\nprint(1)\n",
		"commix":   "#!/usr/bin/python3\nprint(1)\n",
		"envtool":  "#!/usr/bin/env python3\nprint(1)\n",
		"rubytool": "#!/usr/bin/ruby\nputs 1\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if !aptScriptUsesSystemPython(root, "usr/bin/sslyze") ||
		!aptScriptUsesSystemPython(root, "usr/bin/commix") {
		t.Fatal("absolute python3 shebang must be detected")
	}
	if aptScriptUsesSystemPython(root, "usr/bin/envtool") ||
		aptScriptUsesSystemPython(root, "usr/bin/rubytool") {
		t.Fatal("env/ruby shebang must not take the prefix-python path")
	}
}

func TestKali9ClosureVirtualProvider(t *testing.T) {
	out := []byte("sslyze\n" +
		"  Depends: python3-cryptography\n" +
		"  Depends: <python3:any>\n" +
		"    python3\n" +
		"python3-cryptography\n" +
		"  Depends: <python3-cffi-backend-api-min>\n" +
		"    python3-cffi-backend\n" +
		" |Depends: <python3-supported-min>\n" +
		"    python3\n" +
		// Real apt-cache alternative-group shape: |Depends
		// members then ONE final Depends member; the dep
		// after the group is separate (tools152 parser is
		// section/group aware, hashcat closure explosion).
		"  Depends: <python3-supported-max>\n" +
		"    python3\n" +
		"  Depends: libc6\n")
	got := parseAptDependsClosure(out, "sslyze")
	want := map[string]bool{
		"sslyze": true, "python3-cryptography": true,
		"python3": true, "python3-cffi-backend": true, "libc6": true,
	}
	if len(got) != len(want) {
		t.Fatalf("closure = %v, want %v", got, want)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("closure has unexpected %q: %v", p, got)
		}
	}
}

func TestKali9PolicySystemSatisfied(t *testing.T) {
	// Verbatim shape from the 25 Dec ghidra proof: libjpeg8 is
	// installed, candidate only from dpkg status (noble base
	// lists never landed in the home state) — not downloadable.
	// ghidra itself has a real Kali source. A third package is
	// neither installed nor downloadable and must stay named.
	out := []byte("libjpeg8:\n" +
		"  Installed: 8c-2ubuntu11\n" +
		"  Candidate: 8c-2ubuntu11\n" +
		"  Version table:\n" +
		" *** 8c-2ubuntu11 100\n" +
		"        100 /var/lib/dpkg/status\n" +
		"ghidra:\n" +
		"  Installed: (none)\n" +
		"  Candidate: 12.2+ds-0kali2\n" +
		"  Version table:\n" +
		"     12.2+ds-0kali2 100\n" +
		"        100 https://http.kali.org/kali kali-rolling/main amd64 Packages\n" +
		"libgone1:\n" +
		"  Installed: (none)\n" +
		"  Candidate: (none)\n" +
		"  Version table:\n")
	infos := parseAptPolicyInfo(out)
	if infos["libjpeg8"].downloadable || infos["libjpeg8"].installed != "8c-2ubuntu11" {
		t.Fatalf("libjpeg8 = %+v, want installed + not downloadable", infos["libjpeg8"])
	}
	if !infos["ghidra"].downloadable {
		t.Fatalf("ghidra = %+v, want downloadable", infos["ghidra"])
	}
	if infos["libgone1"].downloadable || infos["libgone1"].installed != "(none)" {
		t.Fatalf("libgone1 = %+v, want neither installed nor downloadable", infos["libgone1"])
	}
}

func TestKali9SystemInterpreterShebang(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"wpscan":  "#!/usr/bin/ruby\nrequire 'rubygems'\n",
		"sslyze":  "#!/usr/bin/python3\n",
		"envtool": "#!/usr/bin/env ruby\n",
		"jadx":    "#!/bin/sh\ncd /usr/share/jadx/bin\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := aptScriptSystemInterpreter(root, "usr/bin/wpscan"); got != "ruby" {
		t.Fatalf("wpscan interpreter = %q, want ruby", got)
	}
	if got := aptScriptSystemInterpreter(root, "usr/bin/sslyze"); got != "python3" {
		t.Fatalf("sslyze interpreter = %q, want python3", got)
	}
	if got := aptScriptSystemInterpreter(root, "usr/bin/envtool"); got != "" {
		t.Fatalf("env-shebang interpreter = %q, want empty", got)
	}
	if got := aptScriptSystemInterpreter(root, "usr/bin/jadx"); got != "" {
		t.Fatalf("sh-shebang interpreter = %q, want empty", got)
	}
	if aptRelocatedScripts["jadx"] != "jadx" {
		t.Fatal("jadx must be a relocated script (cd /usr/share/jadx/bin)")
	}
}

func TestKali9HighestVersionDirsOnly(t *testing.T) {
	in := []string{
		"usr/lib/ruby/vendor_ruby",
		"usr/lib/ruby/vendor_ruby/3.3.0",
		"usr/lib/ruby/vendor_ruby/3.2.0",
		"usr/lib/ruby/3.2.0",
		"usr/lib/ruby/3.3.0",
		"usr/lib/x86_64-linux-gnu/ruby/3.2.0",
		"usr/lib/x86_64-linux-gnu/ruby/3.3.0",
		"var/lib/gems/3.3.0",
		"usr/share/rubygems-integration/all",
	}
	got := highestVersionDirsOnly(in)
	for _, d := range got {
		if strings.Contains(d, "3.2.0") {
			t.Fatalf("old version dir kept: %v", got)
		}
	}
	if len(got) != 6 {
		t.Fatalf("got %v, want 6 dirs", got)
	}
}

func TestKali9JvmSymlinkFix(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "usr", "lib", "jvm", "java-25-openjdk-amd64", "conf", "security")
	etc := filepath.Join(root, "etc", "java-25-openjdk", "security")
	for _, d := range []string{conf, etc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "java.security"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(conf, "java.security")
	if err := os.Symlink("/etc/java-25-openjdk/security/java.security", link); err != nil {
		t.Fatal(err)
	}
	fixPrefixJvmSymlinks(root)
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.IsAbs(target) {
		t.Fatalf("symlink still absolute: %s", target)
	}
	if _, err := os.Stat(link); err != nil {
		t.Fatalf("rewritten symlink does not resolve: %v", err)
	}
	if !isBrokenProbeOutput("Exception in thread \"main\" java.lang.InternalError: Error loading java.security file") {
		t.Fatal("java fatal must be broken probe output")
	}
	if !isBrokenProbeOutput("rbconfig.rb:13:in `<module:RbConfig>': ruby lib version (3.2.3) doesn't match executable version (3.3.14) (RuntimeError)") {
		t.Fatal("ruby fatal must be broken probe output")
	}
}

func TestKali9CollapseDoubledRoot(t *testing.T) {
	root := "/home/u/.apt-root"
	triple := root + root + root + "/usr/share/metasploit-framework/Gemfile"
	if got := collapseDoubledRoot(triple, root); got != root+"/usr/share/metasploit-framework/Gemfile" {
		t.Fatalf("collapse = %q", got)
	}
	if got := collapseDoubledRoot(root+"/usr/share/java", root); got != root+"/usr/share/java" {
		t.Fatalf("single prefix must stay: %q", got)
	}
}
