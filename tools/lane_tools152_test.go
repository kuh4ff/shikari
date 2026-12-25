package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane TOOLS152 (25 Dec 2026): hashcat-shaped apt-cache output.
// --recurse expands every alternative provider's section; the
// closure must follow only the first alternative / first
// virtual provider, never intel/nvidia opencl stacks.
func TestTools152ClosureAlternativesNotExpanded(t *testing.T) {
	out := []byte("hashcat\n" +
		"  Depends: hashcat-data\n" +
		" |Depends: pocl-opencl-icd\n" +
		"  Depends: <opencl-icd>\n" +
		"    pocl-opencl-icd\n" +
		"    intel-opencl-icd\n" +
		"    libnvidia-compute-580\n" +
		"  Depends: libc6\n" +
		"hashcat-data\n" +
		"  Depends: python3\n" +
		"pocl-opencl-icd\n" +
		"  Depends: libpocl2t64\n" +
		"intel-opencl-icd\n" +
		"  Depends: libigc1\n" +
		"libnvidia-compute-580\n" +
		"  Depends: nvidia-firmware-580\n" +
		"libc6\n" +
		"  Depends: libgcc-s1\n")
	got := parseAptDependsClosure(out, "hashcat")
	want := map[string]bool{
		"hashcat": true, "hashcat-data": true, "pocl-opencl-icd": true,
		"libc6": true, "python3": true, "libpocl2t64": true, "libgcc-s1": true,
	}
	if len(got) != len(want) {
		t.Fatalf("closure = %v, want keys of %v", got, want)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("closure has alternative-provider leak %q: %v", p, got)
		}
	}
}

// apt execs gpgv by PATH lookup only (Dir::Bin::gpgv ignored,
// proven live); aptEnv must pin system dirs, never inherit a
// caller shim PATH the _apt sandbox user cannot traverse.
func TestTools152AptEnvSystemPathOnly(t *testing.T) {
	t.Setenv("PATH", "/nonexistent-shim")
	for _, kv := range aptEnv() {
		if strings.HasPrefix(kv, "PATH=") {
			if kv != "PATH=/usr/bin:/bin:/usr/sbin:/sbin" {
				t.Fatalf("aptEnv PATH = %q, want system dirs only", kv)
			}
			return
		}
	}
	t.Fatal("aptEnv has no PATH")
}

func TestTools152CachePruneEnv(t *testing.T) {
	t.Setenv(AptCachePruneEnv, "")
	if aptCachePruneEnabled() {
		t.Fatal("prune must default off (cache is offline repair path)")
	}
	t.Setenv(AptCachePruneEnv, "1")
	if !aptCachePruneEnabled() {
		t.Fatal("prune env=1 must enable")
	}
}

// jsleak/secretz verify-fail root: both mkdir ~/.config/<tool>
// non-recursively at startup; on a fresh HOME without ~/.config
// they die silent. ensureProbeConfigDirs must create it.
func TestTools152ProbeConfigDirsFreshHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	ensureProbeConfigDirs()
	if st, err := os.Stat(filepath.Join(home, ".config")); err != nil || !st.IsDir() {
		t.Fatalf("~/.config not created under fresh HOME: %v", err)
	}
}

// Mixed ruby prefix (ubuntu ruby3.2 exe + kali libruby3.3):
// RUBYLIB version dirs must match the executable, not highest.
func TestTools152RubyDirsMatchExecutable(t *testing.T) {
	dirs := []string{
		"usr/lib/ruby/vendor_ruby",
		"usr/lib/ruby/3.2.0",
		"usr/lib/ruby/3.3.0",
		"usr/lib/x86_64-linux-gnu/ruby/3.2.0",
		"usr/lib/x86_64-linux-gnu/ruby/3.3.0",
		"var/lib/gems/3.2.0",
	}
	got := rubyVersionDirsOnly(dirs, "3.2")
	for _, d := range got {
		if strings.Contains(d, "3.3") {
			t.Fatalf("3.3 dir leaked for ruby3.2 exe: %v", got)
		}
	}
	if len(got) != 4 {
		t.Fatalf("got %v, want vendor_ruby + 3.2 dirs", got)
	}
	root := t.TempDir()
	bin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ruby3.2", "ruby3.3"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if v := prefixRubyVersion(root); v != "3.3" {
		t.Fatalf("prefixRubyVersion = %q, want 3.3", v)
	}
}
