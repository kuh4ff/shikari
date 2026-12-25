package tools

// Lane INSTALL-NEXT2 (25 Dec 2026): dnsrecon closure extra
// package. The Ubuntu dnsrecon package imports pkg_resources
// without declaring python3-pkg-resources in Depends, so the
// extracted prefix verify died ModuleNotFoundError while the
// system copy masked it on the host (ALLRUN-NEXT-INSTALL.md).
// Hermetic: a fake apt-cache on PATH, no real apt, no network.

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAptClosureExtraPackagesDnsrecon(t *testing.T) {
	got := aptClosureExtraPackages["dnsrecon"]
	if len(got) != 1 || got[0] != "python3-pkg-resources" {
		t.Fatalf("aptClosureExtraPackages[dnsrecon] = %v, want [python3-pkg-resources]", got)
	}
}

func TestMergeAptClosureExtras(t *testing.T) {
	expand := func(extra string) ([]string, error) {
		if extra != "python3-pkg-resources" {
			t.Fatalf("expand called with %q, want python3-pkg-resources", extra)
		}
		// Extra's own closure: itself + a dep already in the
		// base closure (python3) + one new dep.
		return []string{"python3-pkg-resources", "python3", "python3-zipp"}, nil
	}
	got, err := mergeAptClosureExtras(
		[]string{"dnsrecon", "python3-dnspython", "python3"}, "dnsrecon", expand)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dnsrecon", "python3-dnspython", "python3",
		"python3-pkg-resources", "python3-zipp"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("merged closure = %v, want %v (order preserved, deduped)", got, want)
	}

	// No extras named: closure untouched, expand never called.
	called := false
	got, err = mergeAptClosureExtras([]string{"nmap", "libc6"}, "nmap",
		func(string) ([]string, error) { called = true; return nil, nil })
	if err != nil || called || strings.Join(got, ",") != "nmap,libc6" {
		t.Fatalf("no-extra merge = %v called=%v err=%v, want untouched", got, called, err)
	}

	// Extra already in the declared closure: no re-expand
	// (its deps arrived via the closure walk), no duplicate.
	called = false
	got, err = mergeAptClosureExtras(
		[]string{"dnsrecon", "python3-pkg-resources"}, "dnsrecon",
		func(string) ([]string, error) { called = true; return nil, nil })
	if err != nil || called || len(got) != 2 {
		t.Fatalf("already-present merge = %v called=%v err=%v, want untouched", got, called, err)
	}

	// Expand failure is loud and names extra + package: a
	// knowingly incomplete closure must not download.
	_, err = mergeAptClosureExtras([]string{"dnsrecon"}, "dnsrecon",
		func(string) ([]string, error) { return nil, errors.New("apt-cache died") })
	if err == nil || !strings.Contains(err.Error(), "python3-pkg-resources") ||
		!strings.Contains(err.Error(), "dnsrecon") {
		t.Fatalf("expand failure err = %v, want named extra+package", err)
	}
}

// Both download routes (system aptDepClosure and Kali home-apt
// kaliDepClosure) must merge the dnsrecon extra. A fake
// apt-cache answers `depends --recurse ... <pkg>` from a fixed
// fixture; the Kali route's -o opts are ignored by the fixture,
// the package is always the last argument.
func TestDnsreconClosureExtraBothRoutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake apt-cache is a shell script")
	}
	dir := t.TempDir()
	fixture := "#!/bin/sh\n" +
		"for a in \"$@\"; do pkg=\"$a\"; done\n" +
		"case \"$pkg\" in\n" +
		"dnsrecon) printf 'dnsrecon\\n  Depends: python3-dnspython\\n  Depends: <python3:any>\\n    python3\\npython3-dnspython\\n  Depends: <python3:any>\\n    python3\\npython3\\n' ;;\n" +
		"python3-pkg-resources) printf 'python3-pkg-resources\\n  Depends: <python3:any>\\n    python3\\n  Depends: python3-zipp\\npython3\\npython3-zipp\\n' ;;\n" +
		"*) printf '%s\\n' \"$pkg\" ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(dir, "apt-cache"), []byte(fixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	assertDnsrecon := func(route string, closure []string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s route: %v", route, err)
		}
		count := map[string]int{}
		for _, p := range closure {
			count[p]++
		}
		for _, want := range []string{"dnsrecon", "python3-dnspython", "python3",
			"python3-pkg-resources", "python3-zipp"} {
			if count[want] != 1 {
				t.Errorf("%s route closure %v: %s count %d, want exactly 1",
					route, closure, want, count[want])
			}
		}
		if len(closure) == 0 || closure[0] != "dnsrecon" {
			t.Errorf("%s route closure %v: tool package must stay first", route, closure)
		}
	}

	closure, err := aptDepClosure("dnsrecon")
	assertDnsrecon("system", closure, err)

	closure, err = kaliDepClosure(t.TempDir(), "dnsrecon")
	assertDnsrecon("kali-home", closure, err)

	// A package with no named extra gains nothing on either route.
	closure, err = aptDepClosure("nmap")
	if err != nil || len(closure) != 1 || closure[0] != "nmap" {
		t.Fatalf("system nmap closure = %v err=%v, want [nmap]", closure, err)
	}
	closure, err = kaliDepClosure(t.TempDir(), "nmap")
	if err != nil || len(closure) != 1 || closure[0] != "nmap" {
		t.Fatalf("kali-home nmap closure = %v err=%v, want [nmap]", closure, err)
	}
}
