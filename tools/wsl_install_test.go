package tools

import (
	"strings"
	"testing"
)

func laneFCatalog() *Catalog {
	mk := func(name, cat, method, pkg string, platforms ...string) Tool {
		return Tool{Name: name, Category: cat, Binary: name, Method: method, Package: pkg, Platforms: platforms}
	}
	return &Catalog{Tools: []Tool{
		mk("nikto", "web", "apt", "nikto", "linux/amd64"),
		mk("whatweb", "web", "apt", "whatweb", "linux/amd64"),
		mk("openssl", "crypto", "apt", "openssl", "linux/amd64"),
		mk("nmap", "ports", "apt", "nmap", "linux/amd64"),
		mk("evil", "web", "apt", "kali-linux-default", "linux/amd64"),
		mk("subfinder", "subdomains", "go", "github.com/x/subfinder@latest", "linux/amd64", "windows/amd64"),
	}}
}

func TestPlanWSLPackCoreIntersectsLinuxOnly(t *testing.T) {
	// On the test host GOOS decides SupportsCurrentOS; plan must
	// never include a windows-supported tool on Windows and
	// never error on a missing core name.
	planned, err := PlanWSLPack(laneFCatalog(), "core")
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range planned {
		if tool.Name == "subfinder" {
			t.Fatalf("core pack included non-linux-only tool %s", tool.Name)
		}
	}
}

func TestPlanWSLPackCategoryAndNameAndBad(t *testing.T) {
	cat := laneFCatalog()
	web, err := PlanWSLPack(cat, "category:web")
	if err != nil {
		t.Fatal(err)
	}
	// linux-only web tools in fixture: nikto, whatweb, evil
	// (on a Linux test host SupportsCurrentOS is true for all,
	// so the pack is empty there - assert shape, not count).
	for _, tool := range web {
		if tool.Category != "web" {
			t.Fatalf("category pack leaked %s (%s)", tool.Name, tool.Category)
		}
	}
	if _, err := PlanWSLPack(cat, "category:nope"); err == nil {
		t.Fatal("unknown category must error")
	}
	if _, err := PlanWSLPack(cat, "no-such-tool"); err == nil {
		t.Fatal("unknown tool must error")
	}
}

func TestValidAptPackage(t *testing.T) {
	good := []string{"nikto", "whatweb", "openssl", "netcat-traditional", "hping3", "golang-go", "python3-pip", "libssl3t64"}
	for _, p := range good {
		if !validAptPackage(p) {
			t.Errorf("validAptPackage(%q) = false, want true", p)
		}
	}
	bad := []string{"", "kali-linux-default", "kali-linux-everything", "nikto; rm -rf /", "nikto $(id)", "-y", "Nikto", "a b", "pkg|cat"}
	for _, p := range bad {
		if validAptPackage(p) {
			t.Errorf("validAptPackage(%q) = true, want false", p)
		}
	}
}

func TestParseAptSimulate(t *testing.T) {
	out := "Reading package lists... Done\n" +
		"Need to get 12.3 MB of archives.\n" +
		"After this operation, 45.6 MB of additional disk space will be used.\n"
	dl, add := parseAptSimulate(out)
	if dl != 12300000 || add != 45600000 {
		t.Fatalf("parseAptSimulate = (%d, %d), want (12300000, 45600000)", dl, add)
	}
	dl, add = parseAptSimulate("0 upgraded, 0 newly installed")
	if dl != 0 || add != 0 {
		t.Fatalf("empty simulate = (%d, %d), want (0, 0)", dl, add)
	}
}

func TestCheckWSLDiskGuard(t *testing.T) {
	if err := checkWSLDiskGuard(2<<30, 100<<20); err != nil {
		t.Fatalf("ample disk refused: %v", err)
	}
	err := checkWSLDiskGuard(600<<20, 400<<20)
	if err == nil || !strings.Contains(err.Error(), "disk guard") {
		t.Fatalf("tight disk not refused with disk-guard error: %v", err)
	}
}

func TestWSLStateResumeRoundTrip(t *testing.T) {
	t.Setenv("SHIKARI_WSL_STATE", t.TempDir()+"/state.json")
	st := loadWSLState("kali-linux")
	st.Tools["nikto"] = wslToolState{Status: "installed", Package: "nikto", Version: "2.5.0"}
	st.save()
	back := loadWSLState("kali-linux")
	if back.Tools["nikto"].Version != "2.5.0" {
		t.Fatalf("resume state lost nikto: %+v", back.Tools)
	}
	other := loadWSLState("ubuntu")
	if len(other.Tools) != 0 {
		t.Fatalf("state leaked across distros: %+v", other.Tools)
	}
}

func TestParseAptSimulateInstAndInstalledSize(t *testing.T) {
	// apt 3.x --simulate shape (live kali, 19 Dec 2026):
	// Inst/Conf lines, no size lines.
	sim := "Inst locales-all (2.43-8 kali [amd64])\n" +
		"Inst nmap (7.991 kali [amd64])\n" +
		"Conf nmap (7.991 kali [amd64])\n" +
		"Inst nmap-common (7.991 kali [all])\n"
	inst := parseAptSimulateInstPkgs(sim)
	if len(inst) != 3 {
		t.Fatalf("inst pkgs = %v, want 3 distinct", inst)
	}
	want := map[string]bool{}
	for _, p := range inst {
		want[p] = true
	}
	cache := "Package: nmap\nVersion: 7.991\nInstalled-Size: 4990\n\n" +
		"Package: locales-all\nVersion: 2.43-8\nInstalled-Size: 236588\n\n" +
		"Package: locales-all\nInstalled-Size: 236446\nVersion: 2.42-16\n\n" +
		"Package: unrelated\nInstalled-Size: 999999\n"
	got := parseAptCacheInstalledBytes(cache, want)
	wantBytes := uint64(4990+236588) * 1024
	if got != wantBytes {
		t.Fatalf("installed bytes = %d, want %d (first stanza only, wanted pkgs only)", got, wantBytes)
	}
	if pkgs := parseAptSimulateInstPkgs("0 upgraded, 0 newly installed"); len(pkgs) != 0 {
		t.Fatalf("empty simulate inst = %v, want none", pkgs)
	}
}

func TestWSLCorePackCopy(t *testing.T) {
	a := WSLCorePack()
	if len(a) == 0 {
		t.Fatal("core pack empty")
	}
	a[0] = "mutated"
	if WSLCorePack()[0] == "mutated" {
		t.Fatal("WSLCorePack must return a copy")
	}
}
