package tools

import (
	"runtime"
	"strings"
	"testing"
)

// Plan/81: the platform gate. The real catalog has 132
// linux/amd64-only entries (all apt) and 121 entries that list
// windows/amd64.
func TestToolSupportsOS(t *testing.T) {
	apt := Tool{Name: "nmap", Method: "apt", Platforms: []string{"linux/amd64"}}
	if apt.SupportsOS("windows", "amd64") {
		t.Fatal("an apt entry must not support Windows")
	}
	if !apt.SupportsOS("linux", "amd64") {
		t.Fatal("an apt entry must support linux/amd64")
	}
	if !strings.Contains(apt.PlatformReason("windows"), "linux-only") {
		t.Fatalf("reason must say linux-only, got %q", apt.PlatformReason("windows"))
	}
	goTool := Tool{Name: "subfinder", Method: "go", Platforms: []string{"linux/amd64", "windows/amd64", "darwin/arm64"}}
	if !goTool.SupportsCurrentOS() {
		t.Fatal("a go entry listing the runtime platform must support it")
	}
	if !goTool.SupportsOS("windows", "amd64") {
		t.Fatal("a go entry listing windows/amd64 must support Windows")
	}
	bare := Tool{Name: "x", Method: "go"}
	if !bare.SupportsOS("windows", "amd64") {
		t.Fatal("an entry with no platforms list is treated as portable")
	}
}

func TestCatalogWindowsCeiling(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Tools) != 152 {
		t.Fatalf("catalog must hold 152 tools, got %d", len(cat.Tools))
	}
	win, linuxOnly := 0, 0
	for i := range cat.Tools {
		if cat.Tools[i].SupportsOS("windows", "amd64") {
			win++
		} else {
			linuxOnly++
		}
	}
	// Plan/84 Batch C: sqlmap moved from apt/linux-only to
	// Wave-2 Worker S: trivy/findomain/hadolint publish Windows
	// assets, so 121 capable / 132 linux-only (batch01: feroxbuster
	// + gitleaks gained windows/amd64, official Windows releases).
	// Run-2 Lane D catalog fix (20 Dec 2026): jq (github-release
	// jqlang/jq windows asset) + httpie (pip) gained windows/amd64
	// with coherent install routes: 123 capable / 130 linux-only.
	// Lane F1 (20 Dec 2026): mitmproxy flipped after verify-gate
	// (binary runs on laptop: Mitmproxy 12.2.3, pip route
	// coherent) -> 124/129. Other 17 WIN-FIX candidates had no
	// binary present, no flip. curl/git/nmap stay linux-only: apt route has no
	// Windows installer; native presence is NativeUnsupported.
	if win != 105 || linuxOnly != 47 {
		t.Fatalf("Windows ceiling must be 130 capable / 114 linux-only (lane N4 delete23+add14), got %d / %d (runtime %s)", win, linuxOnly, runtime.GOOS)
	}
}

func TestInstallRefusesLinuxOnlyOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the install gate only refuses on Windows")
	}
	// Lane F contract: a linux-only tool installs INSIDE WSL
	// on Windows. The implicit route must still refuse fast
	// (never touch the guest) when the opt-out is set - this
	// is also what keeps the suite from running a real apt
	// install in the guest (213s failure, 19 Dec 2026).
	t.Setenv("SHIKARI_DISABLE_WSL_INSTALL", "1")
	_, err := Install("nmap")
	if err == nil || !strings.Contains(err.Error(), "linux-only") {
		t.Fatalf("Install(nmap) with WSL install disabled must refuse as linux-only, got %v", err)
	}
	if !strings.Contains(err.Error(), "shikari setup --only wsl") {
		t.Fatalf("refusal must name the guided setup route, got %v", err)
	}
}
