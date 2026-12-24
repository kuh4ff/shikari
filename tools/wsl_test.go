package tools

import (
	"runtime"
	"strings"
	"testing"
)

func TestWinPathToWSL(t *testing.T) {
	cases := map[string]string{
		`D:\tools\shikari\bin\nuclei.exe`: "/mnt/d/tools/shikari/bin/nuclei.exe",
		`D:/tools/shikari/bin/nuclei.exe`: "/mnt/d/tools/shikari/bin/nuclei.exe",
		`C:\Users\Lenovo\out.txt`:         "/mnt/c/Users/Lenovo/out.txt",
		`c:\temp\a.txt`:                   "/mnt/c/temp/a.txt",
		`https://example.com/x`:           "https://example.com/x",
		`--silent`:                        "--silent",
		`nuclei`:                          "nuclei",
		``:                                "",
		`D:`:                              "D:",
	}
	for in, want := range cases {
		if got := WinPathToWSL(in); got != want {
			t.Errorf("WinPathToWSL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWSLCommandArgv(t *testing.T) {
	cmd := WSLCommand("kali-linux", "nmap", "-sV", `D:\tools\out.txt`, "example.com")
	want := []string{"wsl.exe", "-d", "kali-linux", "nmap", "-sV", "/mnt/d/tools/out.txt", "example.com"}
	got := cmd.Args
	// Args[0] is the resolved wsl.exe path; compare the tail.
	tail := got[len(got)-len(want)+1:]
	if len(tail) != len(want)-1 {
		t.Fatalf("argv tail = %v, want %v", tail, want[1:])
	}
	for i, w := range want[1:] {
		if tail[i] != w {
			t.Errorf("argv[%d] = %q, want %q", i, tail[i], w)
		}
	}
}

func TestWSLAvailableNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows-only: WSL detection is live here")
	}
	if d, ok := WSLAvailable(); ok || d != "" {
		t.Errorf("WSLAvailable() on %s = (%q, %v), want (\"\", false)", runtime.GOOS, d, ok)
	}
}

func TestWSLWarning(t *testing.T) {
	if w := WSLWarning(); !strings.Contains(w, "install WSL or Linux") {
		t.Errorf("WSLWarning() = %q, want it to name installing WSL or Linux", w)
	}
}

func TestWSLInstallHintApt(t *testing.T) {
	tool := &Tool{Name: "nmap", Binary: "nmap", Method: "apt", Package: "nmap"}
	hint := WSLInstallHint("kali-linux", tool)
	if !strings.Contains(hint, "wsl -d kali-linux sudo apt install -y nmap") {
		t.Errorf("WSLInstallHint(apt) = %q", hint)
	}
	if WSLInstallHint("kali-linux", nil) != "" {
		t.Errorf("WSLInstallHint(nil) should be empty")
	}
}

func TestWSLInstallHintGoPackage(t *testing.T) {
	// Regression (tools lane, 2026-11-27): the go hint used the
	// bare binary name (`go install subfinder@latest`), which is
	// not a valid module path. It must use the catalog Package.
	tool := &Tool{Name: "subfinder", Binary: "subfinder", Method: "go", Package: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"}
	hint := WSLInstallHint("kali-linux", tool)
	if !strings.Contains(hint, "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest") {
		t.Errorf("WSLInstallHint(go) = %q, want the module path from Package", hint)
	}
	if strings.Contains(hint, "go install subfinder@latest") {
		t.Errorf("WSLInstallHint(go) = %q, must not install the bare binary name", hint)
	}
}

func TestWSLInstallHintGithubRelease(t *testing.T) {
	// Regression (tools lane, 2026-11-27): github-release tools
	// (trivy, findomain, hadolint) got an empty hint, so `tools
	// list` showed a bare "not installed" with no install step.
	tool := &Tool{Name: "trivy", Binary: "trivy", Method: "github-release", Source: "https://github.com/aquasecurity/trivy"}
	hint := WSLInstallHint("kali-linux", tool)
	if hint == "" || !strings.Contains(hint, "aquasecurity/trivy") {
		t.Errorf("WSLInstallHint(github-release) = %q, want a download hint naming the release source", hint)
	}
	if got := WSLStatusLine("kali-linux", false, tool); !strings.Contains(got, "not installed (") {
		t.Errorf("WSLStatusLine(github-release) = %q, want the hint in parentheses", got)
	}
}

func TestWSLStatusLine(t *testing.T) {
	tool := &Tool{Name: "nmap", Binary: "nmap", Method: "apt", Package: "nmap"}
	if got := WSLStatusLine("kali-linux", true, tool); got != "wsl (kali-linux) — installed" {
		t.Errorf("present line = %q", got)
	}
	if got := WSLStatusLine("kali-linux", false, tool); !strings.Contains(got, "wsl (kali-linux) — not installed") {
		t.Errorf("absent line = %q", got)
	}
}

func TestWSLPresentBatchScript(t *testing.T) {
	// Regression: the old loop script used `$t`, which wsl.exe's
	// outer shell pass expands to empty before the inner sh runs
	// - it found NOTHING, so every linux-only tool showed
	// "not installed" (nmap, msfconsole included).
	script := wslPresentBatchScript([]string{"nmap", "msfconsole", "no-such-tool"})
	if strings.Contains(script, "$") {
		t.Fatalf("script must not contain $variables, got %q", script)
	}
	for _, want := range []string{"command -v nmap", "command -v msfconsole", "command -v no-such-tool"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q: %q", want, script)
		}
	}
	if !strings.HasSuffix(script, "; true") {
		t.Fatalf("script must end with '; true' so a missing last binary cannot make the shell exit non-zero: %q", script)
	}
}

func TestWSLPresentBatchLive(t *testing.T) {
	distro, ok := WSLAvailable()
	if !ok {
		t.Skip("no WSL distro")
	}
	found, err := WSLPresentBatchE(distro, []string{"sh", "definitely-not-a-real-binary-xyz"})
	if err != nil {
		t.Skipf("WSL distro %s did not answer batch probe (wedged/boot timeout, BLOCKED not missing): %v", distro, err)
	}
	if !found["sh"] {
		t.Fatal("want sh present in WSL distro")
	}
	if found["definitely-not-a-real-binary-xyz"] {
		t.Fatal("want fake binary absent")
	}
}
