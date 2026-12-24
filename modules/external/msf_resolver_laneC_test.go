package external

import (
	"errors"
	"strings"
	"testing"

	"shikari/core"
)

// Lane C (23 Dec 2026): the msf resolver reported msfconsole
// "not installed in WSL distro kali-linux (apt install -y
// msfconsole)" while metasploit-framework 6.5.12 was installed
// at /usr/bin/msfconsole. Two lies: probe-failure read as
// missing, and the install hint named a package that does not
// exist. Both pinned here.

func TestLaneCMSFResolverInconclusiveReason(t *testing.T) {
	_, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) {
			return "", false, errors.New("wsl probe timed out - presence NOT disproven")
		}, nil, "msfconsole")
	if strings.Contains(skip, "not installed") {
		t.Fatalf("inconclusive probe must never say not installed: %q", skip)
	}
	if !strings.Contains(skip, "could not be verified") || !strings.Contains(skip, "NOT proven missing") {
		t.Fatalf("inconclusive skip must name itself: %q", skip)
	}
	if strings.Contains(skip, "apt install") {
		t.Fatalf("inconclusive skip must not carry an install hint: %q", skip)
	}
	// Classifier must agree: blocked-probe, not tool-missing.
	if code := core.ClassifySkipReason(skip); !strings.HasPrefix(code, "blocked:wsl-probe-inconclusive") {
		t.Fatalf("ClassifySkipReason = %q, want blocked:wsl-probe-inconclusive:*", code)
	}
}

func TestLaneCMSFResolverGuestProvenMissingHint(t *testing.T) {
	_, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) { return "", false, nil },
		nil, "msfconsole")
	if !strings.Contains(skip, "not installed in WSL") {
		t.Fatalf("guest-proven absence must say not installed: %q", skip)
	}
	if !strings.Contains(skip, "apt install -y metasploit-framework") {
		t.Fatalf("hint must name the catalog package metasploit-framework: %q", skip)
	}
	if code := core.ClassifySkipReason(skip); !strings.HasPrefix(code, "tool-missing-wsl") {
		t.Fatalf("ClassifySkipReason = %q, want tool-missing-wsl:*", code)
	}
}

func TestLaneCMSFResolverPresentUsesGuestPath(t *testing.T) {
	lt, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) {
			return "/usr/bin/msfconsole", true, nil
		}, nil, "msfconsole")
	if skip != "" {
		t.Fatalf("present msfconsole must resolve, skip %q", skip)
	}
	if len(lt.argv) != 4 || lt.argv[3] != "/usr/bin/msfconsole" {
		t.Fatalf("argv must execute the resolved guest path: %v", lt.argv)
	}
}
