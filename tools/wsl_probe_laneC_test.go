package tools

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Lane C (23 Dec 2026 user hunt): msfconsole/openssl/whatweb/
// nikto + 7 more linux tools were reported "not installed in
// WSL distro kali-linux" while all were installed at /usr/bin.
// The probe had failed; the bool answer merged probe-failure
// into missing, and a fast-error negative was cached forever.
// These tests pin the three-way split: present / guest-proven
// missing / inconclusive (never cached, never "missing").

func laneCProbeSeam(t *testing.T, fn func() ([]byte, error)) {
	t.Helper()
	old := wslProbeExec
	wslProbeExec = func(timeout time.Duration, name string, args ...string) ([]byte, error) {
		return fn()
	}
	clearWSLGuestDown()
	t.Cleanup(func() {
		wslProbeExec = old
		clearWSLGuestDown()
	})
}

func TestLaneCWSLProbePresentPath(t *testing.T) {
	laneCProbeSeam(t, func() ([]byte, error) {
		return []byte("/usr/bin/msfconsole\n/usr/bin/msfconsole\nSHIKARI_PROBE_DONE\n"), nil
	})
	path, present, err := WSLToolPresentE("kali-linux", "msfconsole-lanec-present")
	if err != nil || !present || path != "/usr/bin/msfconsole" {
		t.Fatalf("present probe = (%q,%v,%v), want /usr/bin/msfconsole,true,nil", path, present, err)
	}
}

func TestLaneCWSLProbeGuestProvenMissing(t *testing.T) {
	laneCProbeSeam(t, func() ([]byte, error) {
		return []byte("SHIKARI_PROBE_DONE\n"), nil
	})
	path, present, err := WSLToolPresentE("kali-linux", "msfconsole-lanec-missing")
	if err != nil || present || path != "" {
		t.Fatalf("missing probe = (%q,%v,%v), want \"\",false,nil (guest-proven)", path, present, err)
	}
}

func TestLaneCWSLProbeFailureIsInconclusiveNotMissing(t *testing.T) {
	calls := 0
	laneCProbeSeam(t, func() ([]byte, error) {
		calls++
		return nil, errors.New("exit status 1")
	})
	_, present, err := WSLToolPresentE("kali-linux", "msfconsole-lanec-inconclusive")
	if present {
		t.Fatal("failed probe must not report present")
	}
	if err == nil || !strings.Contains(err.Error(), "NOT disproven") {
		t.Fatalf("failed probe err = %v, want inconclusive NOT-disproven", err)
	}
	if calls != 2 {
		t.Fatalf("fast-error probe calls = %d, want 1 retry (2 total)", calls)
	}
	// Inconclusive is never cached: a now-healthy guest answers.
	wslProbeExec = func(timeout time.Duration, name string, args ...string) ([]byte, error) {
		return []byte("/usr/bin/msfconsole\nSHIKARI_PROBE_DONE\n"), nil
	}
	path, present, err := WSLToolPresentE("kali-linux", "msfconsole-lanec-inconclusive")
	if err != nil || !present || path != "/usr/bin/msfconsole" {
		t.Fatalf("post-failure probe = (%q,%v,%v), want present (inconclusive was cached!)", path, present, err)
	}
}

func TestLaneCWSLProbeGuestDownIsInconclusive(t *testing.T) {
	laneCProbeSeam(t, func() ([]byte, error) {
		t.Fatal("breaker must fail fast without probing")
		return nil, nil
	})
	markWSLGuestDown()
	_, present, err := WSLToolPresentE("kali-linux", "msfconsole-lanec-breaker")
	if present || err == nil || !strings.Contains(err.Error(), "NOT disproven") {
		t.Fatalf("breaker probe = present %v err %v, want inconclusive", present, err)
	}
}

func TestLaneCWSLProbeParse(t *testing.T) {
	if _, proven := wslProbeParse([]byte("/usr/bin/msfconsole\n")); proven {
		t.Fatal("no marker must be unproven")
	}
	if path, proven := wslProbeParse([]byte("/mnt/c/Windows/msfconsole\nSHIKARI_PROBE_DONE\n")); !proven || path != "" {
		t.Fatalf("/mnt interop path = (%q,%v), want proven missing", path, proven)
	}
	if !strings.Contains(wslProbeScript("msfconsole"), "/usr/bin/msfconsole") {
		t.Fatal("probe script must check /usr/bin directly (PATH-independent)")
	}
	if wslBinaryNameOK("msfconsole; rm -rf /") {
		t.Fatal("unsafe binary name must be refused")
	}
}
