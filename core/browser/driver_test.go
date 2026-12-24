package browser

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestResolveChromePathExplicitMissing: an explicit --chrome path
// that does not exist fails with an error naming the missing
// binary (DESIGN §10.3.1) — never a silent fallback.
func TestResolveChromePathExplicitMissing(t *testing.T) {
	_, err := ResolveChromePath(filepath.Join(t.TempDir(), "no-such-chrome"))
	if err == nil {
		t.Fatal("expected an error for a missing explicit Chrome path")
	}
	if !strings.Contains(err.Error(), "no-such-chrome") {
		t.Fatalf("error should name the missing binary, got: %v", err)
	}
	if !strings.Contains(err.Error(), "no Chrome binary found") {
		t.Fatalf("error should carry the ErrNoChrome text, got: %v", err)
	}
}

// TestResolveChromePathExplicitOK: an explicit path to a real
// executable file resolves to its absolute path.
func TestResolveChromePathExplicitOK(t *testing.T) {
	dir := t.TempDir()
	// A fake chrome: any executable file. The name does not
	// matter for the explicit path — existence is the check.
	fake := filepath.Join(dir, "my-chrome")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveChromePath(fake)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(fake)
	if err != nil {
		t.Fatal(err)
	}
	if got != abs {
		t.Fatalf("got %q, want absolute %q", got, abs)
	}
}

// TestResolveChromePathFromPATH: a chrome binary on PATH is
// found. The temp dir is prepended to PATH for the test; the
// assertion compares cleaned absolute paths (the temp-path
// normalisation rule: never hardcode /tmp/, and compare with
// filepath-cleaned values). Windows: exec.LookPath only matches
// PATHEXT extensions, so an extensionless fake is invisible and
// the lookup falls through to a real chrome.exe — the fake must
// carry .exe on Windows.
func TestResolveChromePathFromPATH(t *testing.T) {
	dir := t.TempDir()
	name := "google-chrome"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	fake := filepath.Join(dir, name)
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CHROME_PATH", "")
	got, err := ResolveChromePath("")
	if err != nil {
		t.Fatalf("expected PATH lookup to find the fake chrome: %v", err)
	}
	if filepath.Clean(got) != filepath.Clean(fake) {
		t.Fatalf("got %q, want %q", got, fake)
	}
}

// TestResolveChromePathAbsent: with no chrome anywhere, the
// error names the missing binary. The test runs with an empty
// PATH and no CHROME_PATH; on Windows the candidate roots are
// also emptied via env so the lookup has nowhere to go. A test
// that needs a real Chrome SKIPs when the binary is missing
// (blueprints §7) — this one asserts the failure itself, so it
// must not depend on the machine having Chrome.
func TestResolveChromePathAbsent(t *testing.T) {
	t.Setenv("PATH", "")
	t.Setenv("CHROME_PATH", "")
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramFiles", "")
		t.Setenv("ProgramFiles(x86)", "")
		t.Setenv("LocalAppData", "")
	}
	_, err := ResolveChromePath("")
	if err == nil {
		t.Skip("a Chrome binary was found despite the empty PATH (machine Chrome on a non-PATH location) — the absent case cannot be proven here")
	}
	if !strings.Contains(err.Error(), "no Chrome binary found") {
		t.Fatalf("error should name the missing binary, got: %v", err)
	}
}

// TestChromeAbsentSkipsLive: documents the skip-not-fail rule —
// a live-Chrome test would call this helper. The helper itself
// is covered by TestResolveChromePathAbsent above.
func TestChromeAbsentSkipsLive(t *testing.T) {
	if _, err := ResolveChromePath(""); err != nil {
		t.Skipf("no Chrome on this machine — live-Chrome tests skip, they never fail: %v", err)
	}
}

// TestMockDriverCloseIdempotent: Close twice closes the channels
// once and never panics.
func TestMockDriverCloseIdempotent(t *testing.T) {
	m := NewMockDriver()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case _, ok := <-m.NetworkEvents():
		if ok {
			t.Fatal("network channel should be closed")
		}
	default:
		t.Fatal("network channel should be closed, not blocking")
	}
}

// TestMockDriverEmitAfterClose: emitting after Close is a no-op,
// never a panic on a closed channel.
func TestMockDriverEmitAfterClose(t *testing.T) {
	m := NewMockDriver()
	_ = m.Close()
	m.EmitNetwork(NetworkEvent{Method: "GET", URL: "https://example.test/"})
	m.EmitSink(SinkEvent{Source: "location.hash", Sink: "innerHTML", PageURL: "https://example.test/"})
}

// TestMockDriverRecordsClicks: clicks and navigations are
// recorded in order for the approval-gate assertions.
func TestMockDriverRecordsClicks(t *testing.T) {
	m := NewMockDriver()
	ctx := context.Background()
	_ = m.Navigate(ctx, "https://example.test/")
	if _, err := m.ClickLink(ctx, "/a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ClickLink(ctx, "/b"); err != nil {
		t.Fatal(err)
	}
	if got := m.Clicked(); len(got) != 2 || got[0] != "/a" || got[1] != "/b" {
		t.Fatalf("clicked = %v, want [/a /b]", got)
	}
	if got := m.Navigated(); len(got) != 1 || got[0] != "https://example.test/" {
		t.Fatalf("navigated = %v", got)
	}
}
