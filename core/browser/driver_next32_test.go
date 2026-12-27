package browser

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Playwright/Puppeteer cache Chromium is auto-detected
// (NEXT32 Lane C: cache present, doctor WARNed, CHROME_PATH
// had to be given by hand).
func TestChromeUserCacheCandidates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix cache layout fixture")
	}
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", "")
	mk := func(rel string) string {
		p := filepath.Join(cache, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho 'Chromium 153.0'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := mk("ms-playwright/chromium-1100/chrome-linux/chrome")
	newer := mk("ms-playwright/chromium-1200/chrome-linux/chrome")
	shell := mk("ms-playwright/chromium_headless_shell-1200/chrome-linux/headless_shell")
	pup := mk("puppeteer/chrome/linux-131/chrome-linux64/chrome")

	cands := chromeUserCacheCandidates()
	joined := strings.Join(cands, "\n")
	for _, want := range []string{old, newer, shell, pup} {
		if !strings.Contains(joined, want) {
			t.Fatalf("candidate %s missing from:\n%s", want, joined)
		}
	}
	// Newest Playwright build first within its pattern.
	if strings.Index(joined, newer) > strings.Index(joined, old) {
		t.Fatalf("newest not first:\n%s", joined)
	}
	// Resolve finds a runnable cache browser when PATH has none.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CHROME_PATH", "")
	got, err := ResolveChromePath("")
	if err != nil {
		t.Fatal(err)
	}
	if got != newer && got != pup && got != shell {
		t.Fatalf("resolved unexpected %s", got)
	}
}

func TestChromeTrulyAbsentHonestError(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", filepath.Join(t.TempDir(), "none"))
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CHROME_PATH", "")
	if runtime.GOOS == "linux" {
		// System locations may exist on the test box; only
		// assert the cache layer is empty here.
		if c := chromeUserCacheCandidates(); len(c) != 0 {
			t.Fatalf("empty cache gave candidates %v", c)
		}
		return
	}
	if _, err := ResolveChromePath(""); err == nil {
		t.Fatal("want honest no-chrome error")
	}
}
