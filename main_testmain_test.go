package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain isolates the root package from the operator's real recon
// tool installation. Root tests drive full hunts/validates against
// loopback twins; with the real bundled bin/ and PATH tools present,
// every hunt also ran afrog (720s/root), nuclei (5m) and dalfox
// (240s/URL) for real, and the package aggregate exceeded the 60m
// suite timeout (panic: test timed out after 1h0m0s, 2026-12-15)
// even though each tool is individually bounded. Hermetic by
// default, like the other packages: empty bundled/tools dirs and a
// PATH without the operator tools roots, so external runners skip
// honestly with their missing-tool reason. Tests that plant fakes
// override these with t.Setenv; a test that needs a real tool must
// say so explicitly and restore the env itself.
//
// Loopback hunt fixtures write rate_limit: 100 in their scope.yaml:
// the 5/sec hard cap protects external programs, and a loopback
// twin/lab scope's explicit rate is honoured by the gate (core
// MaxRatePerSecForHost). At 5/sec one payload hunt alone took
// 262s (994 deep probes) and the package blew the 600s timeout
// (suite16212). External-target fixtures keep rate_limit: 5.
func TestMain(m *testing.M) {
	empty, err := os.MkdirTemp("", "shikari-root-test-tools-")
	if err == nil {
		defer os.RemoveAll(empty)
		if os.Getenv("SHIKARI_TOOLS_BUNDLED_DIR") == "" {
			_ = os.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", empty)
		}
		if os.Getenv("SHIKARI_TOOLS_DIR") == "" {
			_ = os.Setenv("SHIKARI_TOOLS_DIR", empty)
		}
	}
	// Update-check cache: isolate from the operator's real cache
	// so doctor/bare-notice code in tests never reads it or
	// refreshes over the network (0.162.10). Update tests
	// override with t.Setenv + a local release server.
	if os.Getenv("SHIKARI_UPDATE_CACHE_FILE") == "" {
		_ = os.Setenv("SHIKARI_UPDATE_CACHE_FILE",
			filepath.Join(os.TempDir(), "shikari-root-test-no-update-cache.json"))
		_ = os.Remove(os.Getenv("SHIKARI_UPDATE_CACHE_FILE"))
	}
	if path := os.Getenv("PATH"); path != "" {
		kept := make([]string, 0, 32)
		for _, entry := range filepath.SplitList(path) {
			lower := strings.ToLower(filepath.Clean(entry))
			if strings.HasPrefix(lower, `d:\tools\`) || lower == `d:\tools` {
				continue
			}
			kept = append(kept, entry)
		}
		_ = os.Setenv("PATH", strings.Join(kept, string(os.PathListSeparator)))
	}
	os.Exit(m.Run())
}
