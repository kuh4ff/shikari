package main

import (
	"strings"
	"testing"
)

// fix1628: `shikari payloads fetch` worked but payloads was
// missing from --help, so a fresh user could never discover it.
func TestPayloadsHelpEntry(t *testing.T) {
	help, ok := commandHelp["payloads"]
	if !ok {
		t.Fatal("commandHelp has no payloads entry")
	}
	for _, want := range []string{"shikari payloads fetch", "--yes", "shikari payloads status", "SHA-256"} {
		if !strings.Contains(help, want) {
			t.Errorf("payloads help missing %q:\n%s", want, help)
		}
	}
	out, err := wkCapture(t, func() error { usage(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "payloads  fetch [--yes] | status") {
		t.Error("global --help command list has no payloads entry")
	}
	// Nested help must print help, never fetch.
	for _, args := range [][]string{{"fetch", "--help"}, {"status", "--help"}, {"help"}, {"help", "fetch"}} {
		if !nestedHelpRequested("payloads", args) {
			t.Errorf("nestedHelpRequested(payloads, %v) = false, want true", args)
		}
	}
}
