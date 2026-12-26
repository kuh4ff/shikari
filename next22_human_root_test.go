package main

import (
	"strings"
	"testing"
)

// NEXT22: `hunt --tui --install-tools x` without --safe used
// to show the install card first; a Yes was then swallowed by
// cmdHunt's --safe refusal (nothing installed, no named skip).
// The precondition now refuses by name before any card.
func TestNext22HuntTUISafeBeforeInstallCard(t *testing.T) {
	asked := false
	old := tuiConsentAsk
	tuiConsentAsk = func(title string) (bool, error) {
		asked = true
		return true, nil
	}
	defer func() { tuiConsentAsk = old }()
	err := cmdHuntTUI([]string{"--install-tools", "unfurl", "127.0.0.1"})
	if err == nil || !strings.Contains(err.Error(), "--safe") {
		t.Fatalf("want named --safe refusal, got: %v", err)
	}
	if asked {
		t.Fatal("install card was asked before the --safe precondition — Yes would be swallowed")
	}
	if !strings.Contains(err.Error(), "nothing downloaded") {
		t.Fatalf("refusal must name that nothing downloaded: %v", err)
	}
}

// NEXT22: noskip one-time consents go through askYesNo
// (single-key in the setup TUI), not plain ask (a text field
// where pressing n just typed into the box — dead-looking
// consent). Pin the bridge kind askYesNo produces.
func TestNext22AskYesNoBridgeKind(t *testing.T) {
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	done := make(chan bool, 1)
	go func() {
		done <- sio.askYesNo("  allow graphql for this target on future hunts? [y/N]: ", false)
	}()
	ev := <-bridge.events
	if ev.kind != "yesno" {
		t.Fatalf("consent prompt kind = %q, want yesno (single-key)", ev.kind)
	}
	ev.reply <- "n"
	if got := <-done; got {
		t.Fatal("n must answer No (default-No sacred)")
	}
}
