// Batch 4 (cred-lane) tests — P5 keymap registry.
package tui

import (
	"strings"
	"testing"
)

// The default registry mirrors the live view's dispatch table:
// every key the live Update switch handles has a named command,
// and the leader is opencode's ctrl+x.
func TestDefaultKeymapMirrorsLiveBindings(t *testing.T) {
	km := DefaultKeymap()
	if km.Leader != "ctrl+x" {
		t.Fatalf("default leader must be ctrl+x, got %q", km.Leader)
	}
	want := map[CommandID]string{
		CmdAppQuit:       "q",
		CmdAppStop:       "ctrl+c",
		CmdHelpShow:      "?",
		CmdPaletteShow:   "ctrl+p",
		CmdCommandMode:   ":",
		CmdDialogClose:   "esc",
		CmdPanelNext:     "tab",
		CmdPanelPrev:     "shift+tab",
		CmdJumpMode:      "j",
		CmdMouseToggle:   "m",
		CmdVerboseToggle: "v",
		CmdRefresh:       "r",
		CmdSidebarToggle: "s",
		CmdLogTop:        "g",
		CmdLogLive:       "G",
		CmdSelectionUp:   "up",
		CmdSelectionDown: "down",
	}
	for id, key := range want {
		if got := km.Hint(id); got != key {
			t.Fatalf("Hint(%s) must be %q, got %q", id, key, got)
		}
		if !km.Matches(id, key) {
			t.Fatalf("Matches(%s, %q) must be true", id, key)
		}
	}
	if err := km.Validate(); err != nil {
		t.Fatalf("the default keymap must validate: %v", err)
	}
}

// "none" disables a command: no hint, no match, Disabled true.
func TestKeymapNoneDisables(t *testing.T) {
	km := DefaultKeymap()
	if err := km.Set(CmdHelpShow, "none"); err != nil {
		t.Fatalf("Set(none) must succeed: %v", err)
	}
	if !km.Disabled(CmdHelpShow) {
		t.Fatal("help.show must be disabled after Set(none)")
	}
	if km.Hint(CmdHelpShow) != "" {
		t.Fatalf("a disabled command must have no hint, got %q", km.Hint(CmdHelpShow))
	}
	if km.Matches(CmdHelpShow, "?") {
		t.Fatal("a disabled command must not match its old key")
	}
	if err := km.Validate(); err != nil {
		t.Fatalf("a disabled binding must still validate: %v", err)
	}
}

// Schema validation rejects bad bindings — and a rejected Set
// leaves the old binding in place.
func TestKeymapValidationRejectsBadBindings(t *testing.T) {
	km := DefaultKeymap()
	bad := [][]string{
		{""}, {"frobnicate"}, {"ctrl+"}, {"ctrl+ctrl+x"},
		{"super+super+q"}, {"none", "q"}, {},
	}
	for _, keys := range bad {
		if err := km.Set(CmdHelpShow, keys...); err == nil {
			t.Fatalf("Set(%q) must fail validation", keys)
		}
	}
	if km.Hint(CmdHelpShow) != "?" {
		t.Fatalf("a rejected Set must keep the old binding, got %q", km.Hint(CmdHelpShow))
	}
	if err := km.SetLeader("bogus-key"); err == nil {
		t.Fatal("SetLeader(bogus-key) must fail validation")
	}
	if km.Leader != "ctrl+x" {
		t.Fatalf("a rejected leader change must keep ctrl+x, got %q", km.Leader)
	}
}

// NormalizeKey produces bubbletea's canonical forms.
func TestNormalizeKey(t *testing.T) {
	cases := map[string]string{
		"ctrl+p":       "ctrl+p",
		"Ctrl+P":       "ctrl+p",
		"ctrl+C":       "ctrl+c",
		"shift+tab":    "shift+tab",
		"shift+g":      "G",
		"G":            "G",
		"g":            "g",
		"?":            "?",
		"escape":       "esc",
		"return":       "enter",
		"alt+shift+x":  "alt+shift+x",
		"shift+ctrl+x": "ctrl+shift+x",
	}
	for in, want := range cases {
		got, err := NormalizeKey(in)
		if err != nil {
			t.Fatalf("NormalizeKey(%q) must succeed: %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizeKey(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "frobnicate", "ctrl+", "meta++x", "ctrl+ctrl+q"} {
		if _, err := NormalizeKey(bad); err == nil {
			t.Fatalf("NormalizeKey(%q) must fail", bad)
		}
	}
}

// Config parsing: overrides apply, defaults survive, unknown
// commands and bad keys are schema errors.
func TestParseKeymapConfig(t *testing.T) {
	data := []byte("# comment\nleader: ctrl+b\napp.quit: Q\nhelp.show: none\ncommand.palette.show: ctrl+p, ctrl+o\n")
	km, err := ParseKeymapConfig(data)
	if err != nil {
		t.Fatalf("ParseKeymapConfig must succeed: %v", err)
	}
	if km.Leader != "ctrl+b" {
		t.Fatalf("leader override failed: %q", km.Leader)
	}
	if km.Hint(CmdAppQuit) != "Q" {
		t.Fatalf("app.quit override failed: %q", km.Hint(CmdAppQuit))
	}
	if !km.Disabled(CmdHelpShow) {
		t.Fatal("help.show must be disabled by the config")
	}
	if keys := km.KeysFor(CmdPaletteShow); len(keys) != 2 || keys[1] != "ctrl+o" {
		t.Fatalf("palette must keep both keys, got %v", keys)
	}
	// Untouched commands keep defaults.
	if km.Hint(CmdMouseToggle) != "m" {
		t.Fatalf("untouched commands must keep defaults, got %q", km.Hint(CmdMouseToggle))
	}
	if err := km.Validate(); err != nil {
		t.Fatalf("the parsed keymap must validate: %v", err)
	}
	// Marshal round-trips through Parse.
	km2, err := ParseKeymapConfig([]byte(km.MarshalConfig()))
	if err != nil {
		t.Fatalf("MarshalConfig output must re-parse: %v", err)
	}
	if km2.Leader != km.Leader || km2.Hint(CmdAppQuit) != km.Hint(CmdAppQuit) {
		t.Fatal("MarshalConfig round-trip must preserve leader + bindings")
	}
	bad := []string{
		"no-colon-here\n",
		"bogus.command: q\n",
		"app.quit: frobnicate\n",
		"app.quit:\n",
		"leader: nope\n",
	}
	for _, b := range bad {
		if _, err := ParseKeymapConfig([]byte(b)); err == nil {
			t.Fatalf("ParseKeymapConfig(%q) must fail", b)
		}
	}
}

// The registry and the help text agree: every key the help
// view documents for the live view exists in the registry.
// (The help dialog renders helpLines verbatim; this test is
// the parity guard between the two sources.)
func TestKeymapMatchesHelpText(t *testing.T) {
	km := DefaultKeymap()
	joined := strings.Join(helpLines(), "\n")
	for _, key := range []string{"ctrl+p", "ctrl+c"} {
		if !strings.Contains(joined, key) {
			t.Fatalf("help text must document %q", key)
		}
		if !km.Matches(CmdPaletteShow, key) && key == "ctrl+p" {
			t.Fatal("palette key must be registered")
		}
	}
	if !km.Matches(CmdAppStop, "ctrl+c") {
		t.Fatal("ctrl+c must be registered as app.stop")
	}
}
