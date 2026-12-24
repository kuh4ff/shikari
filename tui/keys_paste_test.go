package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

// TestKeysPaste is the A4 proof (DESIGN.md §4.2): the keys
// popup's masked field must accept a paste.
//
// Two paste paths exist in Bubble Tea v2.1.2, and both must
// work:
//  1. Bracketed paste (on by default in v2 — the renderer
//     enables it unless the View disables it; there is no
//     tea.WithBracketedPaste() option in v2.1.2): the terminal
//     delivers the text as one tea.PasteMsg.
//  2. Unbracketed paste: the text arrives as KeyPressMsg
//     events — one multi-rune event, or a burst of single
//     runes. The old `len([]rune(key)) == 1` check dropped the
//     multi-rune event entirely.
//
// Negative control: reverting the fix (removing the PasteMsg
// case, or restoring the len==1 check) makes this test FAIL —
// the value stays empty.
func TestKeysPaste(t *testing.T) {
	ident, _ := keys.Lookup("gitlab")
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())

	// Path 1: bracketed paste — one PasteMsg, whole token.
	if _, cmd := popup.Update(tea.PasteMsg{Content: "glpat-abcdefghij1234"}); cmd != nil {
		t.Fatal("a paste must not produce a command")
	}
	if popup.Value() != "glpat-abcdefghij1234" {
		t.Fatalf("PasteMsg must fill the field, got %q", popup.Value())
	}
	// The shape hint updates on paste, not only on typing.
	if !popup.ShapeOK() {
		t.Fatal("the shape hint must turn green after a matching paste")
	}
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "✓") {
		t.Fatalf("the pasted shape match must show ✓:\\n%s", frame)
	}
	// The pasted value is masked and never appears in the frame.
	if strings.Contains(frame, "glpat-abcdefghij1234") {
		t.Fatalf("the pasted value must never appear in the frame:\\n%s", frame)
	}

	// Path 2: multi-rune KeyPressMsg (unbracketed paste).
	popup2 := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	if _, cmd := popup2.Update(tea.KeyPressMsg{Text: "glpat-abcdefghij1234"}); cmd != nil {
		t.Fatal("a multi-rune key must not produce a command")
	}
	if popup2.Value() != "glpat-abcdefghij1234" {
		t.Fatalf("a multi-rune KeyPressMsg must append the whole string, got %q", popup2.Value())
	}

	// Single-rune typing still works (the old path).
	popup3 := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	for _, r := range "glpat-abc" {
		_, _ = popup3.Update(tea.KeyPressMsg{Text: string(r)})
	}
	if popup3.Value() != "glpat-abc" {
		t.Fatalf("single-rune typing must still append, got %q", popup3.Value())
	}
	// ...and backspace still deletes one rune after a paste.
	_, _ = popup3.Update(tea.KeyPressMsg{Text: "backspace"})
	if popup3.Value() != "glpat-ab" {
		t.Fatalf("backspace after typing must delete one rune, got %q", popup3.Value())
	}

	// A paste longer than the field cap is truncated, not lost.
	popup4 := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	long := strings.Repeat("x", 5000)
	_, _ = popup4.Update(tea.PasteMsg{Content: long})
	if len([]rune(popup4.Value())) != maxPasteLen {
		t.Fatalf("an over-long paste must truncate to %d runes, got %d", maxPasteLen, len([]rune(popup4.Value())))
	}
	if popup4.Note() == "" {
		t.Fatal("a truncated paste must say so (the user pasted more than the field holds)")
	}
}

// TestKeysScreenPasteNote: a paste that lands on the Keys
// screen itself (no popup open) is not dropped silently — the
// screen says where to paste instead.
func TestKeysScreenPasteNote(t *testing.T) {
	st, _ := mustTempStore(t)
	screen := NewKeysScreen(st, &fakeValidator{}, nil, DefaultKeymap())
	_, _ = screen.Update(tea.PasteMsg{Content: "glpat-abcdefghij1234"})
	if !strings.Contains(screen.Note(), "paste") {
		t.Fatalf("a paste on the Keys screen must explain where to paste, note = %q", screen.Note())
	}
	// Nothing secret is kept on the screen: the pasted text
	// must not appear in the note or the view.
	if strings.Contains(screen.Note(), "glpat-abcdefghij1234") {
		t.Fatal("the pasted value must never be echoed on the Keys screen")
	}
	frame := stripANSI(screen.View(int(DialogXLarge), 0))
	if strings.Contains(frame, "glpat-abcdefghij1234") {
		t.Fatal("the pasted value must never appear in the Keys screen frame")
	}
}
