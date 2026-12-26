package tui

// NEXT14 human lane regression: Esc inside a huh form was a
// dead input (huh default Quit is ctrl+c only) while the
// shell and the install-consent card promise esc back/deny
// and No/Esc = download 0. formKeyMap must abort on both
// esc and ctrl+c, and ordinary typing must not abort.

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

func next14Form() *huh.Form {
	var v string
	form := huh.NewForm(huh.NewGroup(
		huh.NewInput().Title("Target").Value(&v),
	))
	form.WithKeyMap(formKeyMap())
	return form
}

func TestNext14FormEscAborts(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  tea.KeyPressMsg
	}{
		{"esc", tea.KeyPressMsg{Code: tea.KeyEsc}},
		{"ctrl+c", tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}},
	} {
		form := next14Form()
		_, _ = form.Update(tc.msg)
		if form.State != huh.StateAborted {
			t.Fatalf("%s: form state = %v, want StateAborted (esc/ctrl+c must abort, never dead)", tc.name, form.State)
		}
	}
}

func TestNext14FormTypingDoesNotAbort(t *testing.T) {
	form := next14Form()
	_, _ = form.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if form.State == huh.StateAborted {
		t.Fatalf("typing 'a' aborted the form; only esc/ctrl+c may abort")
	}
}

func TestNext14FormKeyMapQuitKeys(t *testing.T) {
	keys := formKeyMap().Quit.Keys()
	want := map[string]bool{"ctrl+c": false, "esc": false}
	for _, k := range keys {
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("form Quit keys %v missing %q", keys, k)
		}
	}
}
