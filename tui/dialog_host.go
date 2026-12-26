// Standalone dialog host (F2, 3 Dec 2026): runs one Dialog as its
// own program, so the session screen can open the Keys screen
// BEFORE a session starts — against the base store — without a
// live scan running. The host owns a DialogStack and quits when
// the stack empties; it forwards popup requests and save/test
// messages the way the LiveModel does for its own stack.
package tui

import (
	"fmt"
	"path/filepath"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

// dialogHostModel is the minimal tea.Model around a DialogStack.
type dialogHostModel struct {
	stack     DialogStack
	store     *keys.Store
	validator KeysValidator
	keymap    *Keymap
	width     int
	height    int
}

// Init starts nothing.
func (m dialogHostModel) Init() tea.Cmd { return nil }

// Update routes messages to the stack, the popup opener, and the
// save/test handlers. The program quits when the stack empties.
func (m dialogHostModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.stack.SetSize(msg.Width, msg.Height)
		return m, nil
	case OpenKeysPopupMsg:
		ident, ok := keys.Lookup(msg.Identity)
		if !ok {
			return m, nil
		}
		popup := NewCredentialPopup(ident, m.store, m.validator, m.keymap)
		if msg.Rotate {
			popup.SetRotate(true)
		}
		m.stack.Push(popup, nil)
		return m, nil
	case KeysSavedMsg:
		// A popup saved a key: refresh the Keys screen
		// underneath, as the LiveModel does.
		if top := m.stack.Top(); top != nil {
			if screen, ok := top.(*KeysScreen); ok {
				screen.Refresh()
				screen.SelectIdentity(msg.Identity)
			}
		}
		return m, nil
	case tea.MouseClickMsg:
		_, _, cmd := m.stack.HandleClick(msg.X, msg.Y)
		if m.stack.IsEmpty() {
			return m, tea.Quit
		}
		return m, cmd
	case tea.MouseReleaseMsg:
		_, _, cmd := m.stack.HandleRelease(msg.X, msg.Y)
		if m.stack.IsEmpty() {
			return m, tea.Quit
		}
		return m, cmd
	case tea.MouseMotionMsg:
		return m, m.stack.HandleMotion(msg.X, msg.Y, msg.Button)
	default:
		_, _, cmd := m.stack.Update(msg)
		if m.stack.IsEmpty() {
			return m, tea.Quit
		}
		return m, cmd
	}
}

// View renders the stacked dialog over an empty base.
func (m dialogHostModel) View() tea.View {
	v := tea.NewView(m.stack.Render("", m.width, m.height))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true
	return v
}

// RunKeysScreen runs the Keys screen standalone against the BASE
// store (F2): the pre-session add path from the session screen.
// On a non-TTY it prints the store summary and returns nil, never
// hanging. The base is anchored (SetStoreBase) so the screen reads
// the same store the CLI sees.
func RunKeysScreen(base string) error {
	abs, err := filepath.Abs(base)
	if err != nil {
		abs = base
	}
	keys.SetStoreBase(abs)
	st := keys.NewStore(keys.DefaultPath(abs))
	_ = st.Load()
	if !IsTTY() {
		fmt.Printf("keys: %d stored in %s — add one with `shikari keys add <identity>`\n", len(st.Entries), st.Path)
		return nil
	}
	validator := keys.DefaultClient()
	km := DefaultKeymap()
	screen := NewKeysScreen(st, validator, nil, km)
	host := dialogHostModel{store: st, validator: validator, keymap: km}
	host.stack.Push(screen, nil)
	p := tea.NewProgram(WrapObserver(host), ProgramOptions()...)
	_, err = p.Run()
	return err
}
