package tui

// Huh form telemetry (23 Dec deep wave, Lane TUI): huh forms run
// their own BubbleTea program via form.Run(), so WrapObserver
// never saw a single key inside target/scope/auth/wizard forms
// (the 29s blind spot in the observer audit). runObservedForm
// keeps form.Run() - accessible mode, abort and timeout
// semantics unchanged - and adds a tea.WithFilter hook that
// logs every interaction with the same masking as
// ObserverModel: printable text is always char(*), paste is
// length only, values are never logged.

import (
	"errors"
	"fmt"
	"strings"

	bubbleskey "charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// formKeyMap is the huh keymap every SHIKARI form runs with
// (NEXT14 human lane): huh's default Quit is ctrl+c only, so
// Esc was a dead input inside target/auth/wizard/consent
// forms even though the shell promises esc back/deny and the
// install-consent card promises No/Esc = download 0. Esc now
// aborts the form exactly like ctrl+c (ErrUserAborted); every
// caller already treats that as back/deny, never as consent.
func formKeyMap() *huh.KeyMap {
	km := huh.NewDefaultKeyMap()
	km.Quit = bubbleskey.NewBinding(
		bubbleskey.WithKeys("ctrl+c", "esc"),
		bubbleskey.WithHelp("esc/ctrl+c", "back"),
	)
	return km
}

// formViewHook puts every huh form on the alt screen (see
// runObservedForm). Named so the regression test pins the
// exact hook the runner installs.
func formViewHook(v tea.View) tea.View {
	v.AltScreen = true
	return v
}

// runObservedForm runs one huh form under observer telemetry.
// name is the stable form id (target.pick, auth.cookie, ...);
// it becomes the event screen so the observer window can name
// the form the user is inside.
func runObservedForm(name string, form *huh.Form) error {
	writeObserverEvent(observerEvent{Model: "huhForm", Kind: "form-start", Screen: name})
	obs := &formObserver{name: name, wheel: map[string]*observerWheelBucket{}}
	form.WithKeyMap(formKeyMap())
	// NEXT24 human lane: huh confirm/select fields swallow
	// invalid keys silently (live: z on install/graphql-era
	// cards, payloads, aggressive, accounts, target confirm
	// and target select changed nothing and said nothing),
	// its help line truncates at 80 cols (the n key shed),
	// and a quitting form renders "" (blank alt-screen frame
	// between cards). formWrapModel wraps the form in our
	// own tea program: invalid keys are named and NOT
	// forwarded (the highlighted safe choice cannot move),
	// a valid key clears the note, our own key line always
	// fits, and the view is never blank. Alt-screen (NEXT15)
	// via formViewHook, observer filter and NEXT18
	// boundary-safe stdin unchanged.
	form.SubmitCmd = tea.Quit
	form.CancelCmd = tea.Quit
	opts := []tea.ProgramOption{tea.WithFilter(obs.filter)}
	if in := formInput(); in != nil {
		opts = append(opts, tea.WithInput(in))
	}
	wrap := &formWrapModel{form: form, name: name, width: 80, height: 24}
	_, runErr := tea.NewProgram(wrap, opts...).Run()
	err := runErr
	if form.State == huh.StateAborted || errors.Is(runErr, tea.ErrInterrupted) {
		err = huh.ErrUserAborted
	}
	obs.flushWheel()
	detail := "completed"
	switch {
	case err == nil:
	case errors.Is(err, huh.ErrUserAborted):
		detail = "aborted"
	default:
		// Error class only: the message may embed user input.
		detail = fmt.Sprintf("error %T", err)
	}
	writeObserverEvent(observerEvent{Model: "huhForm", Kind: "form-end", Screen: name, Detail: detail})
	return err
}

type formObserver struct {
	name  string
	wheel map[string]*observerWheelBucket
}

func (o *formObserver) flushWheel() {
	st := &observerState{wheel: o.wheel}
	st.flushWheel()
	o.wheel = map[string]*observerWheelBucket{}
}

// filter logs one message and returns it unchanged - the form
// sees exactly what it would have seen without telemetry.
func (o *formObserver) filter(_ tea.Model, msg tea.Msg) tea.Msg {
	ev := observerEvent{Model: "huhForm", Screen: o.name}
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		o.flushWheel()
		ev.Kind = "key"
		ev.Key = maskKey(msg.String())
	case tea.PasteMsg:
		o.flushWheel()
		ev.Kind = "paste"
		ev.Detail = fmt.Sprintf("len=%d content-masked", len([]rune(msg.Content)))
	case tea.MouseClickMsg:
		o.flushWheel()
		ev.Kind, ev.X, ev.Y = "click", &msg.X, &msg.Y
		ev.Button = msg.Button.String()
	case tea.MouseWheelMsg:
		btn := msg.Button.String()
		b, ok := o.wheel[btn]
		if !ok {
			b = &observerWheelBucket{button: btn, screen: o.name, model: "huhForm"}
			o.wheel[btn] = b
		}
		b.count++
		b.x, b.y = msg.X, msg.Y
		return msg
	case tea.WindowSizeMsg:
		ev.Kind = "resize"
		ev.Detail = fmt.Sprintf("%dx%d", msg.Width, msg.Height)
	case tea.FocusMsg:
		ev.Kind = "focus"
	case tea.BlurMsg:
		ev.Kind = "blur"
	default:
		return msg
	}
	writeObserverEvent(ev)
	return msg
}

// formWrapModel is the NEXT24 wrapper around one huh form.
// It forwards every message the form understands and names
// the ones it would have swallowed.
type formWrapModel struct {
	form      *huh.Form
	name      string
	note      string // invalid-key feedback, cleared by a valid key
	filtering bool   // select filter open: typing is valid
	width     int
	height    int
	last      string // last non-blank frame (never render blank)
}

func (m *formWrapModel) Init() tea.Cmd { return m.form.Init() }

// confirmValidKeys is huh's Confirm keymap (y/n accept/reject,
// h/l/arrows toggle, enter/tab next, shift+tab back) plus the
// form quit keys. Anything else was silent before NEXT24.
var confirmValidKeys = map[string]bool{
	"y": true, "Y": true, "n": true, "N": true,
	"h": true, "l": true, "left": true, "right": true,
	"enter": true, "tab": true, "shift+tab": true,
	"esc": true, "ctrl+c": true,
}

// selectValidKeys is huh's Select keymap outside filter mode.
var selectValidKeys = map[string]bool{
	"up": true, "down": true, "k": true, "j": true,
	"g": true, "G": true, "home": true, "end": true,
	"ctrl+u": true, "ctrl+d": true, "pgup": true, "pgdown": true,
	"enter": true, "tab": true, "shift+tab": true,
	"/": true, "esc": true, "ctrl+c": true,
}

func (m *formWrapModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
	case tea.KeyPressMsg:
		key := msg.String()
		switch m.form.GetFocusedField().(type) {
		case *huh.Confirm:
			if !confirmValidKeys[key] {
				if m.name == "hunt.install-consent" {
					m.note = "key " + key + ": no action - y/n, enter confirm, esc=No install, hunt on"
				} else {
					m.note = "key " + key + ": no action - y/n choose, enter confirms highlighted, esc back"
				}
				return m, nil
			}
		case *huh.Select[string]:
			if m.filtering {
				if key == "esc" || key == "enter" {
					m.filtering = false
				}
			} else if !selectValidKeys[key] {
				m.note = "key " + key + ": no action - up/down move, / filter, enter select, esc back"
				return m, nil
			} else if key == "/" {
				m.filtering = true
			}
		}
		m.note = ""
	case tea.PasteMsg:
		if _, isConfirm := m.form.GetFocusedField().(*huh.Confirm); isConfirm {
			m.note = "paste: no action on yes/no card - y/n choose, enter confirms, esc back"
			return m, nil
		}
	}
	_, cmd := m.form.Update(msg)
	if m.form.State != huh.StateNormal {
		return m, tea.Quit
	}
	return m, cmd
}

// keyLine is our own always-fits key help under the form:
// huh's help truncates at 80 cols and sheds the n key.
// escMeaning names what Esc actually does for this form. The
// install-consent card is the exception by design: Esc means
// No-install (download 0) and the hunt continues; every other
// confirm aborts/back. Calling install Esc "back" live-started
// a hunt the user thought they had backed out of (NEXT24).
func (m *formWrapModel) escMeaning() string {
	if m.name == "hunt.install-consent" {
		return "esc=No install, hunt on"
	}
	return "esc back"
}

func (m *formWrapModel) keyLine() string {
	switch m.form.GetFocusedField().(type) {
	case *huh.Confirm:
		return "keys: y/n choose - left/right toggle - enter confirm - " + m.escMeaning()
	case *huh.Select[string]:
		if m.filtering {
			return "keys: type to filter - enter select - esc stop filtering"
		}
		// NEXT27-FE: install-consent is a select now; its Esc
		// still means No-install/hunt-on, never back.
		return "keys: up/down move - / filter - enter select - " + m.escMeaning()
	}
	return ""
}

func (m *formWrapModel) View() tea.View {
	content := m.form.View()
	if strings.TrimSpace(content) == "" {
		// A quitting/not-yet-sized form renders "" - the
		// blank card captures of NEXT23. Keep the last
		// real frame (or a named placeholder) instead.
		content = m.last
		if content == "" {
			content = "SHIKARI - " + m.name + " (loading...)"
		}
	} else {
		m.last = content
	}
	var tail []string
	if kl := m.keyLine(); kl != "" {
		tail = append(tail, truncate(kl, m.width))
	}
	if m.note != "" {
		tail = append(tail, truncate("! "+m.note, m.width))
	}
	if len(tail) > 0 {
		lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
		// A tall card (the 80x24 install card) can push our
		// key line and invalid-key note below the terminal.
		// Preserve the card head and interactive tail, shedding
		// descriptive middle lines instead of the feedback.
		if m.height > 0 && len(lines)+len(tail) > m.height {
			keep := m.height - len(tail)
			if keep < 1 {
				keep = 1
			}
			if keep < len(lines) {
				lines = lines[:keep]
			}
		}
		content = strings.Join(append(lines, tail...), "\n")
	}
	v := tea.NewView(content)
	v.ReportFocus = true
	return formViewHook(v)
}
