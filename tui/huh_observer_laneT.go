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
	// Alt-screen (NEXT15 human lane): huh's View() is a plain
	// string, so forms rendered inline under the dashboard /
	// shell scrollback - card neeche, purani screen upar.
	// WithViewHook is huh's supported hook into the tea.View;
	// AltScreen makes the form own the screen like every
	// other SHIKARI screen and restores the shell on exit.
	// Accessible mode never reaches the tea program, so it
	// is unaffected.
	form.WithViewHook(formViewHook)
	form.WithProgramOptions(tea.WithFilter(obs.filter))
	// NEXT18: boundary-safe stdin (see input_boundary_next18.go)
	// so a form can never read past its abort/submit key into
	// the next screen's first key. WithInput appends, so it
	// must come after WithProgramOptions above.
	if in := formInput(); in != nil {
		form.WithInput(in)
	}
	err := form.Run()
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
