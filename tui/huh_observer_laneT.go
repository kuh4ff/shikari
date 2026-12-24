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

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// runObservedForm runs one huh form under observer telemetry.
// name is the stable form id (target.pick, auth.cookie, ...);
// it becomes the event screen so the observer window can name
// the form the user is inside.
func runObservedForm(name string, form *huh.Form) error {
	writeObserverEvent(observerEvent{Model: "huhForm", Kind: "form-start", Screen: name})
	obs := &formObserver{name: name, wheel: map[string]*observerWheelBucket{}}
	form.WithProgramOptions(tea.WithFilter(obs.filter))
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
