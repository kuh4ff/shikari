// AI setup dialog (F4, 3 Dec 2026): the TUI entry for the AI
// endpoint / API key, which had none — the key lived in the
// environment only, invisible from the TUI.
//
// DECISION (recorded explicitly, per the audit): ENV-ONLY, no
// persistent file store for the AI key. core/ai's contract is
// "the API key reaches SHIKARI through the environment ONLY ...
// never written to disk" (provider.go), and a 0600 file store
// would duplicate keys.yaml's threat model without its
// rotation/test-before-save machinery — while the user must rotate
// the keys he pasted in chat anyway. So: Test runs a live probe
// with the entered values; Save writes them into the CURRENT
// process env only (the running TUI's probe flips ON immediately)
// and tells the user the variable name to persist himself. The
// value is never printed — no setx line with the key in it —
// and never written to any file.
package tui

import (
	"fmt"
	"os"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"shikari/core/ai"
)

// aiField labels for the four inputs, in focus order.
var aiFieldLabels = []string{"Provider (xingchi|agentrouter)", "Model", "Base URL (optional)", "API key (paste — never shown in logs)"}

// AISetupDialog is the :ai dialog.
type AISetupDialog struct {
	inputs  [4]textinput.Model
	focus   int
	testing bool
	note    string
	// probe is the live-test seam (ai.ProbeWith by default; tests
	// substitute a stub so no network is needed).
	probe  func(key, provider, model, baseURL string) ai.ProbeResult
	footer DialogFooter
	geom   DialogLayoutGeometry
}

// NewAISetupDialog builds the dialog, prefilled from the current
// environment (provider/model/base URL only — the key field always
// starts empty and is never read back from anywhere).
func NewAISetupDialog() *AISetupDialog {
	d := &AISetupDialog{probe: ai.ProbeWith}
	prefill := []string{
		os.Getenv(ai.EnvProvider),
		os.Getenv(ai.EnvModel),
		os.Getenv(ai.EnvBaseURL),
		"",
	}
	placeholders := []string{"xingchi", "gpt-6.1-sol", "https://api.xingchiapi.com", "paste the API key"}
	for i := range d.inputs {
		in := textinput.New()
		in.Placeholder = placeholders[i]
		in.CharLimit = 200
		in.SetWidth(56)
		if prefill[i] != "" {
			in.SetValue(prefill[i])
		}
		d.inputs[i] = in
	}
	// The key field masks its content on screen.
	d.inputs[3].EchoMode = textinput.EchoPassword
	d.footer = DialogFooter{
		Primary:   NewButtonRow(NewButton("Test & save", "test-save")),
		Secondary: NewButtonRow(NewButton("Close", "close")),
		HintCommands: map[string]CommandID{
			"close": CmdDialogClose,
		},
	}
	d.footer.ResolveHints()
	_ = d.inputs[0].Focus()
	return d
}

// Title is the dialog title.
func (d *AISetupDialog) Title() string { return "AI setup" }

// Size is the large (88-column) dialog.
func (d *AISetupDialog) Size() DialogSize { return DialogLarge }

// Dismissible reports true: esc closes the dialog.
func (d *AISetupDialog) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (d *AISetupDialog) CloseOnClickOutside() bool { return true }

// Note returns the transient note line (tests).
func (d *AISetupDialog) Note() string { return d.note }

// IsTesting reports whether a probe is in flight (tests).
func (d *AISetupDialog) IsTesting() bool { return d.testing }

// NeedsSpinner: probe-in-flight animates on the spinner tick.
func (d *AISetupDialog) NeedsSpinner() bool { return d.testing }

// Values returns the four field values (tests; the key is returned
// only so tests can assert it was read, never printed or logged).
func (d *AISetupDialog) Values() (provider, model, baseURL, key string) {
	return d.inputs[0].Value(), d.inputs[1].Value(), d.inputs[2].Value(), d.inputs[3].Value()
}

// aiSetupDoneMsg carries the probe outcome back to the dialog.
type aiSetupDoneMsg struct{ res ai.ProbeResult }

// test starts the live probe with the entered values. A missing key
// is a note, not a network call.
func (d *AISetupDialog) test() tea.Cmd {
	if d.testing {
		return nil
	}
	provider, model, baseURL, key := d.Values()
	if strings.TrimSpace(key) == "" {
		d.note = "paste an API key first — nothing was tested"
		return nil
	}
	d.testing = true
	d.note = "testing " + strings.TrimSpace(provider) + "…"
	probe := d.probe
	if probe == nil {
		probe = ai.ProbeWith
	}
	return func() tea.Msg {
		return aiSetupDoneMsg{res: probe(key, provider, model, baseURL)}
	}
}

// applyProbe consumes the probe outcome: ON saves the values into
// the current process env (this TUI session only) and says so;
// OFF shows the exact reason and saves nothing.
func (d *AISetupDialog) applyProbe(m aiSetupDoneMsg) {
	d.testing = false
	if !m.res.On {
		d.note = "AI OFF — " + m.res.Reason + ". Nothing saved."
		return
	}
	provider, model, baseURL, key := d.Values()
	if strings.TrimSpace(provider) == "" {
		provider = "xingchi"
	}
	os.Setenv(ai.EnvProvider, strings.TrimSpace(provider))
	if strings.TrimSpace(model) != "" {
		os.Setenv(ai.EnvModel, strings.TrimSpace(model))
	}
	if strings.TrimSpace(baseURL) != "" {
		os.Setenv(ai.EnvBaseURL, strings.TrimSpace(baseURL))
	}
	os.Setenv(ai.EnvAPIKey, key)
	d.note = fmt.Sprintf("AI ON — %s/%s for this TUI session only. To persist it, set %s in your own shell (the value is never shown here).", m.res.Provider, m.res.Model, ai.EnvAPIKey)
}

// focusField moves keyboard focus to field i.
func (d *AISetupDialog) focusField(i int) {
	for j := range d.inputs {
		d.inputs[j].Blur()
	}
	d.focus = i
	_ = d.inputs[i].Focus()
}

// bodyLines renders the dialog body: fields, note, env-only line.
func (d *AISetupDialog) bodyLines() []string {
	lines := []string{
		"AI key is env-only: Test & save sets it for this TUI session;",
		"nothing is written to disk. The key is never shown or logged.",
		"",
	}
	for i, in := range d.inputs {
		marker := "  "
		if i == d.focus {
			marker = "▸ "
		}
		lines = append(lines, marker+aiFieldLabels[i]+":", "  "+in.View())
	}
	if d.testing {
		lines = append(lines, "", "testing…")
	}
	if d.note != "" {
		lines = append(lines, "", d.note)
	}
	lines = append(lines, "", "tab next field · enter Test & save · esc close")
	return lines
}

// View renders the dialog box.
func (d *AISetupDialog) View(width, height int) string {
	body := d.bodyLines()
	// Lane B: env-only intro as markdown, fields stay plain.
	body, _ = markdownIntroSplice(body, 2,
		PlainLinesMarkdown([]string{body[0] + " " + body[1]}), width)
	layout := DialogLayout{Title: d.Title(), Body: body, Footer: d.footer}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// Update handles keys and the async probe result.
func (d *AISetupDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case aiSetupDoneMsg:
		d.applyProbe(m)
		return d, nil
	case tea.KeyPressMsg:
		switch m.String() {
		case "tab", "shift+tab":
			next := d.focus + 1
			if m.String() == "shift+tab" {
				next = d.focus - 1
			}
			if next < 0 {
				next = len(d.inputs) - 1
			}
			if next >= len(d.inputs) {
				next = 0
			}
			d.focusField(next)
			return d, nil
		case "enter":
			return d, d.test()
		case "left", "right", " ", "space":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			switch activated {
			case "test-save":
				return d, d.test()
			case "close":
				return nil, nil
			}
			return d, cmd
		}
		var cmd tea.Cmd
		d.inputs[d.focus], cmd = d.inputs[d.focus].Update(msg)
		return d, cmd
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "test-save" {
		return d, d.test()
	}
	return d, cmd
}

// HandleClick activates a footer button on click.
func (d *AISetupDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow < 0 {
		return d, nil, true
	}
	if y != d.geom.FooterRow {
		return d, nil, true
	}
	actions := []string{}
	for _, b := range d.footer.Primary.Buttons {
		actions = append(actions, b.Action)
	}
	for _, b := range d.footer.Secondary.Buttons {
		actions = append(actions, b.Action)
	}
	for i, rc := range d.geom.Buttons {
		if i >= len(actions) {
			break
		}
		if x >= rc.X && x < rc.X+rc.Width {
			switch actions[i] {
			case "test-save":
				return d, d.test(), true
			case "close":
				return nil, nil, true
			}
			return d, nil, true
		}
	}
	return d, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (d *AISetupDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Primary.HandleMotion(x - 2)
		d.footer.Secondary.HandleMotion(x - 2)
	} else {
		d.footer.Primary.HandleMotion(-1)
		d.footer.Secondary.HandleMotion(-1)
	}
	return d, nil
}

// OnClose runs when the dialog leaves the stack; nothing to clean up.
func (d *AISetupDialog) OnClose() tea.Cmd { return nil }

// openAISetupDialog pushes the :ai dialog on the live screen.
func (m *LiveModel) openAISetupDialog() {
	m.pushDialog(NewAISetupDialog())
}
