// OAST arm (F6, 3 Dec 2026): the blind-detection callback URL for a
// session. The URL itself is stored in <sessionDir>/config/oast.txt
// (0600, URL only, never a secret) and mirrored into the session
// scope.yaml's `oast_url:` line, which the diff arms read. The live
// screen shows the arm's host in the SESSION panel (:oast to change).
package tui

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

// OASTPath is the session's OAST record.
func OASTPath(dir string) string { return filepath.Join(dir, "config", "oast.txt") }

// LoadOAST reads the session's OAST URL ("", nil when none is set).
func LoadOAST(dir string) (string, error) {
	data, err := os.ReadFile(OASTPath(dir))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// SaveOAST writes the session's OAST URL (0600). The value is
// validated first; an invalid URL is never stored.
func SaveOAST(dir, raw string) error {
	u := strings.TrimSpace(raw)
	if err := ValidateOASTURL(u); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(OASTPath(dir), []byte(u+"\n"), 0o600)
}

// ValidateOASTURL requires an http(s) URL with a host. Only the
// scheme + host are checked — the provider path is the user's.
func ValidateOASTURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("not a URL: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("want an http(s) URL, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("URL has no host")
	}
	return nil
}

// OASTHost returns the host part of a URL for display (never a
// token in it). An unparsable value is returned trimmed, as-is.
func OASTHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(raw)
	}
	return u.Host
}

// OASTDialog is the :oast dialog: the configured URL plus a field
// to set/change it mid-run. Enter saves (oast.txt + the session
// scope.yaml's oast_url line); esc closes.
type OASTDialog struct {
	dir    string
	input  textinput.Model
	note   string
	footer DialogFooter
	geom   DialogLayoutGeometry
}

// NewOASTDialog builds the dialog, prefilled with the current URL.
func NewOASTDialog(dir string) *OASTDialog {
	in := textinput.New()
	in.Placeholder = "https://...oast.live"
	in.CharLimit = 200
	in.SetWidth(60)
	if cur, err := LoadOAST(dir); err == nil && cur != "" {
		in.SetValue(cur)
	}
	d := &OASTDialog{dir: dir, input: in}
	d.footer = DialogFooter{
		Primary:   NewButtonRow(NewButton("Save", "save")),
		Secondary: NewButtonRow(NewButton("Close", "close")),
		HintCommands: map[string]CommandID{
			"close": CmdDialogClose,
		},
	}
	d.footer.ResolveHints()
	_ = d.input.Focus()
	return d
}

// Title is the dialog title.
func (d *OASTDialog) Title() string { return "OAST — blind detection" }

// Size is the large (88-column) dialog.
func (d *OASTDialog) Size() DialogSize { return DialogLarge }

// Dismissible reports true: esc closes the dialog.
func (d *OASTDialog) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (d *OASTDialog) CloseOnClickOutside() bool { return true }

// Note returns the transient note line (tests).
func (d *OASTDialog) Note() string { return d.note }

// Current returns the input's current value (tests).
func (d *OASTDialog) Current() string { return d.input.Value() }

// save validates + stores the typed URL and mirrors it into the
// session scope.yaml. It reports through the note line; a bad URL
// never closes the dialog.
func (d *OASTDialog) save() {
	u := strings.TrimSpace(d.input.Value())
	if u == "" {
		d.note = "empty — the OAST arm stays off (set a URL to arm it)"
		return
	}
	if err := SaveOAST(d.dir, u); err != nil {
		d.note = "not saved: " + err.Error()
		return
	}
	if err := SetScopeOASTURL(filepath.Join(d.dir, "config", "scope.yaml"), u); err != nil {
		d.note = "saved to config/oast.txt, but scope.yaml was not updated (" + err.Error() + ") — the diff arms read oast_url from scope.yaml"
		return
	}
	d.note = "OAST arm on (" + OASTHost(u) + ") — blind detection will use it"
}

// bodyLines renders the dialog body: current arm, input, note.
func (d *OASTDialog) bodyLines() []string {
	lines := []string{}
	if cur, err := LoadOAST(d.dir); err == nil && cur != "" {
		lines = append(lines, "configured: "+OASTHost(cur))
	} else {
		lines = append(lines, "configured: off — blind detection arms stay off")
	}
	lines = append(lines, "", "OAST / interactsh URL:", "  "+d.input.View())
	if d.note != "" {
		lines = append(lines, "", d.note)
	}
	lines = append(lines, "", "enter save · esc close (an empty save leaves the arm off)")
	return lines
}

// View renders the dialog box.
func (d *OASTDialog) View(width, height int) string {
	body := d.bodyLines()
	// Lane B: configured-state intro as markdown.
	body, _ = markdownIntroSplice(body, 1,
		PlainLinesMarkdown(body[:1]), width)
	layout := DialogLayout{Title: d.Title(), Body: body, Footer: d.footer}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// Update handles keys: enter saves, tab moves to the footer,
// footer keys activate Save/Close.
func (d *OASTDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "enter":
			d.save()
			return d, nil
		case "tab", "shift+tab", "left", "right", " ", "space":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			switch activated {
			case "save":
				d.save()
				return d, nil
			case "close":
				return nil, nil
			}
			return d, cmd
		}
		var cmd tea.Cmd
		d.input, cmd = d.input.Update(msg)
		return d, cmd
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "save" {
		d.save()
		return d, nil
	}
	return d, cmd
}

// HandleClick activates a footer button on click.
func (d *OASTDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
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
			case "save":
				d.save()
				return d, nil, true
			case "close":
				return nil, nil, true
			}
			return d, nil, true
		}
	}
	return d, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (d *OASTDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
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
func (d *OASTDialog) OnClose() tea.Cmd { return nil }

// openOASTDialog pushes the :oast dialog on the live screen.
func (m *LiveModel) openOASTDialog() {
	m.pushDialog(NewOASTDialog(m.dir))
}
