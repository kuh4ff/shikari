// Scope edit dialog (F8, 3 Dec 2026): :scope was a read-only info
// dialog — the target and in-scope hosts could only be set at
// session creation. This dialog shows the same detail and adds an
// edit mode: add a host (type + enter), remove the selected host
// (x), set the target to the selected host (t). Every write goes
// to the SESSION's config/scope.yaml only, with a note saying the
// base scope is untouched; r refreshes the view.
package tui

import (
	"path/filepath"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"shikari/core"
)

// ScopeEditDialog is the :scope dialog with edit mode.
type ScopeEditDialog struct {
	dir    string
	path   string
	target string
	hosts  []string
	sel    int
	note   string
	// edit zone (tab toggles rows/input, like the Keys screen).
	zone   int // 0 = rows, 1 = add-host input
	input  textinput.Model
	footer DialogFooter
	geom   DialogLayoutGeometry
	rowYs  []int
}

// NewScopeEditDialog builds the dialog over a session dir.
func NewScopeEditDialog(dir string) *ScopeEditDialog {
	d := &ScopeEditDialog{
		dir:  dir,
		path: filepath.Join(dir, "config", "scope.yaml"),
		footer: DialogFooter{
			Primary:   NewButtonRow(NewButton("Add host (enter)", "add-host")),
			Secondary: NewButtonRow(NewButton("Close", "close")),
			HintCommands: map[string]CommandID{
				"close": CmdDialogClose,
			},
		},
	}
	d.footer.ResolveHints()
	in := textinput.New()
	in.Placeholder = "host to add (e.g. sub.example.com)"
	in.CharLimit = 120
	in.SetWidth(56)
	d.input = in
	d.refresh()
	return d
}

// refresh reloads target + in-scope hosts from the session scope.
func (d *ScopeEditDialog) refresh() {
	sc, err := core.LoadScope(d.path)
	if err != nil {
		d.note = "cannot read scope.yaml: " + err.Error()
		d.target, d.hosts = "", nil
		return
	}
	d.target = sc.Target
	d.hosts = append([]string(nil), sc.InScope...)
	if d.sel >= len(d.hosts) {
		d.sel = len(d.hosts) - 1
	}
	if d.sel < 0 {
		d.sel = 0
	}
}

// Target returns the loaded target (tests).
func (d *ScopeEditDialog) Target() string { return d.target }

// Hosts returns the loaded in-scope hosts (tests).
func (d *ScopeEditDialog) Hosts() []string {
	out := append([]string(nil), d.hosts...)
	return out
}

// Note returns the transient note line (tests).
func (d *ScopeEditDialog) Note() string { return d.note }

// Selection returns the selected index (tests).
func (d *ScopeEditDialog) Selection() int { return d.sel }

// Title is the dialog title.
func (d *ScopeEditDialog) Title() string { return "Scope — view + edit" }

// Size is the large (88-column) dialog.
func (d *ScopeEditDialog) Size() DialogSize { return DialogLarge }

// Dismissible reports true: esc closes the dialog.
func (d *ScopeEditDialog) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (d *ScopeEditDialog) CloseOnClickOutside() bool { return true }

// addHost appends the typed host to the session scope's in-scope
// list. It uses the bare append on purpose: AddTargetToScope would
// also retarget the session at the new host, and "add a host" must
// never move the target (t does that, explicitly).
func (d *ScopeEditDialog) addHost() {
	host := strings.TrimSpace(d.input.Value())
	if host == "" {
		d.note = "type a host first — nothing was added"
		return
	}
	added, err := AppendScopeHost(d.path, host)
	if err != nil {
		d.note = "could not add " + host + ": " + err.Error()
		return
	}
	if added {
		d.note = host + " added to in-scope (session scope only — base scope untouched)"
	} else {
		d.note = host + " is already in scope"
	}
	d.input.SetValue("")
	d.refresh()
}

// removeSelected removes the selected host from in-scope.
func (d *ScopeEditDialog) removeSelected() {
	if d.sel < 0 || d.sel >= len(d.hosts) {
		return
	}
	host := d.hosts[d.sel]
	if host == d.target {
		d.note = host + " is the session target — change the target first (t on another host)"
		return
	}
	removed, err := RemoveScopeHost(d.path, host)
	if err != nil {
		d.note = "could not remove " + host + ": " + err.Error()
		return
	}
	if !removed {
		d.note = host + " is not in the in-scope list — nothing removed"
		return
	}
	d.note = host + " removed from in-scope (session scope only — base scope untouched)"
	d.refresh()
}

// setTargetToSelected makes the selected host the session target.
func (d *ScopeEditDialog) setTargetToSelected() {
	if d.sel < 0 || d.sel >= len(d.hosts) {
		return
	}
	host := d.hosts[d.sel]
	if err := SetScopeTarget(d.path, host); err != nil {
		d.note = "could not set target: " + err.Error()
		return
	}
	d.note = "target is now " + host + " (session scope only — base scope untouched)"
	d.refresh()
}

// bodyLines builds the dialog body: target, hosts, input, note.
func (d *ScopeEditDialog) bodyLines() []string {
	lines := []string{
		"target: " + d.target,
		"writes " + d.path + " only — the base scope is untouched.",
		"",
	}
	if len(d.hosts) == 0 {
		lines = append(lines, "no in-scope hosts loaded.")
	} else {
		lines = append(lines, "in-scope hosts:")
		for i, h := range d.hosts {
			marker := "  "
			if i == d.sel {
				marker = "▸ "
			}
			line := marker + h
			if h == d.target {
				line += "  (target)"
			}
			if i == d.sel {
				line = DefaultTheme.ActionFocused.Render(line)
			}
			lines = append(lines, line)
		}
	}
	lines = append(lines, "", "add host: "+d.input.View())
	if d.note != "" {
		lines = append(lines, "", d.note)
	}
	lines = append(lines, "", "↑↓ move · tab add-host field · enter add host · x remove selected · t target = selected · r refresh · esc close")
	return lines
}

// View renders the dialog box.
func (d *ScopeEditDialog) View(width, height int) string {
	body := d.bodyLines()
	// Lane B: target/writes intro as markdown; host row
	// offsets recompute from the rendered intro.
	var introLen int
	body, introLen = markdownIntroSplice(body, 2,
		PlainLinesMarkdown(body[:2]), width)
	d.rowYs = make([]int, len(d.hosts))
	for i := range d.hosts {
		d.rowYs[i] = 3 + introLen + 2 + i
	}
	layout := DialogLayout{Title: d.Title(), Body: body, Footer: d.footer}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// Update handles keys: rows zone + add-host zone (tab toggles).
func (d *ScopeEditDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		key := m.String()
		if d.zone == 1 {
			switch key {
			case "tab", "shift+tab":
				d.zone = 0
				d.input.Blur()
				return d, nil
			case "enter":
				d.addHost()
				return d, nil
			}
			var cmd tea.Cmd
			d.input, cmd = d.input.Update(msg)
			return d, cmd
		}
		switch key {
		case "up", "k":
			if d.sel > 0 {
				d.sel--
			}
			return d, nil
		case "down", "j":
			if d.sel < len(d.hosts)-1 {
				d.sel++
			}
			return d, nil
		case "tab", "shift+tab":
			d.zone = 1
			_ = d.input.Focus()
			return d, nil
		case "e":
			d.zone = 1
			_ = d.input.Focus()
			return d, nil
		case "x":
			d.removeSelected()
			return d, nil
		case "t":
			d.setTargetToSelected()
			return d, nil
		case "r":
			d.refresh()
			d.note = "refreshed"
			return d, nil
		case "enter":
			d.zone = 1
			_ = d.input.Focus()
			return d, nil
		case "left", "right", " ", "space":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			if activated == "close" {
				return nil, nil
			}
			if activated == "add-host" {
				d.zone = 1
				_ = d.input.Focus()
				return d, nil
			}
			return d, cmd
		}
		return d, nil
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "add-host" {
		d.zone = 1
		_ = d.input.Focus()
		return d, nil
	}
	return d, cmd
}

// HandleClick selects a host row (click) or activates a footer button.
func (d *ScopeEditDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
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
				case "add-host":
					d.zone = 1
					_ = d.input.Focus()
					return d, nil, true
				case "close":
					return nil, nil, true
				}
				return d, nil, true
			}
		}
		return d, nil, true
	}
	for i, ry := range d.rowYs {
		if y == ry && i < len(d.hosts) {
			d.sel = i
			d.zone = 0
			return d, nil, true
		}
	}
	return d, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (d *ScopeEditDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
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
func (d *ScopeEditDialog) OnClose() tea.Cmd { return nil }

// openScopeEditDialog pushes the :scope edit dialog on the live screen.
func (m *LiveModel) openScopeEditDialog() {
	m.pushDialog(NewScopeEditDialog(m.dir))
}
