// P3 command palette upgrade (cred-lane Phase 2, Batch 10;
// DESIGN.md §7.3 P3, §7.4 step 5). The ctrl+p palette already
// existed (actions.go + live.go paletteCenter); this file
// upgrades it instead of rewriting it:
//
//   - every entry carries command metadata (id, title,
//     keybinding from the P5 keymap, when-enabled, category);
//   - fuzzy matching with threshold 0.7 (PaletteFuzzyThreshold);
//   - suggested commands first, then best fuzzy score;
//   - settings as palette options (category "settings");
//   - the palette is a real Dialog on the Batch-4 stack, and
//     every row is a REAL Button component (focus / hover /
//     disabled / loading states from button.go), not a text row.
//
// The gate (P9, redesign.go): the dialog palette renders only
// when the redesigned TUI is enabled; with the gate off, the
// old inline paletteCenter path runs exactly as before.
package tui

import (
	"sort"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

// PaletteFuzzyThreshold is the DialogSelect filter threshold
// from DESIGN.md §7.3 P3 (opencode's command palette): a
// candidate scores below this is not shown.
const PaletteFuzzyThreshold = 0.7

// PaletteEntry is one palette row's metadata. Name is the
// command name (`:` mode runs it); RunName is the registry
// command actually executed (settings entries run a command
// under a different display name). Hint is the keybinding from
// the keymap registry. Enabled/DisabledReason are the
// when-enabled precondition, evaluated by the host model.
type PaletteEntry struct {
	Name           string
	RunName        string
	Title          string
	Desc           string
	Hint           string
	CommandID      CommandID
	Suggested      bool
	Category       string // "command" or "settings"
	Enabled        bool
	DisabledReason string
}

// paletteKeymapID maps a registry command name to the keymap
// command whose key is shown as the row's hint. Commands with
// no keymap entry have no hint (never a hardcoded one).
var paletteKeymapID = map[string]CommandID{
	"help":    CmdHelpShow,
	"keys":    CmdKeysShow,
	"mouse":   CmdMouseToggle,
	"verbose": CmdVerboseToggle,
	"refresh": CmdRefresh,
}

// paletteSuggested are the commands shown first when the
// filter is empty (opencode's suggested-first ordering).
var paletteSuggested = map[string]bool{
	"help":     true,
	"keys":     true,
	"validate": true,
	"refresh":  true,
}

// PaletteEntries builds the static registry entries: every
// palette command plus the settings options. All entries are
// enabled here; the host annotates preconditions with
// annotatePaletteEnabled (LiveModel.paletteEntries).
func PaletteEntries(km *Keymap) []PaletteEntry {
	var out []PaletteEntry
	for _, c := range paletteCommands() {
		e := PaletteEntry{
			Name: c.name, RunName: c.name,
			Title: c.name, Desc: c.desc,
			Category: "command", Enabled: true,
			Suggested: paletteSuggested[c.name],
		}
		if id, ok := paletteKeymapID[c.name]; ok {
			e.CommandID = id
			if km != nil {
				e.Hint = km.Hint(id)
			}
		}
		out = append(out, e)
	}
	settings := []struct{ name, run, title, desc string }{
		{"settings-keys", "keys", "settings: open Keys screen", "open the Keys screen — add or test a credential"},
		{"settings-mouse", "mouse", "settings: toggle mouse", "toggle the mouse (off restores native copy-paste)"},
		{"settings-verbose", "verbose", "settings: toggle verbose", "toggle full event-stream mode"},
		{"settings-help", "help", "settings: show help", "show the help dialog"},
	}
	for _, s := range settings {
		e := PaletteEntry{
			Name: s.name, RunName: s.run, Title: s.title, Desc: s.desc,
			Category: "settings", Enabled: true,
		}
		if id, ok := paletteKeymapID[s.run]; ok {
			e.CommandID = id
			if km != nil {
				e.Hint = km.Hint(id)
			}
		}
		out = append(out, e)
	}
	return out
}

// annotatePaletteEnabled applies the same preconditions the
// footer buttons use (actions.go footerButtons): a palette row
// for an action whose precondition is unmet is disabled with
// the reason, never a dead click.
func (m *LiveModel) paletteEntries() []PaletteEntry {
	entries := PaletteEntries(m.keymap)
	_, hasSel := m.selectedFinding()
	for i := range entries {
		switch entries[i].RunName {
		case "validate":
			if !m.finished {
				entries[i].Enabled = false
				entries[i].DisabledReason = "hunt running"
			} else if m.validating {
				entries[i].Enabled = false
				entries[i].DisabledReason = "validating…"
			} else if len(m.sum.CandidatesArr) == 0 {
				entries[i].Enabled = false
				entries[i].DisabledReason = "no candidates"
			}
		case "reject":
			if !m.finished {
				entries[i].Enabled = false
				entries[i].DisabledReason = "hunt running"
			} else if !hasSel {
				entries[i].Enabled = false
				entries[i].DisabledReason = "select a finding"
			} else if fi, ok := m.selectedFinding(); ok && fi.status != "candidate" {
				entries[i].Enabled = false
				entries[i].DisabledReason = "not a candidate"
			}
		case "copy":
			if !hasSel {
				entries[i].Enabled = false
				entries[i].DisabledReason = "select a finding"
			}
		}
	}
	return entries
}

// annotateShellPalette applies the shell's own preconditions
// to the static registry, mirroring what runShellCommandName
// actually does with each command (NEXT181): commands that can
// only run on the live hunt screen are disabled with that
// reason named — the search/settings/palette screens must not
// render them [OK] from the static all-enabled list — commands
// that open a real shell detail frame stay enabled with the
// live-screen scope named in the description, and refresh /
// resume bind to the real data-root / stored-session state.
// Settings entries run keys/mouse/verbose/help, all genuinely
// shell-runnable, so they stay enabled.
func annotateShellPalette(entries []PaletteEntry, base string, sessions int) []PaletteEntry {
	frameOpen := map[string]string{
		"scope":     " (shell: opens the scope detail frame; the action itself runs on the live hunt screen)",
		"oast":      " (shell: opens the OAST detail frame; the action itself runs on the live hunt screen)",
		"export":    " (shell: opens the export detail frame; writing export.json runs on the live hunt screen)",
		"hunter":    " (shell: opens the hunter detail frame; the inspector itself runs on the live hunt screen)",
		"tools":     " (shell: opens the tools detail frame; per-tool run/install runs on the live hunt screen)",
		"install":   " (shell: opens the setup gates; install consent is asked at hunt start on the live hunt screen, nothing downloads here)",
		"doctor":    " (shell: opens the doctor guidance frame; the full doctor runs outside the shell, not on the live hunt screen either)",
		"reportgen": " (shell: opens the session book; report generation runs on the live hunt screen after a finished hunt)",
	}
	for i := range entries {
		switch entries[i].RunName {
		case "validate", "reject", "copy", "stop", "pause",
			"tool", "finding", "payloads", "waf", "stuck",
			"proxy", "endpoints", "manual":
			entries[i].Enabled = false
			entries[i].DisabledReason = "runs on the live hunt screen - start or resume a hunt first"
		case "resume":
			if sessions == 0 {
				entries[i].Enabled = false
				entries[i].DisabledReason = "0 hunt sessions stored - start a new hunt (:new)"
			}
		case "refresh":
			if base == "" {
				entries[i].Enabled = false
				entries[i].DisabledReason = "no data root loaded in this shell"
			}
		default:
			if suffix, ok := frameOpen[entries[i].RunName]; ok && entries[i].Category == "command" {
				entries[i].Desc += suffix
			}
		}
	}
	return entries
}

// FuzzyScore scores how well query matches target as a fuzzy
// (subsequence) match, in [0, 1]. 1.0 when the query is a
// substring; otherwise the matched runes must appear in order,
// and the score penalises the gaps between them:
// score = matched / (matched + 0.5*gaps), where gaps is the
// span of the match minus the matched runes. A query whose
// runes do not appear in order scores 0. The 0.7 threshold is
// applied by FilterPalette, not here.
func FuzzyScore(query, target string) float64 {
	q := []rune(strings.ToLower(strings.TrimSpace(query)))
	if len(q) == 0 {
		return 1
	}
	t := []rune(strings.ToLower(target))
	if strings.Contains(string(t), string(q)) {
		return 1
	}
	qi := 0
	first, last := -1, -1
	for i, r := range t {
		if qi < len(q) && r == q[qi] {
			if first < 0 {
				first = i
			}
			last = i
			qi++
		}
	}
	if qi < len(q) {
		return 0
	}
	span := last - first + 1
	gaps := span - len(q)
	return float64(len(q)) / (float64(len(q)) + 0.5*float64(gaps))
}

// FilterPalette returns the entries matching query, in
// display order: suggested first, then best fuzzy score,
// then name. An empty query lists every entry
// (suggested-first). A non-empty query keeps only entries
// scoring >= PaletteFuzzyThreshold against name + title +
// description. Disabled entries stay in the list (with their
// reason) so the palette teaches why an action is unavailable.
func FilterPalette(entries []PaletteEntry, query string) []PaletteEntry {
	q := strings.TrimSpace(query)
	type scored struct {
		e     PaletteEntry
		score float64
	}
	var list []scored
	for _, e := range entries {
		if q == "" {
			list = append(list, scored{e, 1})
			continue
		}
		s := FuzzyScore(q, e.Name+" "+e.Title+" "+e.Desc)
		if s >= PaletteFuzzyThreshold {
			list = append(list, scored{e, s})
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].e.Suggested != list[j].e.Suggested {
			return list[i].e.Suggested
		}
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		return list[i].e.Name < list[j].e.Name
	})
	out := make([]PaletteEntry, len(list))
	for i, s := range list {
		out[i] = s.e
	}
	return out
}

// PaletteDialog is the ctrl+p palette as a Dialog on the
// Batch-4 stack (DESIGN.md §7.3 P3). Every row is a real
// Button: the selected row renders focused, the row under the
// mouse renders hovered, a disabled row renders disabled with
// its reason and never activates. Enter activates the focused
// row (the host reads Activated() after the dialog closes and
// runs that command — the same value-receiver discipline as
// the Batch-7 gate dialog: the dialog never mutates the host).
type PaletteDialog struct {
	entries   []PaletteEntry
	filtered  []PaletteEntry
	input     textinput.Model
	sel       int
	hovered   int
	activated string
	footer    DialogFooter
	geom      DialogLayoutGeometry
	firstRowY int // box-local y of the first palette row in the last View
}

// NewPaletteDialog builds the palette dialog from the host's
// annotated entries (see LiveModel.paletteEntries).
func NewPaletteDialog(entries []PaletteEntry, km *Keymap) *PaletteDialog {
	in := textinput.New()
	in.Placeholder = "type to filter commands"
	in.Prompt = "" // the dialog renders its own "> " prefix
	in.CharLimit = 80
	in.SetWidth(60)
	d := &PaletteDialog{
		entries: entries, hovered: -1,
		footer: DialogFooter{
			Secondary: NewButtonRow(NewButton("Close", "close")),
			Keymap:    km,
			HintCommands: map[string]CommandID{
				"close": CmdDialogClose,
			},
		},
	}
	d.input = in
	// The filter input takes keyboard focus on open, so
	// typing filters immediately (an unfocused textinput
	// swallows runes).
	_ = d.input.Focus()
	d.footer.ResolveHints()
	d.rebuild()
	return d
}

// NewPaletteDialogWithQuery is NewPaletteDialog pre-filtered
// (NEXT32: :settings opens straight on the settings entries).
func NewPaletteDialogWithQuery(entries []PaletteEntry, km *Keymap, query string) *PaletteDialog {
	d := NewPaletteDialog(entries, km)
	d.input.SetValue(query)
	d.rebuild()
	d.sel = 0
	return d
}

// rebuild re-filters the entries after the query changes.
func (d *PaletteDialog) rebuild() {
	d.filtered = FilterPalette(d.entries, d.input.Value())
	if d.sel >= len(d.filtered) {
		d.sel = len(d.filtered) - 1
	}
	if d.sel < 0 {
		d.sel = 0
	}
}

// Title is the palette title.
func (d *PaletteDialog) Title() string { return "command palette" }

// Size is the large (88-column) dialog.
func (d *PaletteDialog) Size() DialogSize { return DialogLarge }

// Dismissible reports true: esc closes the palette.
func (d *PaletteDialog) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (d *PaletteDialog) CloseOnClickOutside() bool { return true }

// Activated returns the RunName of the row the user picked,
// if one was picked (the dialog closed itself on enter/click).
func (d *PaletteDialog) Activated() (string, bool) {
	if d.activated == "" {
		return "", false
	}
	return d.activated, true
}

// Filtered returns the currently displayed rows (tests).
func (d *PaletteDialog) Filtered() []PaletteEntry { return d.filtered }

// Selection returns the focused row index (tests).
func (d *PaletteDialog) Selection() int { return d.sel }

// rowButton renders one palette row as a real Button.
func (d *PaletteDialog) rowButton(i int) Button {
	e := d.filtered[i]
	b := NewButton(e.Title+" — "+e.Desc, e.RunName)
	if e.Hint != "" {
		b.Hint = e.Hint
	}
	switch {
	case !e.Enabled:
		b.State = ButtonDisabled
		b.DisabledReason = e.DisabledReason
	case i == d.sel:
		b.State = ButtonFocused
	case i == d.hovered:
		b.State = ButtonHovered
	}
	return b
}

// Update handles keys: up/down move the selection, enter
// activates the focused row (disabled rows never activate),
// any other key goes to the filter input (and re-filters).
// esc never reaches here — the stack's modal layer closes
// the dialog first.
func (d *PaletteDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "up":
			if d.sel > 0 {
				d.sel--
			}
			return d, nil
		case "down":
			if d.sel < len(d.filtered)-1 {
				d.sel++
			}
			return d, nil
		case "enter":
			if len(d.filtered) == 0 {
				return d, nil
			}
			e := d.filtered[d.sel]
			if !e.Enabled {
				return d, nil
			}
			d.activated = e.RunName
			return nil, nil
		}
		var c tea.Cmd
		d.input, c = d.input.Update(msg)
		d.rebuild()
		d.sel = 0
		return d, c
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	return d, cmd
}

// View renders the dialog box: the filter input, then one
// Button per matching row. Rows are Buttons, not text — the
// focused row renders focused, the hovered row hovered, a
// disabled row disabled with its reason.
func (d *PaletteDialog) View(width, height int) string {
	var body []string
	body = append(body, "> "+d.input.View())
	body = append(body, "")
	// Box-local y of the first row: border(1) + title(1) +
	// divider(1) + the two body lines above = 5.
	d.firstRowY = 5
	for i := range d.filtered {
		body = append(body, d.rowButton(i).View())
	}
	if len(d.filtered) == 0 {
		body = append(body, "  no matching command")
	}
	layout := DialogLayout{
		Title:  d.Title(),
		Body:   body,
		Footer: d.footer,
	}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// HandleClick activates a row click (select + run) or the
// Close footer button. Any other click inside the dialog is
// a no-op (handled, so the stack does not treat it as an
// outside click).
func (d *PaletteDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		row, action, cmd := d.footer.Secondary.HandleClick(x - 2)
		d.footer.Secondary = row
		if action == "close" {
			return nil, nil, true
		}
		_ = cmd
		return d, nil, true
	}
	if y >= d.firstRowY && y < d.firstRowY+len(d.filtered) {
		i := y - d.firstRowY
		d.sel = i
		e := d.filtered[i]
		if !e.Enabled {
			return d, nil, true
		}
		d.activated = e.RunName
		return nil, nil, true
	}
	return d, nil, true
}

// HandleMotion updates the hovered row (or the footer hover).
func (d *PaletteDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Secondary.HandleMotion(x - 2)
		d.hovered = -1
		return d, nil
	}
	d.footer.Secondary.HandleMotion(-1)
	if y >= d.firstRowY && y < d.firstRowY+len(d.filtered) {
		d.hovered = y - d.firstRowY
	} else {
		d.hovered = -1
	}
	return d, nil
}

// OnClose runs when the palette leaves the stack; there is
// nothing to clean up.
func (d *PaletteDialog) OnClose() tea.Cmd { return nil }
