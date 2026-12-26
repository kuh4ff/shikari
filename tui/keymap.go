// P5 keymap registry (cred-lane DESIGN.md §7.3): named commands
// with default bindings, a leader key, "none" to disable, and
// schema validation on load. The command palette (P3, Batch 10)
// and dialog footers (P2) read key hints from here, so a hint is
// never hardcoded in two places.
//
// Key strings are the canonical forms bubbletea's Key.String()
// produces ("ctrl+p", "esc", "shift+tab", "G", "?"), so a
// registry binding compares equal to msg.String() with no
// translation at the call site.
package tui

import (
	"fmt"
	"sort"
	"strings"
)

// CommandID names one TUI action. The palette, the `:` command
// mode and the dialog footers all address actions by these ids.
type CommandID string

// Named commands (DESIGN.md §7.3 P5). Defaults mirror the live
// view's dispatch table in live.go — the registry documents the
// bindings; live.go still dispatches on the literal keys.
const (
	CmdAppQuit          CommandID = "app.quit"             // q — detach, scan keeps running
	CmdAppStop          CommandID = "app.stop"             // ctrl+c — stop the hunt
	CmdHelpShow         CommandID = "help.show"            // ? — open the help dialog
	CmdPaletteShow      CommandID = "command.palette.show" // ctrl+p — command palette
	CmdCommandMode      CommandID = "command.mode"         // : — command mode
	CmdDialogClose      CommandID = "dialog.close"         // esc, ctrl+c — close the top dialog
	CmdDialogConfirm    CommandID = "dialog.confirm"       // enter — activate the focused button
	CmdPanelNext        CommandID = "panel.next"           // tab — next panel
	CmdPanelPrev        CommandID = "panel.prev"           // shift+tab — previous panel
	CmdJumpMode         CommandID = "jump.mode"            // j — jump mode
	CmdMouseToggle      CommandID = "mouse.toggle"         // m — toggle the mouse
	CmdVerboseToggle    CommandID = "verbose.toggle"       // v — toggle verbose event stream
	CmdVerboseFilter    CommandID = "verbose.filter"       // f — cycle stream filter chips all/hunter/tool/errors/429
	CmdMarkdownToggle   CommandID = "markdown.toggle"      // M — log centre raw/markdown toggle (lane B)
	CmdRefresh          CommandID = "refresh"              // r — refresh summary + events
	CmdReportGenerate   CommandID = "report.generate"      // R — generate/retry validate+report bundle (P0 lane A)
	CmdLivePause        CommandID = "live.pause"           // space — pause/resume the live display (the scan keeps running)
	CmdSidebarToggle    CommandID = "sidebar.toggle"       // s — sidebar drawer (narrow terminals)
	CmdLogTop           CommandID = "log.top"              // g — log top
	CmdLogLive          CommandID = "log.live"             // G — back to live (follow)
	CmdKeysShow         CommandID = "keys.show"            // k — open the Keys screen (Batch 5, §7.6)
	CmdSelectionUp      CommandID = "selection.up"         // up — move selection
	CmdSelectionDown    CommandID = "selection.down"       // down — move selection
	CmdSelectionOpen    CommandID = "selection.open"       // enter — open the selected row
	CmdSelectionBack    CommandID = "selection.back"       // esc — back one level
	CmdDialogFocusNext  CommandID = "dialog.focus.next"    // tab — next button in a dialog
	CmdDialogFocusPrev  CommandID = "dialog.focus.prev"    // shift+tab — previous button in a dialog
	CmdDialogFocusLeft  CommandID = "dialog.focus.left"    // left — previous button in a dialog
	CmdDialogFocusRight CommandID = "dialog.focus.right"   // right — next button in a dialog
)

// DefaultLeader is the leader key (DESIGN.md §7.3 P5, opencode's
// `ctrl+x`). Batch 10 binds leader sequences behind it (see
// LeaderSequences): leader + k opens Keys, leader + p opens the
// palette, leader + h opens help.
const DefaultLeader = "ctrl+x"

// LeaderSequences maps the key pressed after the leader to the
// command it runs (Batch 10, P3/P5 follow-up). Only these three
// sequences exist; any other second key cancels the leader
// with a status line, never an action.
var LeaderSequences = map[string]CommandID{
	"k": CmdKeysShow,
	"p": CmdPaletteShow,
	"h": CmdHelpShow,
}

// ResolveLeaderSequence returns the command for a leader
// sequence's second key, if it is a bound sequence.
func (k *Keymap) ResolveLeaderSequence(second string) (CommandID, bool) {
	norm, err := NormalizeKey(second)
	if err != nil {
		return "", false
	}
	id, ok := LeaderSequences[norm]
	if !ok {
		return "", false
	}
	if k.Disabled(id) {
		return "", false
	}
	return id, true
}

// Binding is one named command's keys. Keys holds canonical key
// strings; Keys == ["none"] disables the command.
type Binding struct {
	Command     CommandID
	Keys        []string
	Description string
}

// Disabled reports whether the binding is ["none"].
func (b Binding) Disabled() bool {
	return len(b.Keys) == 1 && b.Keys[0] == "none"
}

// Keymap is the registry: a leader key plus one binding per
// named command, in registration order.
type Keymap struct {
	Leader   string
	bindings map[CommandID]Binding
	order    []CommandID
}

// defaultBindings is the registry's built-in table (registration
// order = display order in help/palette listings).
func defaultBindings() []Binding {
	return []Binding{
		{Command: CmdAppQuit, Keys: []string{"q"}, Description: "detach — the scan keeps running"},
		{Command: CmdAppStop, Keys: []string{"ctrl+c"}, Description: "stop the hunt"},
		{Command: CmdHelpShow, Keys: []string{"?"}, Description: "show the help dialog"},
		{Command: CmdPaletteShow, Keys: []string{"ctrl+p", "ctrl+k"}, Description: "command palette"},
		{Command: CmdCommandMode, Keys: []string{":"}, Description: "command mode"},
		{Command: CmdDialogClose, Keys: []string{"esc", "ctrl+c"}, Description: "close the top dialog"},
		{Command: CmdDialogConfirm, Keys: []string{"enter"}, Description: "activate the focused button"},
		{Command: CmdPanelNext, Keys: []string{"tab"}, Description: "next panel"},
		{Command: CmdPanelPrev, Keys: []string{"shift+tab"}, Description: "previous panel"},
		{Command: CmdJumpMode, Keys: []string{"j"}, Description: "jump mode"},
		{Command: CmdMouseToggle, Keys: []string{"m"}, Description: "toggle the mouse"},
		{Command: CmdVerboseToggle, Keys: []string{"v"}, Description: "toggle verbose (full event stream)"},
		{Command: CmdVerboseFilter, Keys: []string{"f"}, Description: "cycle verbose filter chips (all/hunter/tool/errors/429)"},
		{Command: CmdMarkdownToggle, Keys: []string{"M"}, Description: "toggle log centre raw/markdown view"},
		{Command: CmdRefresh, Keys: []string{"r"}, Description: "refresh the summary + events now"},
		{Command: CmdReportGenerate, Keys: []string{"R"}, Description: "generate/retry the validate+report bundle (finished hunt)"},
		{Command: CmdLivePause, Keys: []string{"space"}, Description: "pause/resume the live display (the scan keeps running)"},
		{Command: CmdSidebarToggle, Keys: []string{"s"}, Description: "toggle the sidebar drawer"},
		{Command: CmdLogTop, Keys: []string{"g"}, Description: "log top"},
		{Command: CmdLogLive, Keys: []string{"G"}, Description: "back to live (follow)"},
		{Command: CmdKeysShow, Keys: []string{"k"}, Description: "open the Keys screen"},
		{Command: CmdSelectionUp, Keys: []string{"up"}, Description: "move the selection up"},
		{Command: CmdSelectionDown, Keys: []string{"down"}, Description: "move the selection down"},
		{Command: CmdSelectionOpen, Keys: []string{"enter"}, Description: "open the selected row"},
		{Command: CmdSelectionBack, Keys: []string{"esc"}, Description: "back one level"},
		{Command: CmdDialogFocusNext, Keys: []string{"tab"}, Description: "next button in a dialog"},
		{Command: CmdDialogFocusPrev, Keys: []string{"shift+tab"}, Description: "previous button in a dialog"},
		{Command: CmdDialogFocusLeft, Keys: []string{"left"}, Description: "previous button in a dialog"},
		{Command: CmdDialogFocusRight, Keys: []string{"right"}, Description: "next button in a dialog"},
	}
}

// DefaultKeymap returns the registry with the built-in bindings
// and the default leader key.
func DefaultKeymap() *Keymap {
	k := &Keymap{Leader: DefaultLeader, bindings: map[CommandID]Binding{}}
	for _, b := range defaultBindings() {
		k.bindings[b.Command] = b
		k.order = append(k.order, b.Command)
	}
	return k
}

// Lookup returns the binding for a command.
func (k *Keymap) Lookup(id CommandID) (Binding, bool) {
	b, ok := k.bindings[id]
	return b, ok
}

// CommandIDs returns every registered command in registration order.
func (k *Keymap) CommandIDs() []CommandID {
	out := make([]CommandID, len(k.order))
	copy(out, k.order)
	return out
}

// AllBindings returns every binding in registration order.
func (k *Keymap) AllBindings() []Binding {
	out := make([]Binding, 0, len(k.order))
	for _, id := range k.order {
		out = append(out, k.bindings[id])
	}
	return out
}

// Disabled reports whether the command is bound to "none" (or
// is not registered at all — an unknown command has no key).
func (k *Keymap) Disabled(id CommandID) bool {
	b, ok := k.bindings[id]
	return !ok || b.Disabled()
}

// KeysFor returns the command's canonical keys (nil when the
// command is disabled or unknown).
func (k *Keymap) KeysFor(id CommandID) []string {
	b, ok := k.bindings[id]
	if !ok || b.Disabled() {
		return nil
	}
	out := make([]string, len(b.Keys))
	copy(out, b.Keys)
	return out
}

// Hint returns the command's primary key for footers and the
// palette ("" when disabled or unknown — callers show no hint
// rather than a wrong one).
func (k *Keymap) Hint(id CommandID) string {
	if keys := k.KeysFor(id); len(keys) > 0 {
		return keys[0]
	}
	return ""
}

// Matches reports whether key (a msg.String() value) triggers
// the command. An unparseable key never matches.
func (k *Keymap) Matches(id CommandID, key string) bool {
	norm, err := NormalizeKey(key)
	if err != nil {
		return false
	}
	for _, kb := range k.KeysFor(id) {
		if kb == norm {
			return true
		}
	}
	return false
}

// IsLeader reports whether key is the leader key.
func (k *Keymap) IsLeader(key string) bool {
	norm, err := NormalizeKey(key)
	if err != nil {
		return false
	}
	leader, err := NormalizeKey(k.Leader)
	if err != nil {
		return false
	}
	return norm == leader
}

// Set replaces a command's binding (validated first — a bad
// binding leaves the old one in place). keys may be ["none"]
// to disable the command.
func (k *Keymap) Set(id CommandID, keys ...string) error {
	if _, ok := k.bindings[id]; !ok {
		return fmt.Errorf("keymap: unknown command %q", id)
	}
	norm, err := normalizeBinding(keys)
	if err != nil {
		return fmt.Errorf("keymap: %s: %w", id, err)
	}
	b := k.bindings[id]
	b.Keys = norm
	k.bindings[id] = b
	return nil
}

// SetLeader replaces the leader key (validated first).
func (k *Keymap) SetLeader(leader string) error {
	norm, err := NormalizeKey(leader)
	if err != nil {
		return fmt.Errorf("keymap: leader: %w", err)
	}
	k.Leader = norm
	return nil
}

// Validate checks the leader and every binding: each key must
// parse, and "none" may only appear alone.
func (k *Keymap) Validate() error {
	if _, err := NormalizeKey(k.Leader); err != nil {
		return fmt.Errorf("keymap: leader %q: %w", k.Leader, err)
	}
	for _, id := range k.order {
		b := k.bindings[id]
		if _, err := normalizeBinding(b.Keys); err != nil {
			return fmt.Errorf("keymap: %s: %w", id, err)
		}
	}
	return nil
}

// normalizeBinding validates a binding's keys and returns their
// canonical forms. ["none"] disables; "none" mixed with other
// keys is an error.
func normalizeBinding(keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("empty binding (use \"none\" to disable)")
	}
	if len(keys) == 1 && strings.TrimSpace(keys[0]) == "none" {
		return []string{"none"}, nil
	}
	out := make([]string, 0, len(keys))
	for _, kb := range keys {
		if strings.TrimSpace(kb) == "none" {
			return nil, fmt.Errorf("\"none\" cannot be combined with other keys")
		}
		norm, err := NormalizeKey(kb)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

var keyModifiers = map[string]bool{
	"ctrl": true, "alt": true, "shift": true,
	"meta": true, "hyper": true, "super": true,
}

// keyModifierOrder is the canonical modifier order bubbletea
// prints (Key.Keystroke doc): ctrl, alt, shift, meta, hyper, super.
var keyModifierOrder = []string{"ctrl", "alt", "shift", "meta", "hyper", "super"}

// knownSpecialKeys are the multi-rune key names bubbletea's
// Key.String() produces.
var knownSpecialKeys = map[string]bool{
	"enter": true, "esc": true, "tab": true, "space": true,
	"up": true, "down": true, "left": true, "right": true,
	"pgup": true, "pgdn": true, "pgdown": true, "home": true, "end": true,
	"backspace": true, "delete": true, "insert": true,
	"f1": true, "f2": true, "f3": true, "f4": true, "f5": true,
	"f6": true, "f7": true, "f8": true, "f9": true, "f10": true,
	"f11": true, "f12": true,
}

// keyAliases maps common spellings onto bubbletea's names.
var keyAliases = map[string]string{
	"escape":   "esc",
	"return":   "enter",
	"spacebar": "space",
	"pageup":   "pgup",
	"pagedown": "pgdown",
	"pgdn":     "pgdown",
	"del":      "delete",
}

// NormalizeKey validates one key string and returns its
// canonical form — the form bubbletea's Key.String() produces,
// so registry bindings compare equal to msg.String().
//
// Rules: modifiers (ctrl/alt/shift/meta/hyper/super) precede
// the key, in canonical order, each at most once; the key is
// either a known special name or a single printable rune.
// "shift+<letter>" collapses to the capital letter, matching
// bubbletea ("shift+g" is "G"); a final letter is lowercased
// when other modifiers are present ("ctrl+C" is "ctrl+c").
func NormalizeKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty key")
	}
	if s == "none" {
		return "", fmt.Errorf("\"none\" is a binding value, not a key")
	}
	parts := strings.Split(s, "+")
	mods := map[string]bool{}
	var key string
	for i, p := range parts {
		last := i == len(parts)-1
		if last {
			key = p
			continue
		}
		m := strings.ToLower(p)
		if !keyModifiers[m] {
			return "", fmt.Errorf("unknown modifier %q in %q", p, s)
		}
		if mods[m] {
			return "", fmt.Errorf("duplicate modifier %q in %q", p, s)
		}
		mods[m] = true
	}
	if key == "" {
		return "", fmt.Errorf("missing key in %q", s)
	}
	// Single-rune key: preserve case when unmodified ("G"),
	// lowercase it when modifiers are present ("ctrl+C"→"ctrl+c"),
	// and collapse a lone shift into the capital ("shift+g"→"G").
	if rs := []rune(key); len(rs) == 1 {
		r := rs[0]
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("control character in %q", s)
		}
		if len(mods) == 0 {
			return key, nil
		}
		if len(mods) == 1 && mods["shift"] && r >= 'a' && r <= 'z' {
			return strings.ToUpper(key), nil
		}
		if r >= 'A' && r <= 'Z' {
			key = strings.ToLower(key)
		}
	} else {
		lower := strings.ToLower(key)
		if alias, ok := keyAliases[lower]; ok {
			lower = alias
		}
		if !knownSpecialKeys[lower] {
			return "", fmt.Errorf("unknown key %q in %q", key, s)
		}
		key = lower
	}
	// Re-emit modifiers in canonical order.
	var ordered []string
	for _, m := range keyModifierOrder {
		if mods[m] {
			ordered = append(ordered, m)
		}
	}
	if len(ordered) == 0 {
		return key, nil
	}
	return strings.Join(append(ordered, key), "+"), nil
}

// ParseKeymapConfig parses a keymap config file: one binding
// per line, `#` comments, blank lines skipped:
//
//	# shikari keymap
//	leader: ctrl+x
//	app.quit: q
//	help.show: none
//
// A line may list several keys separated by commas. Unknown
// command ids and invalid keys are errors (schema validation
// on load). Commands not mentioned keep their defaults.
func ParseKeymapConfig(data []byte) (*Keymap, error) {
	k := DefaultKeymap()
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("keymap: line %d: expected \"name: keys\", got %q", i+1, raw)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("keymap: line %d: empty binding for %q", i+1, name)
		}
		if name == "leader" {
			if err := k.SetLeader(value); err != nil {
				return nil, fmt.Errorf("keymap: line %d: %w", i+1, err)
			}
			continue
		}
		id := CommandID(name)
		if _, ok := k.bindings[id]; !ok {
			return nil, fmt.Errorf("keymap: line %d: unknown command %q", i+1, name)
		}
		var keys []string
		for _, kb := range strings.Split(value, ",") {
			keys = append(keys, strings.TrimSpace(kb))
		}
		if err := k.Set(id, keys...); err != nil {
			return nil, fmt.Errorf("keymap: line %d: %w", i+1, err)
		}
	}
	return k, nil
}

// MarshalConfig serialises the registry in the ParseKeymapConfig
// format (leader first, then commands in registration order).
func (k *Keymap) MarshalConfig() string {
	var b strings.Builder
	b.WriteString("# shikari keymap — one binding per line; \"none\" disables a command\n")
	fmt.Fprintf(&b, "leader: %s\n", k.Leader)
	ids := k.CommandIDs()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		b.WriteString(string(id) + ": " + strings.Join(k.bindings[id].Keys, ", ") + "\n")
	}
	return b.String()
}
