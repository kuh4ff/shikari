package tui

// Hit-region registry (TUI redesign D2): every clickable thing
// on screen registers its rect during View; a mouse click is
// resolved against the registry of the frame the user actually
// saw. Drawing a button and making it clickable are the same
// act now — a region that is rendered is a region that hits,
// and the mouse-sim tests click every registered region.

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// HitRect is a terminal-cell rectangle (0-based, W/H in cells).
type HitRect struct{ X, Y, W, H int }

func (r HitRect) Contains(x, y int) bool {
	return x >= r.X && x < r.X+r.W && y >= r.Y && y < r.Y+r.H
}

// HitRegion is one clickable area. Action is a stable id the
// owning model dispatches; Enabled=false regions still hit (so
// the model can explain why), they just never run the action.
type HitRegion struct {
	ID      string
	Label   string
	Action  string
	Rect    HitRect
	Enabled bool
}

// HitRegistry is rebuilt per frame from layout rects.
type HitRegistry struct{ regions []HitRegion }

func (h *HitRegistry) Reset() { h.regions = h.regions[:0] }

func (h *HitRegistry) Add(id, label, action string, r HitRect, enabled bool) {
	if r.W <= 0 || r.H <= 0 {
		return
	}
	h.regions = append(h.regions, HitRegion{ID: id, Label: label, Action: action, Rect: r, Enabled: enabled})
}

// Hit returns the topmost (last registered) region at x,y.
func (h *HitRegistry) Hit(x, y int) (HitRegion, bool) {
	for i := len(h.regions) - 1; i >= 0; i-- {
		if h.regions[i].Rect.Contains(x, y) {
			return h.regions[i], true
		}
	}
	return HitRegion{}, false
}

func (h *HitRegistry) Regions() []HitRegion {
	out := make([]HitRegion, len(h.regions))
	copy(out, h.regions)
	return out
}

func (h *HitRegistry) Len() int {
	if h == nil {
		return 0
	}
	return len(h.regions)
}

// FooterAction is one clickable footer segment: [key] label.
// The footer line is GENERATED from these (k9s pattern), so a
// hint can never drift from the action it triggers.
type FooterAction struct {
	Key     string // shown in brackets, e.g. "enter"
	Label   string
	Action  string
	Enabled bool
}

// RenderFooterActions renders the footer action bar at row y,
// registering one hit region per segment. Segments shed from
// the right until the line fits width (never cut mid-segment).
// hover/pressed carry the action id under the mouse / pressed.
func RenderFooterActions(actions []FooterAction, width, y int, hover, pressed string, reg *HitRegistry) string {
	return RenderFooterActionsAt(actions, width, y, 0, hover, pressed, reg)
}

// RenderFooterActionsAt is RenderFooterActions with the bar
// starting at absolute column x0 (inside a bordered footer).
func RenderFooterActionsAt(actions []FooterAction, width, y, x0 int, hover, pressed string, reg *HitRegistry) string {
	p := activePalette()
	// NEXT21 80-col journey: right-shed dropped [?] help and
	// [q] quit/back off the footer - the two keys a stuck
	// user needs most. Essential keys are reserved; middle
	// actions shed first.
	actions = shedFooterActions(actions, width)
	var parts []string
	x := x0
	for _, a := range actions {
		seg := "[" + a.Key + "] " + a.Label
		w := lipgloss.Width(seg)
		if x+w > x0+width && len(parts) > 0 {
			break
		}
		if reg != nil {
			reg.Add("footer:"+a.Action, a.Label, a.Action, HitRect{X: x, Y: y, W: w, H: 1}, a.Enabled)
		}
		st := p.style(p.Muted, false)
		switch {
		case !a.Enabled:
			st = p.style(p.Muted, false)
		case pressed == a.Action:
			st = lipgloss.NewStyle().Reverse(true).Bold(true)
			if p.Name == "mono" {
				st = lipgloss.NewStyle().Reverse(true)
			}
		case hover == a.Action:
			st = p.style(p.Focus, true).Underline(true)
		default:
			st = p.style(p.Text, false)
		}
		key := p.style(p.Accent, true).Render("[" + a.Key + "]")
		rest := st.Render(" " + a.Label)
		if hover == a.Action || pressed == a.Action {
			parts = append(parts, st.Render(seg))
		} else {
			parts = append(parts, key+rest)
		}
		x += w + 3 // " · " separator
	}
	return strings.Join(parts, p.style(p.Muted, false).Render(" · "))
}

// shedFooterActions drops non-essential middle actions until
// the bar fits width, always keeping the first action plus
// q / ? / esc. Order of the survivors is unchanged.
func shedFooterActions(actions []FooterAction, width int) []FooterAction {
	total := 0
	for i, a := range actions {
		if i > 0 {
			total += 3
		}
		total += lipgloss.Width("[" + a.Key + "] " + a.Label)
	}
	if total <= width {
		return actions
	}
	essential := func(a FooterAction) bool {
		return a.Key == "q" || a.Key == "?" || a.Key == "esc"
	}
	out := append([]FooterAction{}, actions...)
	for total > width {
		// Drop the last non-essential, non-first action.
		idx := -1
		for i := len(out) - 1; i > 0; i-- {
			if !essential(out[i]) {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		total -= lipgloss.Width("["+out[idx].Key+"] "+out[idx].Label) + 3
		out = append(out[:idx], out[idx+1:]...)
	}
	return out
}

// RenderButtonChip renders one clickable button chip and
// registers its rect. Disabled chips show their reason inline.
func RenderButtonChip(label, action, reason string, enabled bool, x, y int, hover, pressed string, reg *HitRegistry) (string, int) {
	p := activePalette()
	text := "[ " + label + " ]"
	if !enabled && reason != "" {
		text = "[ " + label + ": " + reason + " ]"
	}
	w := lipgloss.Width(text)
	if reg != nil {
		reg.Add("button:"+action, label, action, HitRect{X: x, Y: y, W: w, H: 1}, enabled)
	}
	switch {
	case !enabled:
		return p.style(p.Muted, false).Render(text), w
	case pressed == action:
		return lipgloss.NewStyle().Reverse(true).Bold(true).Render(text), w
	case hover == action:
		return p.style(p.Focus, true).Underline(true).Render(text), w
	default:
		return p.style(p.Accent, true).Render(text), w
	}
}

// SidebarItem is one numbered sidebar nav entry ([n] jump key,
// click = same action, lazygit pattern).
type SidebarItem struct {
	Num    int
	Key    string // jump key shown in the rail ("1".."9","0","T"); "" derives from Num
	Label  string
	Action string
	Active bool
	Badge  string
}

// RenderSidebarNav renders numbered nav rows inside a panel
// whose content starts at (x,y) with inner width w, registering
// a full-row hit region per item. Returns the lines.
func RenderSidebarNav(items []SidebarItem, x, y, w int, hover string, reg *HitRegistry) []string {
	p := activePalette()
	lines := make([]string, 0, len(items))
	for i, it := range items {
		label := it.Label
		if it.Badge != "" {
			label += "  " + it.Badge
		}
		row := " " + sidebarKeyLabel(it) + "  " + label
		if reg != nil {
			reg.Add("sidebar:"+it.Action, it.Label, it.Action, HitRect{X: x, Y: y + i, W: w, H: 1}, true)
		}
		row = truncate(row, w)
		switch {
		case it.Active:
			lines = append(lines, p.style(p.Focus, true).Render("▸"+strings.TrimPrefix(row, " ")))
		case hover == it.Action:
			lines = append(lines, p.style(p.Text, true).Underline(true).Render(row))
		default:
			lines = append(lines, p.style(p.Text, false).Render(row))
		}
	}
	return lines
}

// sidebarKeyLabel is the key the rail prints: the real jump
// key when set (10 -> "0", 11 -> "T"), never an ordinal that
// no single keypress produces.
func sidebarKeyLabel(it SidebarItem) string {
	if it.Key != "" {
		return it.Key
	}
	return hitItoa(it.Num)
}

func hitItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ensureHits lazily allocates the shared registry pointer.
// Models are value receivers in BubbleTea; a pointer registry
// is shared by every copy, a value registry would lose the
// regions View registered before Update resolves a click.
func ensureHits(h **HitRegistry) *HitRegistry {
	if *h == nil {
		*h = &HitRegistry{}
	}
	return *h
}
